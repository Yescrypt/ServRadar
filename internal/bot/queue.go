package bot

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/schedule"
	"github.com/Yescrypt/serverqalqon/internal/store"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

// Who is first in the queue.
const (
	urgent = iota
	reply  // to what the owner has asked for
	news
)

const (
	replyAge   = 24 * time.Hour // nobody waits longer for an answer
	refusedMax = 5              // tries of a message that Telegram does not want
)

// What a waiting message is about. All but a text are written when they are
// sent, so that a late message tells how things are then.
const (
	aboutText    = "text"
	aboutFinding = "finding"
	aboutNews    = "news" // urgent findings beside those with an own message
	aboutReport  = "report"
	aboutDaily   = "daily"
	aboutWeekly  = "weekly"
	aboutMonthly = "monthly"
)

type waiting struct {
	About       string
	Fingerprint string              `json:",omitempty"`
	Text        string              `json:",omitempty"`
	Rows        [][]telegram.Button `json:",omitempty"`
}

// letter is a message that can be sent now.
type letter struct {
	text string
	rows [][]telegram.Button
	sent func(id int64) error // remembers what the owner knows now, may be nil
}

// add puts a message into the queue. The same key waits only once.
func (b *Bot) add(ctx context.Context, key string, priority int, w waiting) error {
	raw, err := json.Marshal(w)
	if err != nil {
		return err
	}
	return b.Store.AddMessage(ctx, b.Now(), key, priority, string(raw))
}

func (b *Bot) addFinding(ctx context.Context, fingerprint string, priority int) error {
	return b.add(ctx, "finding "+fingerprint, priority, waiting{About: aboutFinding, Fingerprint: fingerprint})
}

// send answers the owner. Without Telegram the answer waits in the queue.
func (b *Bot) send(ctx context.Context, text string, rows [][]telegram.Button) error {
	if err := b.add(ctx, "", reply, waiting{About: aboutText, Text: text, Rows: rows}); err != nil {
		slog.Error("save a message", "error", err)
		return err
	}
	b.flush(ctx)
	return nil
}

// notify tells the owner something about this program itself.
func (b *Bot) notify(ctx context.Context, key, text string) error {
	return b.add(ctx, key, news, waiting{About: aboutText, Text: text})
}

// flush sends what waits, the urgent first. It is deleted only after Telegram
// has taken it: an urgent message may come twice but is never lost.
func (b *Bot) flush(ctx context.Context) {
	for ctx.Err() == nil && b.state.owner != 0 {
		m, err := b.Store.NextMessage(ctx, b.Now())
		if errors.Is(err, store.ErrNoMessage) {
			return
		}
		goOn := false
		if err == nil {
			goOn, err = b.sendNext(ctx, m)
		}
		if err != nil && ctx.Err() == nil {
			b.saveFailed(ctx, err)
		}
		if err != nil || !goOn {
			return
		}
	}
}

// sendNext returns false when Telegram cannot be reached, so that the next one
// need not be tried. The error is one of the database.
func (b *Bot) sendNext(ctx context.Context, m store.Message) (goOn bool, err error) {
	w := waiting{}
	if err := json.Unmarshal([]byte(m.Payload), &w); err != nil {
		slog.Error("an unreadable message is dropped", "error", err)
		return true, b.Store.DeleteMessage(ctx, m.ID)
	}
	if w.About == aboutText && m.Priority == reply && b.Now().Sub(m.CreatedAt) > replyAge {
		return true, b.Store.DeleteMessage(ctx, m.ID)
	}
	if b.sent[m.ID] {
		return true, b.forget(ctx, m.ID)
	}
	l, err := b.write(ctx, w)
	if err != nil {
		// Something is wrong with this one. The others must not wait for it.
		slog.Error("write a message", "about", w.About, "error", err)
		return true, b.Store.DelayMessage(ctx, m.ID, b.Now().Add(schedule.Backoff(m.Attempts+1)))
	}
	if l == nil { // solved in the meantime
		return true, b.Store.DeleteMessage(ctx, m.ID)
	}
	id, err := b.sendID(ctx, l.text, l.rows)
	if ctx.Err() != nil {
		return false, nil // it is sent after the restart
	}
	if err != nil {
		return b.delay(ctx, m, err)
	}
	if l.sent != nil {
		err = l.sent(id)
	}
	return true, errors.Join(err, b.forget(ctx, m.ID))
}

// forget deletes a message that was sent. When the disk is full that fails, and
// then the same message must not be sent every minute.
func (b *Bot) forget(ctx context.Context, id int64) error {
	err := b.Store.DeleteMessage(ctx, id)
	if err != nil {
		b.sent = map[int64]bool{id: true} // the queue stops here, so it is only one
		return err
	}
	delete(b.sent, id)
	return nil
}

// delay plans the next try. An urgent message is tried for ever.
func (b *Bot) delay(ctx context.Context, m store.Message, failure error) (goOn bool, err error) {
	pause := schedule.Backoff(m.Attempts + 1)
	var refusal *telegram.Error
	refused := errors.As(failure, &refusal) && (refusal.Code == 400 || refusal.Code == 403)
	if refused && m.Priority != urgent && m.Attempts+1 >= refusedMax {
		slog.Error("a message is dropped, Telegram does not want it", "error", failure)
		return true, b.Store.DeleteMessage(ctx, m.ID)
	}
	if refusal != nil {
		pause = min(max(pause, refusal.RetryAfter), time.Hour)
	}
	return refused, b.Store.DelayMessage(ctx, m.ID, b.Now().Add(pause))
}

// write returns nil when there is nothing to tell any more.
func (b *Bot) write(ctx context.Context, w waiting) (*letter, error) {
	switch w.About {
	case aboutText:
		return &letter{text: w.Text, rows: w.Rows}, nil
	case aboutFinding:
		f, err := b.Store.Finding(ctx, w.Fingerprint)
		if errors.Is(err, store.ErrNoFinding) || err == nil && f.Status == "ignored" {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return b.writeCard(ctx, f)
	case aboutNews:
		return b.writeNews(ctx)
	case aboutReport:
		return b.writeReport(ctx)
	case aboutDaily:
		return b.writeDaily(ctx)
	case aboutWeekly:
		return b.writeWeekly(ctx)
	case aboutMonthly:
		return b.writeMonthly(ctx)
	}
	return nil, errors.New("unknown message")
}

func (b *Bot) writeCard(ctx context.Context, f store.StoredFinding) (*letter, error) {
	old, err := b.Store.Message(ctx, f.Fingerprint)
	if err != nil {
		return nil, err
	}
	return &letter{b.card(f.Finding, ""), b.cardButtons(ctx, f.Finding), func(id int64) error {
		if err := b.Store.SetMessage(ctx, f.Fingerprint, id); err != nil {
			return err
		}
		if old != 0 { // only the newest message of a finding has the details
			if err := b.replace(ctx, old, b.t("bot.moved", nil)); err != nil {
				slog.Warn("an old message could not be changed", "error", err)
			}
		}
		return b.told(ctx, f)
	}}, nil
}

// writeNews names the urgent findings that have no message of their own.
func (b *Bot) writeNews(ctx context.Context) (*letter, error) {
	reds, err := b.pending(ctx, model.Red)
	if err != nil || len(reds) == 0 {
		return nil, err
	}
	shown := reds[:shownOf(reds)] // the others stay pending and come next time
	text := b.t("bot.news", map[string]string{"server": b.Config.ServerName, "count": number(len(reds))}) + "\n\n" + b.jobs(reds, 0)
	return &letter{text, b.listButtons(ctx, shown, 0, len(shown)), func(int64) error { return b.told(ctx, shown...) }}, nil
}

// pending returns what the owner was not told yet, of one severity.
func (b *Bot) pending(ctx context.Context, severity model.Severity) ([]store.StoredFinding, error) {
	all, err := b.Store.PendingFindings(ctx)
	return only(all, severity), err
}

func only(list []store.StoredFinding, severity model.Severity) []store.StoredFinding {
	some := []store.StoredFinding{}
	for _, f := range list {
		if f.Severity == severity {
			some = append(some, f)
		}
	}
	return some
}
