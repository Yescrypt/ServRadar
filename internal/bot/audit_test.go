package bot

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

// Another bot counts its messages from the start: an old number would be
// another message of it.
func TestNewBotForgetsMessages(t *testing.T) {
	w := linked(t, "en")
	w.server.findings = []model.Finding{pack("next", model.Red, "kev")}
	w.write(owner, "/scan")
	w.state.stoppedMessage = 1
	for _, id := range []int64{5, 5, 6} {
		if err := w.know(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		number, err := w.Store.Message(t.Context(), "fp-next")
		if err != nil || (number == 0) != (id == 6) || (w.state.stoppedMessage == 0) != (id == 6) {
			t.Errorf("bot %d: message %d, stop %d, %v", id, number, w.state.stoppedMessage, err)
		}
	}
}

// With a full disk a message from anybody must not end the program.
func TestMessageWithFullDisk(t *testing.T) {
	w := linked(t, "en")
	ctx, cancel := context.WithCancel(t.Context())
	rounds, last := 0, int64(0)
	w.telegram.updates = func(offset int64) ([]telegram.Update, error) {
		last = offset
		if rounds++; rounds == 1 {
			if err := w.Store.Close(); err != nil {
				t.Fatal(err)
			}
			return []telegram.Update{{ID: 7, Message: &telegram.Message{From: telegram.User{ID: stranger}, ChatID: stranger, Private: true, Text: "x"}}}, nil
		}
		cancel()
		return nil, ctx.Err()
	}
	if err := w.Run(ctx); err != nil {
		t.Error(err)
	}
	if rounds != 2 || last != 8 {
		t.Errorf("%d rounds, then from %d", rounds, last)
	}
}

// The program ended between moving the damaged database and saving the owner.
func TestDamagedDatabaseAndCrash(t *testing.T) {
	for _, configured := range []int64{0, owner} {
		w := linked(t, "uz")
		if err := os.WriteFile(filepath.Join(filepath.Dir(w.Owner), "serverqalqon.db.corrupt-20270101T000000Z"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		fresh := newWorld(t)
		fresh.Owner, fresh.Config.OwnerID = w.Owner, configured
		if err := fresh.loadState(t.Context()); err != nil {
			t.Fatal(err)
		}
		if fresh.state.owner != owner || fresh.state.lang != "uz" || fresh.state.step != stepDone || fresh.Store.CorruptCopy == "" {
			t.Errorf("owner_id %d: %+v", configured, fresh.state)
		}
	}
}

func TestNamesAreNoLinks(t *testing.T) {
	w := linked(t, "en")
	f := pack("next", model.Red, "high")
	f.ProjectName, f.Container, f.CWEs = "fix-at-evil.com", "help.evil.com", nil
	f.Summary = "See https://evil.com/?a=1&b=<2> or mail me@evil.com now"
	port := model.Finding{Kind: "port", Severity: model.Red, Subject: "redis", Container: "help.evil.com", Reasons: []string{"exposed_db"}}
	for _, text := range []string{w.card(f, ""), w.head(port)} {
		w.telegram.check(text, nil)
		for i := strings.Index(text, "evil.com"); i >= 0; i = strings.Index(text, "evil.com") {
			if strings.Count(text[:i], "<code>") == strings.Count(text[:i], "</code>") {
				t.Errorf("a link in %q", text)
			}
			text = text[:i] + "x" + text[i+len("evil.com"):]
		}
	}
}

// A scan that the owner waits for can take hours.
func TestPortsDuringScan(t *testing.T) {
	w := linked(t, "en")
	w.state.due = dueScan
	w.plan.Parts[partPackages], w.plan.Parts[partPorts] = partState{}, partState{}
	w.server.findings = []model.Finding{{Fingerprint: "p", Kind: "port", Severity: model.Red, Subject: "redis 6379/tcp", Port: 6379, Reasons: []string{"exposed_db"}}}
	w.locked(func() { w.turn(t.Context()) })
	w.work.Wait()
	if len(w.server.parts) != 1 || w.server.parts[0] != (config.Checks{Ports: true}) {
		t.Errorf("checked %+v", w.server.parts)
	}
	w.count(1)
	w.contains(w.message(1), "redis")
}
