package store

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

func TestSettings(t *testing.T) {
	s, ctx := findingStore(t), t.Context()
	if value, err := s.Setting(ctx, "lang"); value != "" || err != nil {
		t.Fatal(value, err)
	}
	for _, lang := range []string{"en", "uz"} {
		must(t, s.SaveSettings(ctx, map[string]string{"lang": lang, "x": "1"}))
		if value, err := s.Setting(ctx, "lang"); value != lang || err != nil {
			t.Error(value, err)
		}
	}
}

func TestButtons(t *testing.T) {
	s, ctx, now := findingStore(t), t.Context(), time.Now()
	ids, err := s.AddButtons(ctx, now, Button{"f", "done"}, Button{"", "scan"})
	must(t, err)
	if len(ids) != 2 || ids[0] == ids[1] || len(ids[0]) > 64 || len(ids[0]) < 20 {
		t.Fatal(ids)
	}
	if b, err := s.FindButton(ctx, ids[0]); err != nil || b != (Button{"f", "done"}) {
		t.Error(b, err)
	}
	must(t, s.UseButton(ctx, ids[0], now))
	if err := s.UseButton(ctx, ids[0], now); !errors.Is(err, ErrOldButton) {
		t.Error("the second press:", err)
	}
	for _, id := range []string{ids[0], "unknown", ""} {
		if _, err := s.FindButton(ctx, id); !errors.Is(err, ErrOldButton) {
			t.Errorf("%q: %v", id, err)
		}
	}
	if _, err := s.AddButtons(ctx, now.Add(keepButtons+time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FindButton(ctx, ids[1]); !errors.Is(err, ErrOldButton) {
		t.Error("an old button was kept:", err)
	}
}

func TestMessages(t *testing.T) {
	s, ctx := findingStore(t), t.Context()
	scan(t, s, 1, finding("a", model.Red), finding("b", model.Red))
	must(t, s.SetMessage(ctx, "a", 7))
	scan(t, s, 2, finding("a", model.Red), finding("b", model.Red)) // a scan keeps it
	if id, err := s.Message(ctx, "a"); id != 7 || err != nil {
		t.Error(id, err)
	}
	if id, err := s.Message(ctx, "gone"); id != 0 || err != nil {
		t.Error(id, err)
	}
	if list, _, err := s.SolvedMessages(ctx); len(list) != 0 || err != nil {
		t.Error(list, err)
	}
	scan(t, s, 3)
	list, messages, err := s.SolvedMessages(ctx)
	if err != nil || len(list) != 1 || list[0].Fingerprint != "a" || messages["a"] != 7 {
		t.Error(list, messages, err)
	}
	must(t, s.SetMessage(ctx, "a", 0))
	if list, _, _ := s.SolvedMessages(ctx); len(list) != 0 {
		t.Error(list)
	}
}

func TestShowFinding(t *testing.T) {
	s, ctx := findingStore(t), t.Context()
	scan(t, s, 1, finding("a", model.Red))
	told(t, s, model.Red)
	must(t, s.IgnoreFinding(ctx, "a"))
	must(t, s.ShowFinding(ctx, "a"))
	expect(t, s, statusOpen, model.Red)
	if n := pending(t, s); n != 0 {
		t.Error("told again")
	}
}

func TestWakeSnoozed(t *testing.T) {
	s, ctx := findingStore(t), t.Context()
	scan(t, s, 1, finding("a", model.Red))
	told(t, s, model.Red)
	until := time.Now()
	must(t, s.SnoozeFinding(ctx, "a", until))
	woken, err := s.WakeSnoozed(ctx, until.Add(-time.Hour))
	if err != nil || len(woken) != 0 {
		t.Error(woken, err)
	}
	if n := pending(t, s); n != 0 {
		t.Error("too early")
	}
	woken, err = s.WakeSnoozed(ctx, until.Add(time.Second))
	if err != nil || !slices.Equal(woken, []string{"a"}) {
		t.Error(woken, err)
	}
	if n := pending(t, s); n != 1 {
		t.Error("no reminder")
	}
	if f, err := s.Finding(ctx, "a"); err != nil || f.Fingerprint != "a" {
		t.Error(f, err)
	}
	scan(t, s, 2)
	if _, err := s.Finding(ctx, "a"); !errors.Is(err, ErrNoFinding) {
		t.Error("a solved one:", err)
	}
}
