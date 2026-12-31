package store

import (
	"slices"
	"testing"
)

func TestSyncPorts(t *testing.T) {
	s := findingStore(t)
	web, app := KnownPort{"tcp", 80, "nginx"}, KnownPort{"tcp", 8080, "node"}
	unknown, other := KnownPort{"tcp", 8080, ""}, KnownPort{"tcp", 80, "nc"}
	steps := []struct {
		name string
		open []KnownPort
		want []KnownPort
	}{
		{"first scan", []KnownPort{web}, nil},
		{"appears", []KnownPort{web, app}, nil},
		{"closed again", []KnownPort{web}, nil},
		{"appears again", []KnownPort{web, app}, nil},
		{"stays", []KnownPort{web, app}, []KnownPort{app}},
		{"still there", []KnownPort{app}, []KnownPort{app}},
		{"owner not found", []KnownPort{unknown}, []KnownPort{unknown}},
		{"the usual port is back", []KnownPort{web}, nil},
		{"usual port, owner not found", []KnownPort{{"tcp", 80, ""}}, nil},
		{"another program on it", []KnownPort{other}, nil},
		{"another program stays", []KnownPort{other}, []KnownPort{other}},
		{"other protocol", []KnownPort{{"udp", 80, "nginx"}}, nil},
	}
	for i, step := range steps {
		got, err := s.SyncPorts(t.Context(), day0.AddDate(0, 0, i), step.open)
		if err != nil || !slices.Equal(got, step.want) {
			t.Errorf("%s: %v, %v, want %v", step.name, got, err, step.want)
		}
	}
	// The clock was set back: a new port must not become a usual one.
	for range 2 {
		if _, err := s.SyncPorts(t.Context(), day0.AddDate(-1, 0, 0), []KnownPort{app}); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.SyncPorts(t.Context(), day0, []KnownPort{app}); err != nil || len(got) != 1 {
		t.Errorf("clock: %v, %v", got, err)
	}
}
