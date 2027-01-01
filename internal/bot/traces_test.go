package bot

import (
	"errors"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/checks"
)

func TestTracesAreTold(t *testing.T) {
	w := linked(t, "en")
	w.server.traces = []checks.Trace{{Kind: checks.TraceAdmin, Name: "ann"}, {Kind: checks.TraceUser, Name: "ann"}, {Kind: checks.TraceCron, Name: "/etc/cron.d/old"}}
	if told := w.told(); len(told) != 0 {
		t.Errorf("the first look: %q", told)
	}
	add := func(kind, name string) {
		w.server.traces = append(w.server.traces, checks.Trace{Kind: kind, Name: name})
	}
	add(checks.TraceCron, "/etc/cron.d/packaged")
	if told := w.told(); len(told) != 0 {
		t.Errorf("of a package: %q", told)
	}
	add(checks.TraceAdmin, "bob")
	add(checks.TraceUser, "bob<b>")
	if told := w.told(); len(told) != 1 || having(told, "New admin rights: <code>bob</code>") != 1 || having(told, "bob&lt;b&gt;") != 1 || having(told, "-t useradd") != 1 {
		t.Errorf("a user: %q", told)
	}
	add(checks.TraceUnit, "/etc/systemd/system/miner.service")
	w.restarted()
	if told := w.told(); having(told, "miner.service") != 1 || having(told, "bob") != 0 {
		t.Errorf("after a restart: %q", told)
	}

	// What cannot be read for a while is not new afterwards.
	all := w.server.traces
	w.server.traces, w.server.tracesBlind = all[:2], []string{checks.TraceCron, checks.TraceUnit, checks.TraceUser, checks.TraceAdmin}
	w.told()
	w.server.tracesErr = errors.New("x")
	w.told()
	w.server.traces, w.server.tracesBlind, w.server.tracesErr = all, nil, nil
	if told := w.told(); len(told) != 0 {
		t.Errorf("it was only hidden: %q", told)
	}
	w.write(owner, "/who")
	w.contains(w.telegram.last(), "Who has admin rights: <code>ann</code>, <code>bob</code>")

	// Somebody who was deleted and comes back is new again.
	w.server.traces = all[:2]
	w.told()
	w.server.traces = all
	if told := w.told(); having(told, "New admin rights") != 1 {
		t.Errorf("back again: %q", told)
	}
}

// No healthy server has these, so the first look tells them, too.
func TestTracesOfRootAreToldAtOnce(t *testing.T) {
	w := linked(t, "uz")
	w.server.traces = []checks.Trace{{Kind: checks.TraceRoot, Name: "toor"}, {Kind: checks.TracePreload, Name: "/etc/ld.so.preload"}, {Kind: checks.TraceUser, Name: "ann"}}
	if told := w.told(); len(told) != 1 || having(told, "<code>toor</code>") != 1 || having(told, "ld.so.preload") != 1 || having(told, "ann") != 0 {
		t.Errorf("%q", told)
	}
	w.restarted()
	if told := w.told(); having(told, "toor") != 0 {
		t.Errorf("twice: %q", told)
	}
	w.server.tracesErr = errors.New("x")
	w.write(owner, "/kim")
	w.contains(w.telegram.last(), "to'liq o'qib bo'lmadi")
}

// A server with no user beside root: the first look was there all the same.
func TestFirstUserIsTold(t *testing.T) {
	w := linked(t, "en")
	w.told()
	w.restarted()
	w.server.traces = []checks.Trace{{Kind: checks.TraceUser, Name: "ann"}}
	if told := w.told(); having(told, "<code>ann</code>") != 1 {
		t.Errorf("%q", told)
	}
}

func TestUnknownTracesAreTold(t *testing.T) {
	w := linked(t, "en")
	w.server.tracesErr = errors.New("x")
	if told := append(w.told(), w.told()...); having(told, "I may miss a new one") != 1 {
		t.Errorf("%q", told)
	}
}

// Many new files, which no package has, do not hold up a new admin.
func TestManyNewFiles(t *testing.T) {
	w := linked(t, "en")
	w.told()
	for i := range 3 * tracesAsked {
		w.server.traces = append(w.server.traces, checks.Trace{Kind: checks.TraceCron, Name: "/etc/cron.d/x" + number(i)})
	}
	w.server.traces = append(w.server.traces, checks.Trace{Kind: checks.TraceAdmin, Name: "bob"})
	if told := w.told(); len(told) != 2 || having(told, "<code>bob</code>") != 1 || having(told, "and 135 more") != 1 {
		t.Errorf("%q", told)
	}
}

// A line of NIS makes the users unknown for good. What is known must not grow with every look.
func TestPartlyUnknownTraces(t *testing.T) {
	w := linked(t, "en")
	w.server.tracesBlind = []string{checks.TraceUser}
	w.server.traces = []checks.Trace{{Kind: checks.TraceUser, Name: "ann"}}
	if told := append(append(w.told(), w.told()...), w.told()...); having(told, "I may miss a new one") != 1 {
		t.Errorf("%q", told)
	}
	if len(w.plan.Traces) != 1 {
		t.Errorf("%q", w.plan.Traces)
	}
}
