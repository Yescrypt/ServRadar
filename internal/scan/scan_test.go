package scan

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

const failed = `{"v":1,"ok":false,"error":"failed"}`

func answer(data string) string { return `{"v":1,"ok":true,"data":` + data + `,"warnings":[]}` }

func fakeCollector(t *testing.T, answers map[string]string) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "c.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var request struct{ Op string }
			data, _ := io.ReadAll(conn)
			_ = json.Unmarshal(data, &request)
			_, _ = io.WriteString(conn, answers[request.Op])
			conn.Close()
		}
	}()
	return socket
}

// The checks do not depend on each other: a failed one hides nothing that the
// others find, solves no old problem, and is told.
func TestChecksAreIndependent(t *testing.T) {
	ctx := context.Background()
	saved, err := store.Open(ctx, filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer saved.Close()
	run := func(answers map[string]string) *Result {
		t.Helper()
		result, err := Run(ctx, Input{Config: config.Config{Checks: config.Checks{Ports: true, SSH: true}},
			Socket: fakeCollector(t, answers), Saved: saved, Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	stored := func() (kinds []string) {
		t.Helper()
		list, err := saved.Findings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range list {
			kinds = append(kinds, f.Kind)
		}
		slices.Sort(kinds)
		return kinds
	}
	redis := answer(`[{"proto":"tcp","address":"0.0.0.0","port":6379,"process":"redis-server"}]`)
	password := answer(`{"installed":true,"known":true,"password_authentication":"yes","kbd_interactive_authentication":"no",
		"permit_root_login":"no","permit_empty_passwords":"no","pubkey_authentication":"yes"}`)

	first := run(map[string]string{"projects": failed, "ports": redis, "containers": answer("[]"), "ssh_config": password})
	if first.CollectorErr != nil { // reading them is much work, and the ports do not need it
		t.Error("the projects were asked:", first.CollectorErr)
	}
	if len(first.Findings) != 2 || first.Findings[0].Severity != model.Red || *first.Score > 40 {
		t.Errorf("without projects: %+v, score %v", first, first.Score)
	}
	second := run(map[string]string{"projects": answer("[]"), "ports": failed, "containers": failed, "ssh_config": failed})
	for _, code := range []string{"network_unknown", "check_failed_ssh"} {
		if !slices.ContainsFunc(second.Notes, func(n assess.Note) bool { return n.Code == code }) {
			t.Errorf("no note %s: %+v", code, second.Notes)
		}
	}
	if got := stored(); !slices.Equal(got, []string{"port", "ssh"}) {
		t.Errorf("a failed check solved something: %v", got)
	}
	closed := answer(`[{"proto":"tcp","address":"127.0.0.1","port":6379,"process":"redis-server"}]`)
	third := run(map[string]string{"projects": answer("[]"), "ports": closed, "containers": answer("[]"), "ssh_config": password})
	if got := stored(); !slices.Equal(got, []string{"ssh"}) || len(third.Findings) != 1 {
		t.Errorf("the closed port is still there: %v, %+v", got, third.Findings)
	}
}

// Known packages are judged again without asking the collector.
func TestRunPartWithKnown(t *testing.T) {
	saved, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer saved.Close()
	in := Input{Config: config.Config{Checks: config.Checks{Packages: true, SSH: true}}, Saved: saved, Data: fakeData{}, Now: time.Now(),
		Socket: fakeCollector(t, map[string]string{"ports": answer("[]"), "containers": answer("[]"),
			"projects": answer("[" + project("p1", "4.17.20", time.Now()) + "]")})}
	part := config.Checks{Packages: true, OS: true}
	first, err := RunPart(t.Context(), in, part)
	if err != nil || len(first.Findings) != 1 || first.Known == nil {
		t.Fatal(first, err)
	}
	if slices.ContainsFunc(first.Notes, func(n assess.Note) bool { return n.Code == "ssh_off" || n.Code == "os_off" }) {
		t.Error("notes about other parts:", first.Notes)
	}
	in.Socket, in.Known = "/nowhere", first.Known
	second, err := RunPart(t.Context(), in, part)
	if err != nil || second.CollectorErr != nil || len(second.Findings) != 1 {
		t.Error(second, err)
	}
	in.Known = nil
	third, err := RunPart(t.Context(), in, part)
	if err != nil || third.CollectorErr == nil {
		t.Error("the collector is away:", third, err)
	}
	if open, err := saved.Findings(t.Context()); err != nil || len(open) != 1 {
		t.Error("nobody looked, so nothing is solved:", open, err)
	}
}

// A database that restarts during the check of the ports is not solved, and
// what the owner has decided about it stays. A full scan believes at once.
func TestPortMissingForAMoment(t *testing.T) {
	saved, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer saved.Close()
	now := time.Now()
	run := func(after time.Duration, checks config.Checks, ports string) int {
		t.Helper()
		now = now.Add(after)
		_, err := Run(t.Context(), Input{Config: config.Config{Checks: checks}, Saved: saved, Now: now,
			Socket: fakeCollector(t, map[string]string{"projects": answer("[]"), "ports": answer(ports), "containers": answer("[]"), "ssh_config": failed})})
		if err != nil {
			t.Fatal(err)
		}
		list, err := saved.Findings(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	const redis = `[{"proto":"tcp","address":"0.0.0.0","port":6379,"process":"redis-server"}]`
	only := config.Checks{Ports: true}
	run(0, only, redis)
	if run(5*time.Minute, only, "[]") != 1 {
		t.Error("solved after one look")
	}
	if run(8*time.Minute, only, "[]") != 0 {
		t.Error("never solved")
	}
	run(5*time.Minute, only, redis)
	if run(time.Minute, config.Checks{Ports: true, SSH: true}, "[]") != 0 {
		t.Error("the owner's own scan shows a closed port")
	}
}

// systemd keeps the socket of a blocker that does not start: nobody answers there.
func TestBrokenBlockerStopsNoScan(t *testing.T) {
	path := filepath.Join(t.TempDir(), "b.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	old := blockerTime
	blockerTime = 50 * time.Millisecond
	defer func() { blockerTime = old }()
	if known := readServer(t.Context(), filepath.Join(t.TempDir(), "none"), path, false); known.server.ClosedPorts != nil || t.Context().Err() != nil {
		t.Errorf("%+v", known.server)
	}
}
