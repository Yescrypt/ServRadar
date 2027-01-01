package collector

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// 203.0.113.9:4444 is on the other side of 101, 10.0.0.9 of 102, and 103 came in
// through port 2323, which listens.
const shellsTable = `titles
0: 0100000A:C000 097100CB:115C 01 00000000:00000000 00:00000000 00000000 0 0 101 1
1: 0100000A:C001 0900000A:115C 01 00000000:00000000 00:00000000 00000000 0 0 102 1
2: 0100000A:0913 0A7100CB:C002 08 00000000:00000000 00:00000000 00000000 0 0 103 1
3: 00000000:0913 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 104 1
`

func shellsProcess(pid int, exe, comm string, fds ...string) procTestProcess {
	return procTestProcess{pid: pid, comm: comm, exe: exe, cgroup: "/system.slice/nginx.service", fds: fds}
}

func TestFindShells(t *testing.T) {
	processes := []procTestProcess{
		shellsProcess(10, "/usr/bin/bash", "nginx", "socket:[101]", "socket:[101]", "socket:[101]"), // a changed name
		shellsProcess(11, "/usr/bin/dash", "sh", "/dev/null", "/dev/null", "socket:[101]"),
		shellsProcess(12, "/usr/bin/dash (deleted)", "sh", "socket:[103]"),
		shellsProcess(13, "/bin/busybox", "sh", "socket:[101]"),
		shellsProcess(20, "/usr/bin/bash", "bash", "/dev/pts/0", "/dev/pts/0", "/dev/pts/0", "socket:[101]"),
		shellsProcess(21, "/usr/bin/bash", "bash", "socket:[102]"),             // inside
		shellsProcess(22, "/usr/bin/bash", "bash", "pipe:[1]", "socket:[999]"), // the journal
		shellsProcess(23, "/usr/sbin/nginx", "sh", "socket:[101]"),
		shellsProcess(24, "/bin/busybox", "httpd", "socket:[101]"),
		{pid: 25, comm: "kworker"},
	}
	root := procTestTree(t, processes...)
	for _, p := range processes {
		procTestFile(t, filepath.Join(root, strconv.Itoa(p.pid), "net/tcp"), shellsTable)
	}
	found, complete := findShells(t.Context(), root)
	if !complete || len(found) != 4 {
		t.Fatalf("%v %+v", complete, found)
	}
	for i, want := range []struct {
		pid     int
		process string
		ip      string
		port    int
		inbound bool
	}{{10, "bash", "203.0.113.9", 4444, false}, {11, "dash", "203.0.113.9", 4444, false},
		{12, "dash", "203.0.113.10", 2323, true}, {13, "sh", "203.0.113.9", 4444, false}} {
		got := found[i]
		if got.PID != want.pid || got.Process != want.process || got.IP != want.ip || got.Port != want.port || got.Inbound != want.inbound || got.Unit != "nginx.service" {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}
}

// A decoy that moves to an empty network must not hide the others.
func TestShellTableOfAnotherNetwork(t *testing.T) {
	root := procTestTree(t, shellsProcess(10, "/usr/bin/bash", "bash", "socket:[101]"), shellsProcess(11, "/usr/bin/bash", "bash", "socket:[101]"))
	procTestFile(t, filepath.Join(root, "10/net/tcp"), "titles\n")
	procTestFile(t, filepath.Join(root, "11/net/tcp"), shellsTable)
	if err := os.Remove(filepath.Join(root, "10/ns/net")); err != nil {
		t.Fatal(err)
	}
	procTestLink(t, "net:[2]", filepath.Join(root, "10/ns/net"))
	both := []shellSocket{{model.RemoteShell{PID: 10}, []uint64{101}}, {model.RemoteShell{PID: 11}, []uint64{101}}}
	if found, err := shellConnections(t.Context(), root, "net:[1]", both); err != nil || len(found) != 1 {
		t.Errorf("%v %+v", err, found)
	}
}

func TestFindShellsHasALimit(t *testing.T) {
	processes := []procTestProcess{}
	for i := range shellsPerUser + 5 {
		processes = append(processes, shellsProcess(10+i, "/usr/bin/bash", "bash", "socket:[101]"))
	}
	root := procTestTree(t, processes...)
	procTestFile(t, filepath.Join(root, "10/net/tcp"), shellsTable)
	if found, _ := findShells(t.Context(), root); len(found) != shellsPerUser {
		t.Errorf("%d shells", len(found))
	}
	if _, complete := findShells(t.Context(), filepath.Join(root, "missing")); complete {
		t.Error("an unreadable /proc is not an answer")
	}
}
