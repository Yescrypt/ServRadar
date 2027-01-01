package unixsocket

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestListenCheckEnv(t *testing.T) {
	own := strconv.Itoa(os.Getpid())
	if err := listenCheckEnv(own, "1"); err != nil {
		t.Errorf("good values: %v", err)
	}
	for _, bad := range [][2]string{{"", ""}, {own, ""}, {"", "1"}, {"1", "1"}, {own, "0"}, {own, "2"}, {own, "1x"}, {"0" + own, "1"}} {
		if listenCheckEnv(bad[0], bad[1]) == nil {
			t.Errorf("LISTEN_PID=%q LISTEN_FDS=%q accepted", bad[0], bad[1])
		}
	}
}

func TestListenWithoutSystemd(t *testing.T) {
	t.Setenv("LISTEN_PID", "1")
	t.Setenv("LISTEN_FDS", "1")
	t.Setenv("LISTEN_FDNAMES", "x")
	if _, err := Listen(); err == nil {
		t.Fatal("took a socket that belongs to another process")
	}
	for _, name := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if _, found := os.LookupEnv(name); found {
			t.Errorf("%s is still set", name)
		}
	}
}

func TestListenOnWrongDescriptor(t *testing.T) {
	socket := func(domain, kind int) int {
		fd, err := syscall.Socket(domain, kind, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { syscall.Close(fd) })
		return fd
	}
	file, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	tests := []struct {
		name string
		fd   int
		want string
	}{
		{"file", int(file.Fd()), "non-socket"},
		{"closed", 9999, "bad file descriptor"},
		{"tcp", socket(syscall.AF_INET, syscall.SOCK_STREAM), "not a unix socket"},
		{"datagram", socket(syscall.AF_UNIX, syscall.SOCK_DGRAM), "not a stream socket"},
		{"not listening", socket(syscall.AF_UNIX, syscall.SOCK_STREAM), "not listening"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := listenOnFD(test.fd)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("got %v, want %q in it", err, test.want)
			}
		})
	}
}

// TestListenAsSystemdDoes starts this test program again with a socket as
// descriptor 3, and the child runs the real code.
func TestListenAsSystemdDoes(t *testing.T) {
	if os.Getenv("SERVERQALQON_LISTEN_CHILD") == "1" {
		listenChild(t)
		return
	}
	path := filepath.Join(t.TempDir(), "c.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	file, err := listener.File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// Only the child knows its PID; exec keeps the one of the shell.
	child := exec.CommandContext(ctx, "/bin/sh", "-c",
		`LISTEN_PID=$$ exec "$0" -test.run='^TestListenAsSystemdDoes$' -test.v`, os.Args[0])
	child.Env = append(os.Environ(), "SERVERQALQON_LISTEN_CHILD=1", "LISTEN_FDS=1")
	child.ExtraFiles = []*os.File{file}
	output, err := child.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "child served") {
		t.Fatalf("child: %v\n%s", err, output)
	}
	// The socket file belongs to systemd and must outlive the collector.
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the child removed the socket: %v", err)
	}
}

func listenChild(t *testing.T) {
	listener, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.Dial("unix", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if uid, err := PeerUID(conn); err != nil || int(uid) != os.Getuid() {
		t.Errorf("peer: %d, %v", uid, err)
	}

	// Nothing but the three standard descriptors may reach a child process.
	output, err := exec.Command("/bin/ls", "-l", "/proc/self/fd").CombinedOutput()
	if err != nil || strings.Contains(string(output), "socket:") {
		t.Errorf("a child process inherits a socket: %v\n%s", err, output)
	}
	t.Log("child served")
}

func TestLookupUID(t *testing.T) {
	if uid, err := LookupUID("root"); err != nil || uid != 0 {
		t.Errorf("root: %d, %v", uid, err)
	}
	if _, err := LookupUID("no-such-user-here"); err == nil {
		t.Error("a missing user gave no error")
	}
}
