package collector

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// portsTestTree is a fake /proc with the tables from testdata.
func portsTestTree(t *testing.T, processes ...procTestProcess) string {
	t.Helper()
	root := procTestTree(t, processes...)
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		content, err := os.ReadFile(filepath.Join("testdata/procnet", proto))
		if err != nil {
			t.Fatal(err)
		}
		procTestFile(t, filepath.Join(root, "self/net", proto), string(content))
	}
	return root
}

func portsTestRead(t *testing.T, root string) ([]model.Port, []string) {
	t.Helper()
	ports, warnings, err := readPorts(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if ports == nil || warnings == nil {
		t.Error("nil would become null in JSON")
	}
	return ports, warnings
}

func portsTestFind(t *testing.T, ports []model.Port, proto string, number int) model.Port {
	t.Helper()
	i := slices.IndexFunc(ports, func(p model.Port) bool { return p.Proto == proto && p.Port == number })
	if i < 0 {
		t.Fatalf("%s port %d not found in %v", proto, number, ports)
	}
	return ports[i]
}

func TestReadPortsTables(t *testing.T) {
	ports, warnings := portsTestRead(t, portsTestTree(t))
	var got []string
	for _, p := range ports {
		got = append(got, fmt.Sprintf("%s %s %d", p.Proto, p.Address, p.Port))
	}
	// Sorted, without connected sockets, and the shared port 80 only once.
	want := []string{
		"tcp 0.0.0.0 22", "tcp6 :: 22", "udp 127.0.0.53 53", "tcp 192.0.2.10 80",
		"tcp6 2001:db8::1234 443", "tcp6 ::1 631", "tcp 192.0.2.10 2049",
		"tcp 127.0.0.1 3306", "tcp6 192.0.2.10 8080",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings: %q", warnings)
	}
}

func TestReadPortsOwners(t *testing.T) {
	root := portsTestTree(t,
		procTestProcess{pid: 30, comm: "worker", cgroup: "/system.slice/nginx.service", fds: []string{"socket:[1003]", "socket:[1004]"}},
		procTestProcess{pid: 9, comm: "nginx", cgroup: "/system.slice/nginx.service", fds: []string{"/dev/null", "socket:[1004]"}},
		procTestProcess{pid: 40, comm: "liar", fds: []string{"/tmp/socket:[1002]", "pipe:[1002]", "anon_inode:[eventpoll]"}},
		// It held the socket of port 22, but was gone before we read its name.
		procTestProcess{pid: 5, fds: []string{"socket:[1001]"}, withoutIdentity: true},
		procTestProcess{pid: 50, comm: "sshd", cgroup: "/system.slice/ssh.service", fds: []string{"socket:[1001]"}},
	)
	ports, warnings := portsTestRead(t, root)
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	nginx := model.Port{Proto: "tcp", Address: "192.0.2.10", Port: 80, Process: "nginx", PID: 9, User: me.Username, Unit: "nginx.service"}
	if got := portsTestFind(t, ports, "tcp", 80); got != nginx {
		t.Errorf("the lowest PID must win: got %+v, want %+v", got, nginx)
	}
	if got := portsTestFind(t, ports, "tcp", 22); got.Process != "sshd" || got.PID != 50 {
		t.Errorf("a vanished process must be passed over: got %+v", got)
	}
	if got := portsTestFind(t, ports, "tcp", 3306); got.Process != "" || got.PID != 0 {
		t.Errorf("a file name must not pass for a socket: got %+v", got)
	}
	if len(warnings) != 0 {
		t.Errorf("a vanished process is not worth a warning: %q", warnings)
	}
}

func TestReadPortsMisleadingOwners(t *testing.T) {
	root := portsTestTree(t,
		procTestProcess{pid: 50, comm: "sshd", cgroup: "/system.slice/ssh.service", fds: []string{"socket:[1001]"}},
		// A user named their own unit after a system service.
		procTestProcess{pid: 60, comm: "nginx", cgroup: "/user.slice/user-1000.slice/user@1000.service/app.slice/nginx.service", fds: []string{"socket:[1004]"}},
	)
	// systemd keeps the socket that it opened for sshd.
	procTestLink(t, "socket:[1001]", filepath.Join(root, "1/fd/7"))
	ports, _ := portsTestRead(t, root)
	if got := portsTestFind(t, ports, "tcp", 22); got.Process != "sshd" || got.Unit != "ssh.service" {
		t.Errorf("systemd hides the service: got %+v", got)
	}
	if got := portsTestFind(t, ports, "tcp", 80); got.Unit != "user-1000.slice" {
		t.Errorf("a user's unit passes for a system service: got %+v", got)
	}
}

func TestReadPortsOneWarningForUnreadableProcesses(t *testing.T) {
	root := portsTestTree(t,
		procTestProcess{pid: 7, comm: "a", fds: []string{"socket:[1001]"}},
		procTestProcess{pid: 8, comm: "b", fds: []string{"socket:[1002]"}})
	procTestForbid(t, filepath.Join(root, "7/fd"))
	procTestForbid(t, filepath.Join(root, "8/fd"))
	ports, warnings := portsTestRead(t, root)
	if len(warnings) != 1 {
		t.Errorf("want one warning, got %q", warnings)
	}
	if got := portsTestFind(t, ports, "tcp", 22); got.Process != "" {
		t.Errorf("got %+v", got)
	}
}

func TestReadPortsUnreadableTables(t *testing.T) {
	root := portsTestTree(t)
	for _, proto := range []string{"tcp", "tcp6"} { // no tcp6 only means no IPv6
		if err := os.Remove(filepath.Join(root, "self/net", proto)); err != nil {
			t.Fatal(err)
		}
	}
	ports, warnings := portsTestRead(t, root)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "tcp ") {
		t.Errorf("want one warning about tcp, got %q", warnings)
	}
	portsTestFind(t, ports, "udp", 53)
}

func TestReadPortsBrokenLine(t *testing.T) {
	root := portsTestTree(t)
	path := filepath.Join(root, "self/net/tcp")
	content, _ := os.ReadFile(path)
	titles, rest, _ := strings.Cut(string(content), "\n")
	procTestFile(t, path, titles+"\n 0: secret 0A\n"+rest)
	ports, warnings := portsTestRead(t, root)
	portsTestFind(t, ports, "tcp", 3306)
	if len(warnings) != 1 || strings.Contains(warnings[0], "secret") {
		t.Errorf("want one warning without file content, got %q", warnings)
	}
}

func TestReadPortsSocketFlood(t *testing.T) {
	root := portsTestTree(t)
	table := strings.Builder{}
	table.WriteString("titles\n")
	for i := range portsMaxSockets + 10 {
		fmt.Fprintf(&table, "0: %08X:1F90 00000000:0000 07 0:0 0:0 0 0 0 1\n", i)
	}
	procTestFile(t, filepath.Join(root, "self/net/udp"), table.String())
	ports, warnings := portsTestRead(t, root)
	portsTestFind(t, ports, "tcp", 22)
	if len(ports) > portsMaxSockets+10 || len(warnings) != 1 {
		t.Errorf("%d ports, warnings %q", len(ports), warnings)
	}
}

func TestReadPortsWrongNetwork(t *testing.T) {
	root := portsTestTree(t)
	if err := os.Remove(filepath.Join(root, "self/ns/net")); err != nil {
		t.Fatal(err)
	}
	procTestLink(t, "net:[2]", filepath.Join(root, "self/ns/net"))
	if ports, warnings := portsTestRead(t, root); len(ports) != 0 || len(warnings) != 1 {
		t.Errorf("got %v, %q", ports, warnings)
	}
}

func TestReadPortsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := readPorts(ctx, portsTestTree(t)); err == nil {
		t.Error("a cancelled scan must not look complete")
	}
}

// The only test on the real /proc.
func TestReadPortsRealListener(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ports, _ := portsTestRead(t, "/proc")
	got := portsTestFind(t, ports, "tcp", listener.Addr().(*net.TCPAddr).Port)
	if got.Address != "127.0.0.1" || got.PID != os.Getpid() || got.Process == "" || got.User == "" {
		t.Errorf("got %+v", got)
	}
}

func FuzzProcNetLine(f *testing.F) {
	for _, name := range []string{"tcp", "tcp6", "udp"} {
		content, err := os.ReadFile(filepath.Join("testdata/procnet", name))
		if err != nil {
			f.Fatal(err)
		}
		for line := range strings.Lines(string(content)) {
			f.Add(line)
		}
	}
	f.Fuzz(func(t *testing.T, line string) {
		socket, err := parseProcNetLine(line)
		if err == nil && !socket.local.IsValid() {
			t.Errorf("accepted %q without a valid address", line)
		}
	})
}

func TestReadPortsOwnerSearchTooLong(t *testing.T) {
	old := portsOwnerTime
	t.Cleanup(func() { portsOwnerTime = old })
	portsOwnerTime = 0
	ports, warnings := portsTestRead(t, portsTestTree(t))
	if len(ports) == 0 || len(warnings) != 1 {
		t.Errorf("want the ports and one warning, got %d ports, %q", len(ports), warnings)
	}
}
