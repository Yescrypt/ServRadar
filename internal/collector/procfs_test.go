package collector

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	procTestHostMount = "mnt:[1]"
	procTestHostPID   = "pid:[1]"
)

// procTestProcess describes one process of a fake /proc.
type procTestProcess struct {
	pid             int
	comm, cgroup    string
	exe, maps       string
	mountNS, pidNS  string   // empty: the same as PID 1
	uid             string   // empty: the user of the test
	fds             []string // link targets
	withoutIdentity bool     // exits after its open files were listed
}

// procTestTree builds a fake /proc with PID 1 and an empty network.
func procTestTree(t *testing.T, processes ...procTestProcess) string {
	t.Helper()
	root := t.TempDir()
	procTestLink(t, "net:[1]", filepath.Join(root, "self/ns/net"))
	procTestLink(t, "self/net", filepath.Join(root, "net"))
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		procTestFile(t, filepath.Join(root, "self/net", proto), "titles\n")
	}
	procTestFile(t, filepath.Join(root, "uptime"), "not a process\n")
	first := procTestProcess{pid: 1, comm: "systemd", cgroup: "/init.scope", exe: "/usr/lib/systemd/systemd"}
	for _, process := range append([]procTestProcess{first}, processes...) {
		procTestAdd(t, root, process)
	}
	return root
}

func procTestAdd(t *testing.T, root string, p procTestProcess) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(p.pid))
	if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i, target := range p.fds {
		procTestLink(t, target, filepath.Join(dir, "fd", strconv.Itoa(i)))
	}
	if p.withoutIdentity {
		return
	}
	procTestFile(t, filepath.Join(dir, "comm"), p.comm+"\n")
	procTestFile(t, filepath.Join(dir, "cgroup"), "0::"+p.cgroup+"\n")
	procTestFile(t, filepath.Join(dir, "maps"), p.maps)
	uid := procTestOr(p.uid, strconv.Itoa(os.Getuid()))
	procTestFile(t, filepath.Join(dir, "status"), "Name:\tx\nUid:"+strings.Repeat("\t"+uid, 4)+"\n")
	procTestLink(t, "net:[1]", filepath.Join(dir, "ns/net"))
	procTestLink(t, procTestOr(p.mountNS, procTestHostMount), filepath.Join(dir, "ns/mnt"))
	procTestLink(t, procTestOr(p.pidNS, procTestHostPID), filepath.Join(dir, "ns/pid"))
	if p.exe != "" { // kernel threads have none
		procTestLink(t, p.exe, filepath.Join(dir, "exe"))
	}
}

func procTestOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func procTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func procTestLink(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// procTestForbid makes a file or folder unreadable. Root ignores such rights.
func procTestForbid(t *testing.T, path string) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o755) })
}

func TestProcPIDsSortsByNumber(t *testing.T) {
	root := procTestTree(t, procTestProcess{pid: 10}, procTestProcess{pid: 9})
	pids, err := procPIDs(root)
	if want := []int{1, 9, 10}; err != nil || !slices.Equal(pids, want) {
		t.Errorf("got %v, %v, want %v", pids, err, want)
	}
}

func TestProcNameIsCleaned(t *testing.T) {
	root := procTestTree(t, procTestProcess{pid: 5, comm: "a\x1b[31m\nb"})
	process, err := procOpen(root, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer process.close()
	if name, err := process.name(); err != nil || name != "a[31mb" {
		t.Errorf("got %q, %v", name, err)
	}
}

func TestProcUnit(t *testing.T) {
	cases := []struct{ name, content, want string }{
		{"v2", "0::/system.slice/nginx.service\n", "nginx.service"},
		{"v2 with a group below the unit", "0::/system.slice/systemd-udevd.service/udev\n", "systemd-udevd.service"},
		{"v1", "12:pids:/system.slice/a.service\n1:name=systemd:/system.slice/ssh.service\n0::/\n", "ssh.service"},
		{"colon in the name", "0::/system.slice/app@a:b.service\n", "app@a:b.service"},
		{"name chosen inside a delegated unit", "0::/system.slice/app.service/ssh.service\n", "app.service"},
		{"docker", "0::/system.slice/docker-0123456789ab.scope\n", "docker-0123456789ab.scope"},
		{"docker without systemd", "0::/docker/0123456789ab\n", ""},
		{"socket", "0::/system.slice/ssh.socket\n", "ssh.socket"},
		{"removed unit", "0::/system.slice/old.service (deleted)\n", "old.service"},
		{"hostile name", "0::/user.slice/\x1b[31mx\u202e.service\n", "[31mx.service"},
		{"kernel thread", "0::/\n", ""},
		{"empty", "", ""},
		{"broken", "0:\n::\nservice\n", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := procUnit(procCgroupPath(c.content)); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}
