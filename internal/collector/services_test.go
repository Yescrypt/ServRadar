package collector

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

func servicesTestMap(perms, path string) string {
	return "7f0000000000-7f0000001000 " + perms + " 00000000 08:02 173521                     " + path + "\n"
}

func servicesTestRead(t *testing.T, root string) ([]model.Service, []string) {
	t.Helper()
	services, warnings, err := readServices(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if services == nil || warnings == nil {
		t.Error("nil would become null in JSON")
	}
	return services, warnings
}

func TestReadServicesGroupsByUnit(t *testing.T) {
	ssl := servicesTestMap("r-xp", "/usr/lib/libssl.so.3 (deleted)")
	root := procTestTree(t,
		procTestProcess{pid: 20, cgroup: "/system.slice/nginx.service", exe: "/usr/sbin/nginx (deleted)", maps: ssl + ssl},
		procTestProcess{pid: 21, cgroup: "/system.slice/nginx.service", exe: "/usr/sbin/nginx (deleted)", maps: ssl},
		procTestProcess{pid: 22, cgroup: "/system.slice/cron.service", exe: "/usr/sbin/cron"},
		procTestProcess{pid: 23, cgroup: "/", exe: "/opt/tool/run (deleted)"},
		procTestProcess{pid: 24, cgroup: "/"}, // kernel thread
		// Both names are chosen by the user and must not pass for system units.
		procTestProcess{pid: 25, cgroup: "/user.slice/user-1000.slice/user@1000.service/app.slice/nginx.service", exe: "/usr/bin/a (deleted)"},
		procTestProcess{pid: 26, cgroup: "/user.slice/user-1000.slice/session-3.scope", exe: "/usr/bin/b (deleted)"},
	)
	services, warnings := servicesTestRead(t, root)
	want := []model.Service{
		{Unit: "", Files: []string{"/opt/tool/run"}},
		{Unit: "nginx.service", Files: []string{"/usr/lib/libssl.so.3", "/usr/sbin/nginx"}},
		{Unit: "user-1000.slice", Files: []string{"/usr/bin/a", "/usr/bin/b"}},
	}
	if !reflect.DeepEqual(services, want) || len(warnings) != 0 {
		t.Errorf("got  %v, %q\nwant %v", services, warnings, want)
	}
}

func TestReadServicesContainers(t *testing.T) {
	const other = "mnt:[2]"
	cases := []struct {
		name, mountNS, pidNS, cgroup string
		reported                     bool
	}{
		{"plain service", "", "", "/system.slice/a.service", true},
		{"service with PrivateTmp", other, "", "/system.slice/a.service", true},
		{"sandboxed service in its own slice", other, "", "/shop.slice/a.service", true},
		{"docker", other, "pid:[2]", "/system.slice/docker-0123.scope", false},
		{"docker with --pid=host", other, "", "/system.slice/docker-0123.scope", false},
		{"docker with --pid=host, no systemd", other, "", "/docker/0123", false},
		{"systemd inside docker", other, "pid:[2]", "/system.slice/docker-0123.scope/system.slice/ssh.service", false},
		{"kubernetes with hostPID", other, "", "/kubepods.slice/cri-containerd-0123.scope", false},
		{"nspawn", other, "pid:[2]", "/machine.slice/systemd-nspawn@a.service/payload", false},
		{"browser sandbox", "", "pid:[2]", "/user.slice/user-1000.slice/session-3.scope", true},
		{"user faking /usr with unshare", other, "", "/user.slice/user-1000.slice/user@1000.service/ssh.service", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := procTestTree(t, procTestProcess{
				pid: 20, cgroup: c.cgroup, exe: "/usr/bin/app (deleted)", mountNS: c.mountNS, pidNS: c.pidNS})
			services, warnings := servicesTestRead(t, root)
			if len(services) == 1 != c.reported || len(warnings) != 0 {
				t.Errorf("got %v, %q", services, warnings)
			}
		})
	}
}

func TestReadServicesUnknownHost(t *testing.T) {
	for _, namespace := range []string{"mnt", "pid"} {
		root := procTestTree(t, procTestProcess{pid: 20, cgroup: "/a.service", exe: "/usr/bin/app (deleted)"})
		if err := os.Remove(filepath.Join(root, "1/ns", namespace)); err != nil {
			t.Fatal(err)
		}
		if services, warnings := servicesTestRead(t, root); len(services) != 0 || len(warnings) != 1 {
			t.Errorf("%s: got %v, %q", namespace, services, warnings)
		}
	}
}

func TestReadServicesUnreadableProcesses(t *testing.T) {
	app := procTestProcess{pid: 20, cgroup: "/system.slice/a.service", exe: "/usr/bin/app (deleted)"}
	other := app
	other.pid = 21
	root := procTestTree(t, app, other, procTestProcess{pid: 22, withoutIdentity: true})
	procTestForbid(t, filepath.Join(root, "20/maps"))
	procTestForbid(t, filepath.Join(root, "21/maps"))
	services, warnings := servicesTestRead(t, root)
	if len(services) != 1 || len(warnings) != 1 {
		t.Errorf("want what was found and one warning, got %v, %q", services, warnings)
	}
}

func TestReadServicesHugeMaps(t *testing.T) {
	first := servicesTestMap("r-xp", "/usr/lib/libssl.so.3 (deleted)")
	filler := servicesTestMap("rw-p", "/usr/share/data")
	root := procTestTree(t, procTestProcess{pid: 20, cgroup: "/system.slice/a.service", exe: "/usr/bin/a",
		maps: first + strings.Repeat(filler, servicesMaxMaps/len(filler)+1)})
	services, warnings := servicesTestRead(t, root)
	if len(services) != 1 || len(warnings) != 1 {
		t.Errorf("got %v, %q", services, warnings)
	}
}

func TestReadServicesFileLimit(t *testing.T) {
	var maps [2]string
	for i := range 40 {
		maps[i%2] += servicesTestMap("r-xp", fmt.Sprintf("/usr/lib/lib%02d.so (deleted)", 39-i))
	}
	root := procTestTree(t,
		procTestProcess{pid: 20, cgroup: "/system.slice/a.service", exe: "/usr/bin/a", maps: maps[0]},
		procTestProcess{pid: 21, cgroup: "/system.slice/a.service", exe: "/usr/bin/a", maps: maps[1]})
	services, _ := servicesTestRead(t, root)
	if len(services) != 1 {
		t.Fatalf("got %v", services)
	}
	files := services[0].Files
	if len(files) != servicesMaxFiles || !slices.IsSorted(files) || files[19] != "/usr/lib/lib19.so" {
		t.Errorf("got %q", files)
	}
}

func TestReadServicesCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := readServices(ctx, procTestTree(t)); err == nil {
		t.Error("a cancelled scan must not look complete")
	}
}

func TestServicesParseMapsLine(t *testing.T) {
	cases := []struct{ name, perms, path, want string }{
		{"replaced library", "r-xp", "/usr/lib/libssl.so.3 (deleted)", "/usr/lib/libssl.so.3"},
		{"old /lib", "r-xp", "/lib/x86_64-linux-gnu/libc-2.31.so (deleted)", "/lib/x86_64-linux-gnu/libc-2.31.so"},
		{"spaces", "r-xp", "/opt/my  app/run (deleted)", "/opt/my  app/run"},
		{"newline", "r-xp", `/opt/a\012b (deleted)`, "/opt/ab"},
		{"terminal escape", "r-xp", "/opt/\x1b[2Ja (deleted)", "/opt/[2Ja"},
		{"mark inside the name", "r-xp", "/opt/a (deleted) (deleted)", "/opt/a (deleted)"},
		{"mark in the middle", "r-xp", "/opt/a (deleted)/b", ""},
		{"living library", "r-xp", "/usr/lib/libssl.so.3", ""},
		{"data file", "r--p", "/usr/share/glib-2.0/schemas/gschemas.compiled (deleted)", ""},
		{"temporary", "r-xp", "/tmp/usr/lib/a.so (deleted)", ""},
		{"memfd", "r-xp", "/memfd:/usr/lib/a.so (deleted)", ""},
		{"shared memory", "rwxs", "/SYSV00000000 (deleted)", ""},
		{"device", "rwxs", "/dev/zero (deleted)", ""},
		{"similar folder", "r-xp", "/usrlocal/a (deleted)", ""},
		{"named memory", "r-xp", "[anon:/usr/lib/a.so (deleted)]", ""},
		{"no path", "r-xp", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			line := strings.TrimSuffix(servicesTestMap(c.perms, c.path), "\n")
			if got, replaced := servicesParseMapsLine(line); got != c.want || replaced != (c.want != "") {
				t.Errorf("got %q, %v, want %q", got, replaced, c.want)
			}
		})
	}
}

func FuzzServicesMapsLine(f *testing.F) {
	f.Add(servicesTestMap("r-xp", "/usr/lib/libssl.so.3 (deleted)"))
	f.Add(servicesTestMap("r-xp", `/opt/a\012b (deleted)`))
	f.Add("7f00-7f01 r-xp 0 0:0 0")
	f.Fuzz(func(t *testing.T, line string) {
		path, replaced := servicesParseMapsLine(line)
		if replaced && (!strings.HasPrefix(path, "/") || path != model.CleanName(path)) {
			t.Errorf("unsafe path %q", path)
		}
	})
}

func TestReadServicesBlockingProcess(t *testing.T) {
	old := servicesProcessTime
	t.Cleanup(func() { servicesProcessTime = old })
	servicesProcessTime = 100 * time.Millisecond

	// Opening a FIFO without a writer blocks, like maps of a process whose
	// memory lock is held.
	root := procTestTree(t,
		procTestProcess{pid: 20, cgroup: "/user.slice/user-1000.slice/a.scope", exe: "/usr/bin/a"},
		procTestProcess{pid: 21, cgroup: "/system.slice/b.service", exe: "/usr/bin/b (deleted)"},
	)
	fifo := filepath.Join(root, "20/maps")
	if err := errors.Join(os.Remove(fifo), syscall.Mkfifo(fifo, 0o600)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // let the lost goroutine end
		if writer, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			writer.Close()
		}
	})

	services, warnings := servicesTestRead(t, root)
	if len(services) != 1 || services[0].Unit != "b.service" || len(warnings) != 1 {
		t.Errorf("a blocking process hides others: %v, %q", services, warnings)
	}
}

func TestReadServicesTooLong(t *testing.T) {
	old := servicesTime
	t.Cleanup(func() { servicesTime = old })
	servicesTime = 0
	root := procTestTree(t, procTestProcess{pid: 20, cgroup: "/system.slice/a.service", exe: "/usr/bin/a (deleted)"})
	if services, warnings := servicesTestRead(t, root); len(services) != 0 || len(warnings) != 1 {
		t.Errorf("got %v, %q", services, warnings)
	}
}

func TestReadServicesMainThreadExited(t *testing.T) {
	root := procTestTree(t, procTestProcess{pid: 20, cgroup: "/system.slice/a.service"}) // no exe
	procTestFile(t, filepath.Join(root, "20/stat"), "20 (a) b) Z 1 20")
	thread := filepath.Join(root, "20/task/25")
	procTestFile(t, filepath.Join(thread, "cgroup"), "0::/system.slice/a.service\n")
	procTestFile(t, filepath.Join(thread, "maps"), "")
	procTestLink(t, procTestHostMount, filepath.Join(thread, "ns/mnt"))
	procTestLink(t, "/usr/bin/a (deleted)", filepath.Join(thread, "exe"))
	services, warnings := servicesTestRead(t, root)
	if len(services) != 1 || services[0].Unit != "a.service" || len(warnings) != 0 {
		t.Errorf("got %v, %q", services, warnings)
	}
}
