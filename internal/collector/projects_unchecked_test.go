package collector

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/config"
	"github.com/Yescrypt/serverqalqon/internal/model"
)

// missed reads and compares the places that were not checked.
func (h *projectTestHost) missed(want ...string) ([]model.Project, []string) {
	h.t.Helper()
	projects, warnings := h.read()
	if !slices.Equal(h.unchecked, want) {
		h.t.Errorf("unchecked %q, want %q\nwarnings %q", h.unchecked, want, warnings)
	}
	return projects, warnings
}

// projectTestRemote is a line of mountinfo for a file system that is not read.
func projectTestRemote(id int, point string) string {
	return fmt.Sprintf("%d 10 0:%d / %s rw - fuse.x x rw\n", id, id, point)
}

func TestUncheckedWholeScan(t *testing.T) {
	h := projectTestNew(t)
	h.project("/srv/a")
	h.project("/srv/b")
	h.missed()
	limits := map[string]func(*testing.T){
		"projects": func(t *testing.T) { projectTestSet(t, &projectMaxCount, 1) },
		"packages": func(t *testing.T) { projectTestSet(t, &projectMaxPackages, 1) },
		"bytes":    func(t *testing.T) { projectTestSet(t, &projectMaxBytes, projectPackageJSON+20) },
		"entries":  func(t *testing.T) { projectTestSet(t, &projectMaxEntries, 3) },
		"time":     func(t *testing.T) { projectTestSet(t, &projectsTime, time.Nanosecond) },
	}
	for name, set := range limits {
		t.Run(name, func(t *testing.T) {
			set(t)
			h.missed(":/", "*:/")
		})
	}
	h.settings("[projects]\nexclude = [\"/srv\"\n")
	h.missed(":/", "*:/")
	h.settings("")
	h.mounts(1, "broken\n")
	h.missed(":/", "*:/")
}

func TestUncheckedContainers(t *testing.T) {
	odd := projectTestContainerProcess(51, strings.Repeat("d", 64))
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID), odd)
	app := filepath.Join(h.container(projectTestID, "shop", "/app", 50), "app")
	projectTestNode(t, app)
	// Trouble with a detail of a container does not hide one.
	projectTestNode(t, filepath.Join(h.container(strings.Repeat("d", 64), "odd", "/app", 51), "app"))
	h.containers[strings.Repeat("d", 64)] = strings.Replace(h.containers[strings.Repeat("d", 64)], `"State"`,
		`"NetworkSettings":{"Ports":{"x/tcp":[{"HostPort":"y"}]}},"State"`, 1)
	if _, warnings := h.missed(); len(warnings) != 1 {
		t.Errorf("warnings %q", warnings)
	}
	procTestFile(t, filepath.Join(app, "data/f"), "")
	h.mounts(50, projectTestRemote(11, "/app/data"))
	h.missed("shop:/app/data")
	h.mounts(50, "")

	h.containers[strings.Repeat("e", 64)] = `{"Name":"/old","State":{"Status":"exited","Pid":0}}`
	h.missed("old:/")
	h.containers[strings.Repeat("e", 64)] = `{"Name":"/new","State":{"Status":"running","Pid":50}}` // not its process
	h.missed("new:/")
	h.containers[strings.Repeat("e", 64)] = `not JSON`
	h.missed("*:/")
	delete(h.containers, strings.Repeat("e", 64))
	h.containers["odd id"] = `{}`
	h.missed("*:/")
	delete(h.containers, "odd id")

	if err := os.RemoveAll(app); err != nil {
		t.Fatal(err)
	}
	h.missed("shop:/") // node is there, but no project

	h.docker = dockerTestHandler(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "?") })
	h.missed("*:/")
	h.docker = filepath.Join(t.TempDir(), "none")
	h.missed() // no Docker, no containers
}

func TestUncheckedFolders(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 20, comm: "node", exe: "/usr/bin/node", cgroup: "/a.service"})
	h.process(20, "/data/fuse/app/dist", 1)
	h.project("/srv/part")
	h.project("/srv/a\x01b/c")
	h.project("/srv/nfs/x")
	h.project("/srv/private")
	h.settings("[projects]\nexclude = [\"/srv/private\"]\n")
	h.mounts(1, projectTestRemote(11, "/srv/nfs")+projectTestRemote(12, "/data/fuse")+
		projectTestRemote(13, "/srv/part/node_modules")+projectTestRemote(14, "/srv/private")+projectTestRemote(15, "/srv/a\x01b/c"))
	h.missed(":/data/fuse", ":/srv") // the odd path becomes its parent, which holds the others
	h.mounts(1, projectTestRemote(11, "/srv/nfs")+projectTestRemote(12, "/data/fuse")+
		projectTestRemote(13, "/srv/part/node_modules")+projectTestRemote(14, "/srv/private"))
	h.missed(":/data/fuse", ":/srv/nfs", ":/srv/part")
	h.mounts(1, projectTestRemote(11, "/home"))
	h.missed(":/home")
}

// A disk that is not mounted takes its projects away for a while.
func TestUncheckedMissingDisk(t *testing.T) {
	h := projectTestNew(t)
	h.project("/srv/a")
	h.missed() // no /home, /opt and /var/www: nothing can be there
	procTestLink(t, "/mnt/disk/www", filepath.Join(h.root, "var/www"))
	procTestFile(t, filepath.Join(h.root, "mnt/other"), "")
	procTestLink(t, "/mnt/homes", filepath.Join(h.root, "home"))
	h.settings("[projects]\npaths = [\"/data/sites\"]\n")
	h.missed(":/data", ":/mnt/disk", ":/mnt/homes") // see TestProjectsSources for the warning
}

func TestUncheckedLinks(t *testing.T) {
	h := projectTestNew(t)
	h.project("/var/www/shop/releases/12/web")
	h.project("/var/www/blog/releases/7")
	procTestLink(t, "releases/12", filepath.Join(h.root, "var/www/shop/current"))
	procTestLink(t, "releases/7", filepath.Join(h.root, "var/www/blog/current"))
	// A user must not make it look as if somebody else's place was checked.
	procTestLink(t, "/var/www/shop/releases", filepath.Join(h.root, "home/evil/a"))
	projects, _ := h.missed()
	if got := projectTestPaths(projects); !slices.Equal(got, []string{"/var/www/blog/current", "/var/www/shop/current/web"}) {
		t.Fatalf("got %q", got)
	}
	// The link leads below the folder that cannot be read, or to one above it.
	h.mounts(1, projectTestRemote(11, "/var/www/shop/releases")+projectTestRemote(12, "/var/www/blog/releases/7/node_modules/dep"))
	h.missed(":/var/www/shop/current", ":/var/www/shop/releases")
	h.mounts(1, projectTestRemote(11, "/var/www/shop/releases/12/web"))
	h.missed(":/var/www/shop/current/web", ":/var/www/shop/releases/12/web")
}

// One user makes thousands of folders that cannot be read. The place of another
// user must stay in the answer, and the answer must stay small.
func TestUncheckedHostileUser(t *testing.T) {
	h := projectTestNew(t)
	var mounts strings.Builder
	for i := range 3000 {
		name := fmt.Sprintf("/home/evil/%d/%s", i%50, strings.Repeat("x", 200)+fmt.Sprint(i))
		procTestFile(t, filepath.Join(h.root, name, "f"), "")
		mounts.WriteString(projectTestRemote(20+i, name))
	}
	procTestFile(t, filepath.Join(h.root, "home/victim/shop/data/f"), "")
	h.project("/srv/shop")
	mounts.WriteString(projectTestRemote(11, "/home/victim/shop/data") + projectTestRemote(12, "/srv/shop/node_modules"))
	h.mounts(1, mounts.String())
	h.read()
	if len(h.unchecked) > projectMaxUnchecked {
		t.Errorf("%d places", len(h.unchecked))
	}
	for _, want := range []string{":/home/victim/shop/data", ":/srv/shop"} {
		if !slices.Contains(h.unchecked, want) {
			t.Errorf("%s is not in %.300q", want, h.unchecked)
		}
	}
	for _, place := range h.unchecked {
		if place == ":/" || place == ":/home" {
			t.Errorf("%s: evil made others unchecked", place)
		}
	}
}

func TestProjectMissed(t *testing.T) {
	host := &projectSpace{}
	started := time.Now()
	for name, form := range map[string]string{
		"one folder": "/home/evil/%d", "one in each": "/home/evil/%d/a/b/c", "no parent": "/%d/x",
		"odd names": "/home/evil/\x01%d/x", "long names": "/home/evil/%d/" + strings.Repeat("y", 5000),
	} {
		missed, added := projectMissed{}, []projectPlace{}
		for i := range 20_000 {
			added = append(added, projectPlace{host, fmt.Sprintf(form, i)})
		}
		added = append(added, projectPlace{host, "/srv/shop"}, projectPlace{host, "relative/x"}, projectPlace{host, ""})
		for _, place := range added {
			missed.add(place)
			if len(missed) >= 2*projectMaxUnchecked {
				t.Fatalf("%s: %d places in memory", name, len(missed))
			}
		}
		missed.shrink()
		for _, place := range added {
			if path.IsAbs(place.path) && !missed.covers(place) {
				t.Fatalf("%s: %.50q was lost", name, place.path)
			}
		}
		if len(missed) > projectMaxUnchecked {
			t.Errorf("%s: %d places", name, len(missed))
		}
	}
	missed := projectMissed{}
	for i := range 1000 {
		missed.add(projectPlace{&projectSpace{container: model.Container{ID: fmt.Sprint(i), Name: fmt.Sprint(i)}}, "/"})
	}
	if missed.shrink(); len(missed) != 1 || missed.covers(projectPlace{host, "/"}) || !missed.covers(projectPlace{projectEveryContainer, "/x"}) {
		t.Errorf("containers: %d places", len(missed))
	}
	if took := time.Since(started); took > 20*time.Second {
		t.Errorf("took %v", took)
	}
}

// The walk of a source hangs. Nobody may touch it then, so its top must do.
func TestUncheckedStuck(t *testing.T) {
	projectTestSet(t, &projectTurnTime, time.Nanosecond)
	h := projectTestNew(t)
	h.project("/srv/a")
	host, err := projectOpenHost(h.proc)
	if err != nil {
		t.Fatal(err)
	}
	for top, want := range map[string]string{"/srv": "/srv", "": "/"} {
		for try := 0; ; try++ { // the goroutine can be faster than the clock
			scan := &projectScan{settings: config.Projects{}, host: host, folders: map[projectPlace]*projectFolder{},
				links: map[*projectSpace]map[string]string{}, warnings: map[any][]string{}, missed: projectMissed{}}
			source := &projectSource{name: "x", top: top, walk: &projectWalk{space: host, queue: []*projectStep{{name: "/srv"}}}}
			scan.turn(t.Context(), source)
			if len(scan.missed) == 0 && try < 1000 {
				continue
			}
			if got := scan.unchecked(); len(got) != 1 || got[0].Path != want {
				t.Errorf("top %q: got %v", top, got)
			}
			break
		}
	}
}

func TestProjectsIncomplete(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 20, comm: "python3", exe: "/usr/bin/python3.12", cgroup: "/a.service", uid: "4242",
		maps: servicesTestMap("r--p", "/home/evil/x/lib/python3.12/site-packages/_x.so")},
		procTestProcess{pid: 21, comm: "python3", exe: "/usr/bin/python3.12", cgroup: "/a.service", uid: "0",
			maps: servicesTestMap("r--p", "/data/gone/lib/python3.12/site-packages/_x.so")})
	h.process(20, "/srv/foreign", 1)
	h.process(21, "/srv/gone", 1)
	for _, name := range []string{"foreign", "gone", "pinned"} {
		procTestFile(t, filepath.Join(h.root, "srv", name, "requirements.txt"), "flask==1.0\n")
	}
	h.project("/srv/good")
	h.project("/srv/git")
	procTestFile(t, filepath.Join(h.root, "srv/git/node_modules/.package-lock.json"), `{"packages":{"node_modules/dep":{"version":"1.0.0"},
		"node_modules/g":{"version":"git+ssh://git@github.com/x/y.git"}}}`)
	h.project("/srv/broken")
	procTestFile(t, filepath.Join(h.root, "srv/broken/node_modules/.package-lock.json"), "{")
	procTestFile(t, filepath.Join(h.root, "srv/broken/node_modules/a/package.json"), `{"name":"a","version":"1.0.0"}`)
	procTestFile(t, filepath.Join(h.root, "srv/unknown/package.json"), "{}")
	want := map[string]bool{"foreign": true, "gone": true, "pinned": false, "good": false, "git": false, "broken": true, "unknown": true}
	projects, warnings := h.missed()
	for _, p := range projects {
		if p.Incomplete != want[p.Name] {
			t.Errorf("%s: incomplete %v, warnings %q", p.Name, p.Incomplete, warnings)
		}
		delete(want, p.Name)
	}
	if len(want) > 0 || !strings.Contains(strings.Join(warnings, " "), "git: node: 1 packages are not from the npm registry") {
		t.Errorf("missing %v, warnings %q", want, warnings)
	}
}

// The folder is seen on the host and in a container.
func TestProjectsJoinIncomplete(t *testing.T) {
	const good, odd = `{"packages":{"node_modules/dep":{"version":"1.0.0"}}}`, `{"packages":{"node_modules/dep":{"version":"1.0.0"},"node_modules/<b>":{"version":"1"}}}`
	for name, c := range map[string]struct {
		hostFile, host, container string
		incomplete                bool
		missed                    []string
	}{
		"both good":             {"node_modules/.package-lock.json", good, good, false, nil},
		"host incomplete":       {"node_modules/.package-lock.json", odd, good, true, []string{":/srv/shop"}},
		"container incomplete":  {"node_modules/.package-lock.json", good, odd, true, []string{":/srv/shop"}},
		"lock dropped":          {"package-lock.json", good, good, false, nil},
		"broken lock dropped":   {"package-lock.json", odd, good, false, nil},
		"lock dropped, missing": {"package-lock.json", good, odd, true, []string{":/srv/shop"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := projectTestNew(t, projectTestContainerProcess(50, projectTestID))
			app := filepath.Join(h.container(projectTestID, "shop", "/app", 50), "app")
			h.mounts(50, "11 10 8:1 /srv/shop /app rw - ext4 /dev/sda1 rw\n")
			// The manifests differ, so Indirect does. It must not make two projects.
			procTestFile(t, filepath.Join(h.root, "srv/shop/package.json"), `{"dependencies":{"dep":"1"}}`)
			procTestFile(t, filepath.Join(h.root, "srv/shop", c.hostFile), c.host)
			procTestFile(t, filepath.Join(app, "package.json"), "{}")
			procTestFile(t, filepath.Join(app, "node_modules/.package-lock.json"), c.container)
			projects, _ := h.missed(c.missed...)
			if len(projects) != 1 || projects[0].Path != "/app" || projects[0].Incomplete != c.incomplete {
				t.Fatalf("got %+v", projects)
			}
			if merged := c.hostFile != "package-lock.json"; projects[0].Packages[0].Indirect == merged {
				t.Errorf("indirect must be certain in both places: %+v", projects[0].Packages)
			}
		})
	}
}

func TestProjectsSwarm(t *testing.T) {
	task := func(letter string) string { return "web.1." + strings.Repeat(letter, 25) }
	first, second := projectTestID, strings.Repeat("d", 64)
	h := projectTestNew(t, projectTestContainerProcess(50, first))
	projectTestNode(t, filepath.Join(h.container(first, task("a"), "/app", 50), "app"))
	before, _ := h.missed()

	// During an update both tasks run.
	procTestAdd(t, h.proc, projectTestContainerProcess(51, second))
	projectTestNode(t, filepath.Join(h.container(second, task("b"), "/app", 51), "app"))
	both, _ := h.missed()
	if len(before) != 1 || len(both) != 2 || both[0].ID != before[0].ID || both[1].ID == before[0].ID || both[1].Name != task("b") {
		t.Fatalf("before %+v\nboth %+v", before, both)
	}

	// Swarm keeps the old one, but the service was checked.
	h.containers[first] = fmt.Sprintf(`{"Name":"/%s","State":{"Status":"exited","Pid":0}}`, task("a"))
	after, _ := h.missed()
	if len(after) != 1 || after[0].ID != before[0].ID || after[0].Name != task("b") {
		t.Errorf("after %+v", after)
	}

	// Without a running one nothing is known, and the old name does not help.
	h.containers[second] = fmt.Sprintf(`{"Name":"/%s","State":{"Status":"exited","Pid":0}}`, task("b"))
	h.missed("*:/")
}

func TestProjectStableName(t *testing.T) {
	id := strings.Repeat("k3j9x", 5)
	long := strings.Repeat("s", 60)
	for name, want := range map[string]string{
		"web.1." + id: "web.1", "my.stack_web.12." + id: "my.stack_web.12", "web." + id + "." + id: "web." + id,
		"web": "web", "web.1": "web.1", "web." + id: "web." + id, "web.1." + id + "x": "web.1." + id + "x",
		"web.1." + strings.ToUpper(id): "web.1." + strings.ToUpper(id), "web.x." + id: "web.x." + id,
		model.CleanName(long + ".1." + id):          long + ".1",
		model.CleanName(long + "." + id + "." + id): model.CleanName(long + "." + id + "." + id), // the node is cut, the task is gone
	} {
		if got := projectStableName(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestDockerWarnings(t *testing.T) {
	if errDockerMissing.Error() != "docker: not installed" || errDockerNotRunning.Error() != "docker: not running" {
		t.Error("the texts are used by the bot")
	}
}

func TestUncheckedTooManyHomes(t *testing.T) {
	h := projectTestNew(t)
	for i := range projectMaxHomes + 1 {
		procTestFile(t, filepath.Join(h.root, "home", fmt.Sprint(i), "f"), "")
	}
	h.missed(":/home")
}

func TestUncheckedContainerEnvironment(t *testing.T) {
	h := projectTestNew(t, projectTestContainerProcess(50, projectTestID))
	root := h.container(projectTestID, "api", "/app", 50)
	projectTestNode(t, filepath.Join(root, "app"))
	h.missed()
	procTestFile(t, filepath.Join(root, "usr/local/f"), "")
	h.mounts(50, projectTestRemote(11, "/usr/local"))
	h.missed("api:/")
}

// The first visit found only a lock file. The second, with the environment of
// a process, fails: what the first one found is not all.
func TestProjectsSecondVisitFails(t *testing.T) {
	h := projectTestNew(t)
	procTestFile(t, filepath.Join(h.root, "srv/api/requirements.txt"), "flask==1.0\n")
	host, err := projectOpenHost(h.proc)
	if err != nil {
		t.Fatal(err)
	}
	defer host.root.Close()
	scan := &projectScan{host: host, folders: map[projectPlace]*projectFolder{}, links: map[*projectSpace]map[string]string{},
		warnings: map[any][]string{}, missed: projectMissed{}}
	place := projectPlace{host, "/srv/api"}
	scan.visit(t.Context(), &projectSource{}, place, projectEnv{})
	if err := os.RemoveAll(filepath.Join(h.root, "srv/api")); err != nil {
		t.Fatal(err)
	}
	scan.visit(t.Context(), &projectSource{processes: true}, place, projectEnv{"/data/env", "0"})
	if projects := scan.build(); len(projects) != 1 || !projects[0].Incomplete || !scan.missed.covers(place) {
		t.Errorf("got %+v, missed %v", projects, scan.unchecked())
	}
}

// The bot must not call a project solved when only its process has stopped.
func TestProjectsOnlyRunning(t *testing.T) {
	h := projectTestNew(t, procTestProcess{pid: 50, comm: "node", exe: "/usr/bin/node"}, procTestProcess{pid: 51, comm: "node", exe: "/usr/bin/node"})
	h.project("data/app")
	h.project("srv/shop")
	h.process(50, "/data/app", 100)
	h.process(51, "/srv/shop", 100)
	projects, _ := h.read()
	if len(projects) != 2 {
		t.Fatalf("got %+v", projects)
	}
	for _, p := range projects {
		if p.OnlyRunning != (p.Path == "/data/app") {
			t.Errorf("%s: %v", p.Path, p.OnlyRunning)
		}
	}
}

// The bot has to know it from the same answer, see assess.Server.NoDocker.
func TestProjectsTellThatDockerIsMissing(t *testing.T) {
	h := projectTestNew(t)
	h.docker = filepath.Join(t.TempDir(), "none")
	if _, warnings := h.read(); !slices.Contains(warnings, WarnDockerMissing) || len(h.unchecked) != 0 {
		t.Errorf("%q, unchecked %q", warnings, h.unchecked)
	}
}

// In a folder where everybody may write, a link must not give the project of
// one user the name of another. Only root can make files of other users.
func TestProjectsLinkOfAnotherUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const victim, stranger = 1001, 1002
	for _, test := range []struct {
		link, holder int
		want         string
	}{
		{stranger, 0, "/srv/apps/shop"},
		{victim, 0, "/srv/apps/aaa"},
		{0, 0, "/srv/apps/aaa"},
		{stranger, stranger, "/srv/apps/aaa"}, // the folder is theirs anyway
	} {
		h := projectTestNew(t)
		h.project("srv/apps/shop")
		apps := filepath.Join(h.root, "srv/apps")
		procTestLink(t, "shop", filepath.Join(apps, "aaa"))
		for name, uid := range map[string]int{"shop": victim, "aaa": test.link, ".": test.holder} {
			if err := os.Lchown(filepath.Join(apps, name), uid, uid); err != nil {
				t.Fatal(err)
			}
		}
		if projects, _ := h.read(); !slices.Equal(projectTestPaths(projects), []string{test.want}) {
			t.Errorf("link of %d in a folder of %d: %v", test.link, test.holder, projectTestPaths(projects))
		}
	}
}
