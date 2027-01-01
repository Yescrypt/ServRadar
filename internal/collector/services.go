package collector

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	servicesMaxMaps  = 8 << 20 // bytes read from one /proc/PID/maps; browsers need about 1 MB
	servicesMaxFiles = 20      // per unit
)

// Variables so that tests can make them small.
var (
	servicesTime        = 60 * time.Second // for all processes
	servicesProcessTime = 2 * time.Second  // for one process
)

// servicesMaxStuck bounds the threads that we lose to processes that block us.
// shortcut: a lost thread stays until its process is gone, restart the
// collector after such a scan if they ever pile up.
const servicesMaxStuck = 20

var errServicesStuck = errors.New("process blocks reading")

// Where packages install programs and libraries. /bin, /sbin and /lib are real
// folders on systems without the merged /usr, and links to /usr elsewhere.
var servicesFolders = []string{"/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/opt/"}

// servicesHost identifies the host by the namespaces of PID 1. The collector's
// own are not used: systemd gives it a private mount namespace.
type servicesHost struct {
	mount, pid string
}

// readServices finds units that still run files replaced by an update: one
// entry per unit.
func readServices(ctx context.Context, procRoot string) ([]model.Service, []string, error) {
	host, err := servicesReadHost(procRoot)
	if err != nil {
		return []model.Service{}, []string{"services: not checked, the namespaces of PID 1 could not be read"}, nil
	}
	pids, err := procPIDs(procRoot)
	if err != nil {
		return nil, nil, err
	}

	units := map[string][]string{}
	complete := true
	stuck := 0
	started := time.Now()
	for _, pid := range pids {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if stuck >= servicesMaxStuck || time.Since(started) > servicesTime {
			complete = false
			break
		}
		found := servicesCheckInTime(procRoot, pid, host)
		if len(found.files) > 0 {
			units[found.unit] = servicesMerge(units[found.unit], found.files)
		}
		if found.err != nil && !procGone(found.err) {
			complete = false
		}
		if errors.Is(found.err, errServicesStuck) {
			stuck++
		}
	}
	warnings := []string{}
	if !complete {
		warnings = append(warnings, "services: some processes could not be checked completely")
	}
	return servicesBuild(units), warnings, nil
}

type servicesFound struct {
	unit  string
	files []string
	err   error
}

// servicesCheckInTime leaves a process behind that blocks us. A user can do
// that: reading maps waits for the process's memory lock, which is held while
// a page is loaded, and the page may come from the user's own file system.
func servicesCheckInTime(procRoot string, pid int, host servicesHost) servicesFound {
	var found servicesFound
	err := finishInTime(servicesProcessTime, func() error {
		found.unit, found.files, found.err = servicesCheckProcess(procRoot, pid, host)
		return nil
	})
	if err != nil {
		return servicesFound{err: err} // work may still be writing to found
	}
	return found
}

// finishInTime runs work, returns its error and gives up on it after the limit.
// A blocked system call cannot be cancelled, so work may go on in the
// background: after an error the caller must not touch anything that work uses.
func finishInTime(limit time.Duration, work func() error) error {
	done := make(chan error, 1) // room for one, so a late answer does not wait
	go func() {
		var err error
		defer func() {
			if value := recover(); value != nil { // the server's recover does not reach here
				err = fmt.Errorf("panic of type %T", value)
			}
			done <- err
		}()
		err = work()
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
		return errServicesStuck
	}
}

func servicesReadHost(procRoot string) (servicesHost, error) {
	first, err := procOpen(procRoot, 1)
	if err != nil {
		return servicesHost{}, err
	}
	defer first.close()
	mount, mountErr := first.namespace("mnt")
	pid, pidErr := first.namespace("pid")
	return servicesHost{mount, pid}, errors.Join(mountErr, pidErr)
}

// servicesCheckProcess returns the replaced files that one process still uses.
// The files are valid even when there is an error: the list is just incomplete.
func servicesCheckProcess(procRoot string, pid int, host servicesHost) (unit string, files []string, err error) {
	process, err := procOpen(procRoot, pid)
	if err != nil {
		return "", nil, err
	}
	defer process.close()
	cgroup, err := process.cgroup()
	if err != nil {
		return "", nil, err
	}
	onHost, err := host.runs(process, cgroup)
	if err != nil || !onHost {
		return "", nil, err
	}
	files, err = servicesReplacedFiles(process)
	return servicesUnit(cgroup), files, err
}

// runs tells host processes from those in containers.
//
// A different mount namespace alone does not mean a container: systemd creates
// one for every service with PrivateTmp, ProtectSystem and the like, which is
// more than half of the services on a usual server. Such a service still shares
// the PID namespace with PID 1 and lives in a .service cgroup of the system. A
// container has its own PID namespace or, with "docker run --pid=host", a
// cgroup that is not a .service.
//
// shortcut: a --pid=host container started inside a unit's own cgroup (podman
// quadlet) passes as that unit; compare root filesystems if this ever matters.
func (h servicesHost) runs(process procProcess, cgroup string) (bool, error) {
	mount, err := process.namespace("mnt")
	if err != nil || mount == h.mount {
		return err == nil, err
	}
	pid, err := process.namespace("pid")
	// Users can create mount namespaces too, and show any path in them.
	isSystemService := strings.HasSuffix(servicesUnit(cgroup), ".service")
	return err == nil && pid == h.pid && isSystemService, err
}

// servicesUnit names the group that a process is reported under.
//
// Everything in a user's session goes under "user-1000.slice". The names below
// it are chosen by the user, who could call a unit "ssh.service", and session
// numbers change with every login. The remedy is one anyway: log in again.
// A process outside any unit gets "", which means "restart it by hand".
func servicesUnit(cgroup string) string {
	if session, ok := strings.CutPrefix(cgroup, "/user.slice/"); ok {
		slice, _, _ := strings.Cut(session, "/")
		return model.CleanName(slice)
	}
	return procUnit(cgroup)
}

func servicesReplacedFiles(process procProcess) ([]string, error) {
	exe, err := process.dir.Readlink("exe")
	if err != nil {
		return nil, err // also kernel threads, which have no program file
	}
	var files []string
	if path, replaced := servicesReplaced(exe); replaced {
		files = append(files, path)
	}

	file, err := process.dir.Open("maps")
	if err != nil {
		return files, err
	}
	defer file.Close()
	limited := &io.LimitedReader{R: file, N: servicesMaxMaps}
	lines := bufio.NewScanner(limited)
	for lines.Scan() {
		if path, replaced := servicesParseMapsLine(lines.Text()); replaced {
			files = append(files, path)
		}
	}
	if limited.N <= 0 {
		return files, errors.New("maps is too long")
	}
	return files, lines.Err()
}

// servicesParseMapsLine reads "address perms offset device inode   path".
//
// Only executable mappings count. Every loaded library has one, while data
// such as icon caches, translations and compiled schemas does not: those are
// replaced all the time and need no restart.
func servicesParseMapsLine(line string) (path string, replaced bool) {
	fields := strings.SplitN(line, " ", 6) // the path may contain spaces
	if len(fields) < 6 || !strings.Contains(fields[1], "x") {
		return "", false
	}
	// Newline is the only character that the kernel escapes here.
	return servicesReplaced(strings.ReplaceAll(strings.TrimLeft(fields[5], " "), `\012`, "\n"))
}

// servicesReplaced checks a path as the kernel prints it.
//
// shortcut: a living file whose real name ends in " (deleted)" is reported by
// mistake. Only an administrator can create one in these folders, and looking
// at the disk could block on a file system that a user mounted under /opt.
func servicesReplaced(path string) (string, bool) {
	// Only one mark is removed: the rest belongs to the file name.
	path, deleted := strings.CutSuffix(path, " (deleted)")
	inFolder := func(folder string) bool { return strings.HasPrefix(path, folder) }
	if !deleted || !slices.ContainsFunc(servicesFolders, inFolder) {
		return "", false
	}
	return model.CleanName(path), true
}

// servicesMerge keeps the first servicesMaxFiles names in sorted order.
// Cutting after every process bounds the memory and gives the same result as
// cutting once at the end.
func servicesMerge(known, more []string) []string {
	merged := slices.Concat(known, more)
	slices.Sort(merged)
	merged = slices.Compact(merged)
	return merged[:min(len(merged), servicesMaxFiles)]
}

func servicesBuild(units map[string][]string) []model.Service {
	services := []model.Service{}
	for _, unit := range slices.Sorted(maps.Keys(units)) {
		services = append(services, model.Service{Unit: unit, Files: units[unit]})
	}
	return services
}
