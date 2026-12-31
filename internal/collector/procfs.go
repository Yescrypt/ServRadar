package collector

import (
	"cmp"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/Yescrypt/servradar/internal/model"
)

// Enough for comm and cgroup: a cgroup path is at most 4 KB per line.
const procSmallFile = 64 << 10

// procProcess is an open /proc/PID directory. Holding it open ties every read
// to this very process: when it exits, reads fail, even if the kernel gives
// the same PID to a new process in between.
//
// Links such as exe and fd/3 are only read as text, never opened. They lead to
// files chosen by the process, for example a FIFO that would block us.
type procProcess struct {
	pid int
	dir *os.Root
}

func procOpen(procRoot string, pid int) (procProcess, error) {
	dir, err := os.OpenRoot(filepath.Join(procRoot, strconv.Itoa(pid)))
	return procProcess{pid, dir}, err
}

func (p procProcess) close() { _ = p.dir.Close() }

// procPIDs returns the running processes, lowest PID first.
func procPIDs(procRoot string) ([]int, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	pids := []int{}
	for _, entry := range entries {
		if pid, err := strconv.Atoi(entry.Name()); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	slices.Sort(pids)
	return pids, nil
}

// procGone tells that the process exited while we were reading it. That is
// normal and not worth a warning.
func procGone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

func (p procProcess) readSmall(name string) (string, error) {
	file, err := p.dir.Open(name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, procSmallFile))
	return string(content), err
}

// name returns the short process name. The command line is never read: it may
// contain passwords.
func (p procProcess) name() (string, error) {
	comm, err := p.readSmall("comm")
	return model.CleanName(comm), err
}

// user returns the owner's name, or the number when the UID has no name, as
// happens with processes in containers.
func (p procProcess) user() (string, error) {
	info, err := p.dir.Stat(".")
	if err != nil {
		return "", err
	}
	uid := strconv.FormatUint(uint64(info.Sys().(*syscall.Stat_t).Uid), 10)
	owner, err := user.LookupId(uid)
	if err != nil {
		return uid, nil
	}
	return model.CleanName(owner.Username), nil
}

// namespace returns the identity of a namespace, for example "mnt:[4026531832]".
func (p procProcess) namespace(kind string) (string, error) {
	return p.dir.Readlink("ns/" + kind)
}

// cgroup returns the path that systemd gave the process, "" when there is none.
func (p procProcess) cgroup() (string, error) {
	content, err := p.readSmall("cgroup")
	return procCgroupPath(content), err
}

// procCgroupPath prefers the systemd line of cgroup v1: such systems may also
// have a v2 line ("0::"), but it is just "/".
func procCgroupPath(content string) string {
	var v1, v2 string
	for line := range strings.Lines(content) {
		parts := strings.SplitN(strings.TrimSuffix(line, "\n"), ":", 3)
		switch {
		case len(parts) != 3:
		case parts[1] == "name=systemd":
			v1 = parts[2]
		case parts[0] == "0" && parts[1] == "":
			v2 = parts[2]
		}
	}
	// The kernel adds the mark when the unit was removed under a live process.
	return strings.TrimSuffix(cmp.Or(v1, v2), " (deleted)")
}

// procUnit returns the innermost systemd unit of a cgroup path. Inside a user
// session the user picks this name, so "nginx.service" here is not proof that
// it is the system's nginx.
func procUnit(cgroup string) string {
	for _, part := range slices.Backward(strings.Split(cgroup, "/")) {
		switch filepath.Ext(part) {
		case ".service", ".socket", ".scope":
			return model.CleanName(part)
		}
	}
	return ""
}
