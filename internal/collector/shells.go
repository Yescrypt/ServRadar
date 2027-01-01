package collector

import (
	"bufio"
	"context"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	shellsTime    = 20 * time.Second
	shellsPerUser = 20 // any user can start thousands, they must not hide another one's
)

var shellNames = []string{"sh", "bash", "rbash", "dash", "ash", "zsh", "ksh", "ksh93", "mksh", "fish", "csh", "tcsh"}

// shellSocket is a shell with a socket as its input or output.
type shellSocket struct {
	shell  model.RemoteShell
	inodes []uint64
}

// findShells looks for shells that are connected to an address outside without
// sshd in between. That is how a "reverse shell" works, the usual first step
// after a break-in. One that is led through a pipe or a terminal is not seen.
// complete is false when some process could not be examined.
func findShells(ctx context.Context, procRoot string) (found []model.RemoteShell, complete bool) {
	ctx, cancel := context.WithTimeout(ctx, shellsTime)
	defer cancel()
	found = []model.RemoteShell{}
	pids, err := procPIDs(procRoot)
	complete = err == nil
	// The table of connections is long, and containers have their own. It is
	// read once for each network.
	networks := map[string][]shellSocket{}
	for _, pid := range pids {
		if ctx.Err() != nil {
			return found, false
		}
		network, candidate, err := shellWithSocket(procRoot, pid)
		if err != nil && !procGone(err) {
			complete = false
		}
		if len(candidate.inodes) > 0 {
			networks[network] = append(networks[network], candidate)
		}
	}
	perUser := map[string]int{}
	for _, candidates := range networks {
		connections, err := shellConnections(ctx, procRoot, candidates)
		if err != nil {
			complete = false
		}
		for _, c := range candidates {
			for _, inode := range c.inodes {
				connection, ok := connections[inode]
				if !ok {
					continue
				}
				if perUser[c.shell.User]++; perUser[c.shell.User] <= shellsPerUser {
					c.shell.IP, c.shell.Port, c.shell.Inbound = connection.IP, connection.Port, connection.Inbound
					found = append(found, c.shell)
				}
				break
			}
		}
	}
	slices.SortFunc(found, func(a, b model.RemoteShell) int { return a.PID - b.PID })
	return found, complete
}

func shellWithSocket(procRoot string, pid int) (network string, s shellSocket, err error) {
	process, err := procOpen(procRoot, pid)
	if err != nil {
		return "", s, err
	}
	defer process.close()
	exe, err := process.dir.Readlink("exe")
	if err != nil {
		return "", s, err // also kernel threads, which have no program file
	}
	// The name of the process can be changed by itself, that of the file cannot.
	program := filepath.Base(strings.TrimSuffix(exe, " (deleted)"))
	name, err := process.name()
	if err != nil {
		return "", s, err
	}
	if program == "busybox" && (name == "busybox" || slices.Contains(shellNames, name)) {
		program = "sh" // it is many programs in one file
	}
	if !slices.Contains(shellNames, program) {
		return "", s, nil
	}
	for _, fd := range []string{"0", "1", "2"} {
		target, _ := process.dir.Readlink("fd/" + fd) // it may be closed
		if inode, ok := portsSocketInode(target); ok {
			s.inodes = append(s.inodes, inode)
		}
	}
	if len(s.inodes) == 0 {
		return "", s, nil
	}
	owner, err := portsDescribe(process)
	if err != nil {
		return "", shellSocket{}, err
	}
	network, err = process.namespace("net")
	s.shell = model.RemoteShell{User: owner.user, Process: program, PID: pid, Unit: owner.unit}
	return network, s, err
}

// shellConnections returns the connections to the outside among the sockets.
func shellConnections(ctx context.Context, procRoot string, candidates []shellSocket) (map[uint64]model.RemoteShell, error) {
	wanted := map[uint64]bool{}
	for _, c := range candidates {
		for _, inode := range c.inodes {
			wanted[inode] = true
		}
	}
	type connection struct{ local, remote netip.AddrPort }
	connections, listening := map[uint64]connection{}, map[uint16]bool{}
	var failed error
	for _, table := range []string{"net/tcp", "net/tcp6"} {
		err := shellReadTable(ctx, procRoot, candidates, table, func(fields []string) {
			socket, err := parseProcNetLine(strings.Join(fields, " "))
			if err != nil {
				return
			}
			if socket.state == portsTCPListen {
				listening[socket.local.Port()] = true
			} else if remote, err := portsParseAddress(fields[2]); err == nil && wanted[socket.inode] && model.Outside(remote.Addr()) {
				connections[socket.inode] = connection{socket.local, remote}
			}
		})
		if err != nil && (!procGone(err) || table == "net/tcp") { // no IPv6, no file
			failed = err
		}
	}
	result := map[uint64]model.RemoteShell{}
	for inode, c := range connections {
		shell := model.RemoteShell{IP: c.remote.Addr().String(), Port: int(c.remote.Port())}
		if listening[c.local.Port()] {
			shell.Port, shell.Inbound = int(c.local.Port()), true
		}
		result[inode] = shell
	}
	return result, failed
}

// shellReadTable reads the table through the first of the processes that still
// lives: all of them are in the same network.
func shellReadTable(ctx context.Context, procRoot string, candidates []shellSocket, table string, line func(fields []string)) error {
	var failed error
	for _, c := range candidates {
		process, err := procOpen(procRoot, c.shell.PID)
		if err != nil {
			failed = err
			continue
		}
		file, err := process.dir.Open(table)
		process.close()
		if err != nil {
			failed = err
			continue
		}
		defer file.Close()
		lines := bufio.NewScanner(io.LimitReader(file, portsMaxTable))
		lines.Scan() // column titles
		for lines.Scan() {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if fields := strings.Fields(lines.Text()); len(fields) >= 10 {
				line(fields)
			}
		}
		return lines.Err()
	}
	return failed
}
