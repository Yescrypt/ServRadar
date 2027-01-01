package collector

import (
	"bufio"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	portsMaxTable = 64 << 20 // bytes read from one /proc/net file
	// Any user can open very many sockets. Without a limit they could exhaust
	// our memory. It is per table, so flooding UDP does not hide TCP ports.
	portsMaxSockets = 20_000

	portsTCPListen      = 0x0A
	portsUDPUnconnected = 0x07 // a connected UDP socket is a client, not an open port
)

// A user can make this search very long, for example with processes that share a
// huge table of open files. The ports themselves must still be reported.
// A variable so that a test can make it small.
var portsOwnerTime = 60 * time.Second

var errPortsTooMany = errors.New("too many sockets")

type portsKey struct {
	proto string
	local netip.AddrPort
}

// portsSocket is one line of a /proc/net table.
type portsSocket struct {
	local netip.AddrPort
	state uint64
	inode uint64
}

type portsOwner struct {
	pid                 int
	process, user, unit string
}

// readPorts lists the open ports of the host. A port whose owner is not found
// is still returned, with an empty process.
func readPorts(ctx context.Context, procRoot string) ([]model.Port, []string, error) {
	warnings := []string{}
	same, err := portsHostNetwork(procRoot)
	if err != nil {
		warnings = append(warnings, "ports: could not confirm that this is the host network")
	} else if !same {
		return []model.Port{}, append(warnings, "ports: the collector does not see the host network"), nil
	}

	sockets, tableWarnings, err := portsReadTables(ctx, procRoot)
	if err != nil {
		return nil, nil, err
	}
	owners, complete, err := portsFindOwners(ctx, procRoot, sockets)
	if err != nil {
		return nil, nil, err
	}
	warnings = append(warnings, tableWarnings...)
	if !complete {
		warnings = append(warnings, "ports: some processes could not be read, port owners may be missing")
	}
	return portsBuild(sockets, owners), warnings, nil
}

// portsHostNetwork guards against a wrong systemd setting (PrivateNetwork):
// /proc/net shows the network of the reader, and an empty private one would
// look like a server without open ports.
func portsHostNetwork(procRoot string) (bool, error) {
	host, hostErr := os.Readlink(filepath.Join(procRoot, "1/ns/net"))
	own, ownErr := os.Readlink(filepath.Join(procRoot, "self/ns/net"))
	return host == own, errors.Join(hostErr, ownErr)
}

// portsReadTables returns the socket inodes behind every open port. There are
// several when programs share a port with SO_REUSEPORT.
func portsReadTables(ctx context.Context, procRoot string) (map[portsKey][]uint64, []string, error) {
	sockets := map[portsKey][]uint64{}
	warnings := []string{}
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		err := portsReadTable(ctx, procRoot, proto, sockets)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		switch {
		case err == nil:
		case errors.Is(err, fs.ErrNotExist) && strings.HasSuffix(proto, "6"):
			// The kernel has no such file when IPv6 is switched off.
		case errors.Is(err, errPortsTooMany):
			warnings = append(warnings, "ports: too many "+proto+" sockets, the list is incomplete")
		default:
			warnings = append(warnings, "ports: "+proto+" could not be read completely")
		}
	}
	return sockets, warnings, nil
}

// portsReadTable adds the open ports of one table to sockets. What was read
// before an error stays there.
func portsReadTable(ctx context.Context, procRoot, proto string, sockets map[portsKey][]uint64) error {
	file, err := os.Open(filepath.Join(procRoot, "net", proto))
	if err != nil {
		return err
	}
	defer file.Close()
	openState := uint64(portsTCPListen)
	if strings.HasPrefix(proto, "udp") {
		openState = portsUDPUnconnected
	}

	limited := &io.LimitedReader{R: file, N: portsMaxTable}
	lines := bufio.NewScanner(limited)
	lines.Scan() // column titles
	var badLine error
	for found := 0; lines.Scan(); {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if limited.N <= 0 || found >= portsMaxSockets {
			return errPortsTooMany
		}
		socket, err := parseProcNetLine(lines.Text())
		if err != nil {
			badLine = err // the other lines are still useful
			continue
		}
		if socket.state == openState {
			key := portsKey{proto, socket.local}
			sockets[key] = append(sockets[key], socket.inode)
			found++
		}
	}
	return cmp.Or(lines.Err(), badLine)
}

// parseProcNetLine reads the columns "sl local remote state queues timer
// retransmits uid timeout inode". Errors do not repeat the line.
func parseProcNetLine(line string) (portsSocket, error) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return portsSocket{}, errors.New("short line")
	}
	local, addressErr := portsParseAddress(fields[1])
	state, stateErr := strconv.ParseUint(fields[3], 16, 8)
	inode, inodeErr := strconv.ParseUint(fields[9], 10, 64)
	if addressErr != nil || stateErr != nil || inodeErr != nil {
		return portsSocket{}, errors.New("malformed line")
	}
	return portsSocket{local, state, inode}, nil
}

// portsParseAddress decodes "0100007F:0016" to 127.0.0.1:22. The kernel prints
// the address as 32-bit numbers in the machine's byte order: one for IPv4,
// four for IPv6. The port is an ordinary number.
func portsParseAddress(text string) (netip.AddrPort, error) {
	bad := errors.New("malformed address")
	hexAddress, hexPort, _ := strings.Cut(text, ":")
	raw, err := hex.DecodeString(hexAddress)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, bad
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.AddrPort{}, bad
	}
	for group := range slices.Chunk(raw, 4) {
		binary.NativeEndian.PutUint32(group, binary.BigEndian.Uint32(group))
	}
	address, _ := netip.AddrFromSlice(raw) // the length was checked above
	// ::ffff:192.0.2.1 is shown as 192.0.2.1
	return netip.AddrPortFrom(address.Unmap(), uint16(port)), nil
}

// portsFindOwners finds the process behind every socket. When several hold the
// same one, the lowest PID wins, so that the answer is the same on every scan.
// PID 1 comes last: systemd keeps the sockets that it opened for a service, and
// the service itself (sshd on Ubuntu 24.04) is the useful answer.
// complete is false when some process could not be examined.
func portsFindOwners(ctx context.Context, procRoot string, sockets map[portsKey][]uint64) (owners map[uint64]portsOwner, complete bool, err error) {
	missing := map[uint64]bool{}
	for _, inodes := range sockets {
		for _, inode := range inodes {
			missing[inode] = true
		}
	}
	owners = map[uint64]portsOwner{}
	search, cancel := context.WithTimeout(ctx, portsOwnerTime)
	defer cancel()
	pids, err := procPIDs(procRoot)
	complete = err == nil
	if len(pids) > 0 && pids[0] == 1 {
		pids = append(pids[1:], 1)
	}
	for _, pid := range pids {
		if len(missing) == 0 {
			break
		}
		err := portsClaim(search, procRoot, pid, missing, owners)
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		if search.Err() != nil {
			return owners, false, nil
		}
		if err != nil && !procGone(err) {
			complete = false
		}
	}
	return owners, complete, nil
}

// portsClaim moves the sockets held by one process from missing to owners.
func portsClaim(ctx context.Context, procRoot string, pid int, missing map[uint64]bool, owners map[uint64]portsOwner) error {
	process, err := procOpen(procRoot, pid)
	if err != nil {
		return err
	}
	defer process.close()
	held, err := portsHeldBy(ctx, process, missing)
	if len(held) == 0 {
		return err
	}
	owner, ownerErr := portsDescribe(process)
	if procGone(ownerErr) {
		return ownerErr // another process may still hold the socket
	}
	for _, inode := range held {
		owners[inode] = owner
		delete(missing, inode)
	}
	return cmp.Or(err, ownerErr)
}

// portsHeldBy returns the wanted sockets among the open files of a process.
func portsHeldBy(ctx context.Context, process procProcess, wanted map[uint64]bool) ([]uint64, error) {
	fds, err := process.dir.OpenRoot("fd")
	if err != nil {
		return nil, err
	}
	defer fds.Close()
	list, err := fds.Open(".")
	if err != nil {
		return nil, err
	}
	defer list.Close()

	var held []uint64
	for {
		// In portions: a process may have a million open files.
		names, err := list.Readdirnames(1000)
		for _, name := range names {
			target, _ := fds.Readlink(name) // fails when the file was just closed
			if inode, ok := portsSocketInode(target); ok && wanted[inode] {
				held = append(held, inode)
			}
		}
		if err == io.EOF {
			return held, nil
		}
		if err = cmp.Or(err, ctx.Err()); err != nil {
			return held, err
		}
	}
}

// portsSocketInode reads "socket:[12345]". A real file cannot imitate this
// text, because its path starts with a slash.
func portsSocketInode(target string) (uint64, bool) {
	number, isSocket := strings.CutPrefix(target, "socket:[")
	inode, err := strconv.ParseUint(strings.TrimSuffix(number, "]"), 10, 64)
	return inode, isSocket && err == nil
}

func portsDescribe(process procProcess) (portsOwner, error) {
	name, nameErr := process.name()
	user, userErr := process.user()
	cgroup, cgroupErr := process.cgroup()
	owner := portsOwner{process.pid, name, user, servicesUnit(cgroup)}
	return owner, cmp.Or(nameErr, userErr, cgroupErr)
}

func portsBuild(sockets map[portsKey][]uint64, owners map[uint64]portsOwner) []model.Port {
	ports := []model.Port{}
	for key, inodes := range sockets {
		var owner portsOwner
		for _, inode := range inodes {
			candidate, found := owners[inode]
			if found && (owner.pid <= 1 || 1 < candidate.pid && candidate.pid < owner.pid) {
				owner = candidate
			}
		}
		ports = append(ports, model.Port{
			Proto: key.proto, Address: key.local.Addr().String(), Port: int(key.local.Port()),
			Process: owner.process, PID: owner.pid, User: owner.user, Unit: owner.unit,
		})
	}
	slices.SortFunc(ports, func(a, b model.Port) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Proto, b.Proto), cmp.Compare(a.Address, b.Address))
	})
	return ports
}
