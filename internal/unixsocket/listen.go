// Package unixsocket is what the two privileged helpers, the collector and the
// blocker, share: taking over the socket from systemd and asking the kernel
// who connected.
package unixsocket

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// systemd passes its sockets from this descriptor on (sd_listen_fds(3)).
const listenFirstFD = 3

// Listen takes over the socket that systemd opened. The helpers never create it
// themselves: giving the file to the right group would need one more capability.
func Listen() (*net.UnixListener, error) {
	pid, count := os.Getenv("LISTEN_PID"), os.Getenv("LISTEN_FDS")
	// A child process must not believe that the socket is meant for it.
	for _, name := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES", "LISTEN_PIDFDID"} {
		if err := os.Unsetenv(name); err != nil {
			return nil, fmt.Errorf("unset %s: %w", name, err)
		}
	}
	if err := listenCheckEnv(pid, count); err != nil {
		return nil, err
	}
	return listenOnFD(listenFirstFD)
}

func listenCheckEnv(pid, count string) error {
	if pid == "" || count == "" {
		return errors.New("no socket from systemd: start the socket unit, not the program itself")
	}
	if pid != strconv.Itoa(os.Getpid()) {
		return errors.New("LISTEN_PID names another process")
	}
	if count != "1" {
		return errors.New("LISTEN_FDS is not 1: expected exactly one socket from systemd")
	}
	return nil
}

// listenOnFD turns fd into a listener. On success fd itself is closed, the
// listener has its own copy.
func listenOnFD(fd int) (*net.UnixListener, error) {
	// First of all, so that no child process can ever inherit the socket.
	syscall.CloseOnExec(fd)
	if err := listenCheckSocket(fd); err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "systemd socket")
	defer file.Close()
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, fmt.Errorf("use the socket from systemd: %w", err)
	}
	unixListener, ok := listener.(*net.UnixListener)
	if !ok {
		listener.Close()
		return nil, errors.New("the socket from systemd is not a unix socket")
	}
	return unixListener, nil
}

func listenCheckSocket(fd int) error {
	checks := []struct {
		option, want int
		problem      string
	}{
		{syscall.SO_DOMAIN, syscall.AF_UNIX, "is not a unix socket"},
		{syscall.SO_TYPE, syscall.SOCK_STREAM, "is not a stream socket"},
		{syscall.SO_ACCEPTCONN, 1, "is not listening"},
	}
	for _, check := range checks {
		got, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, check.option)
		if err != nil {
			return fmt.Errorf("check descriptor %d from systemd: %w", fd, err)
		}
		if got != check.want {
			return fmt.Errorf("descriptor %d from systemd %s", fd, check.problem)
		}
	}
	return nil
}

// PeerUID asks the kernel who connected; the client cannot fake it.
func PeerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var peer *syscall.Ucred
	var peerErr error
	err = raw.Control(func(fd uintptr) {
		peer, peerErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err := errors.Join(err, peerErr); err != nil {
		return 0, err
	}
	return peer.Uid, nil
}

// LookupUID returns the UID of a user of this machine.
func LookupUID(name string) (uint32, error) {
	account, err := user.Lookup(name)
	if err != nil {
		return 0, fmt.Errorf("find the bot's user: %w", err)
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("read the UID of user %s: %w", name, err)
	}
	return uint32(uid), nil
}
