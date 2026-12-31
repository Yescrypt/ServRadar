package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// System is what the package manager and /etc/os-release tell.
type System struct {
	ID        string // "ubuntu", "debian"
	Version   string // "24.04", "13"
	Installed []Installed
}

// Installed is one installed system package.
type Installed struct {
	Name, Version         string
	Source, SourceVersion string // OSV knows only source packages
}

// Origin tells who made the installed version of a package.
type Origin int

const (
	OriginUnknown Origin = iota
	OriginDistro         // Ubuntu or Debian, which fix it themselves
	OriginOther          // the repository of somebody else, such as nginx.org
)

// Origins tells for every package name who made the installed version. It is
// asked once for all names. Names that it does not know are OriginUnknown.
type Origins func(ctx context.Context, names []string) (map[string]Origin, error)

// ErrUnsupported: the server has another system than Ubuntu or Debian.
var ErrUnsupported = errors.New("only Ubuntu and Debian are supported")

var plainVersion = regexp.MustCompile(`^\d{1,3}(\.\d{1,3})?$`)

const (
	maxOutput   = 20 << 20 // of one program
	maxFileSize = 1 << 20
)

// machine is how the server is reached. Tests replace all three.
type machine struct {
	root string
	run  func(ctx context.Context, program string, args ...string) ([]byte, error)
	now  func() time.Time
}

var thisMachine = machine{root: "/", run: runProgram, now: time.Now}

// cappedOutput stops a program that prints without end. The buffer is not
// embedded: its ReadFrom would go around Write.
type cappedOutput struct{ buffer bytes.Buffer }

func (c *cappedOutput) Write(p []byte) (int, error) {
	if c.buffer.Len()+len(p) > maxOutput {
		return 0, errors.New("too much output")
	}
	return c.buffer.Write(p)
}

// runProgram returns only what the program printed to stdout. Its stderr is
// not quoted in errors: it can contain addresses with passwords.
func runProgram(ctx context.Context, program string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, program, args...)
	command.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	command.WaitDelay = 5 * time.Second
	output := &cappedOutput{}
	command.Stdout = output
	if err := command.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w", program, err)
	}
	return output.buffer.Bytes(), nil
}

// readFile reads a small regular file below the root of the machine.
func (m machine) readFile(name string) ([]byte, error) {
	// O_NONBLOCK: opening a pipe must not wait for somebody to write.
	file, err := os.OpenFile(filepath.Join(m.root, name), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	content, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	if err == nil && len(content) > maxFileSize {
		err = fmt.Errorf("%s is too large", name)
	}
	return content, err
}

// ReadSystem tells which system this is and what is installed.
func ReadSystem(ctx context.Context) (*System, error) { return thisMachine.readSystem(ctx) }

func (m machine) readSystem(ctx context.Context) (*System, error) {
	release, err := m.readFile("etc/os-release")
	if err != nil {
		return nil, err
	}
	system := &System{}
	for line := range strings.Lines(string(release)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "ID":
			system.ID = strings.Trim(value, `"'`)
		case "VERSION_ID":
			system.Version = strings.Trim(value, `"'`)
		}
	}
	if (system.ID != "ubuntu" && system.ID != "debian") || !plainVersion.MatchString(system.Version) {
		return nil, ErrUnsupported
	}
	output, err := m.run(ctx, "/usr/bin/dpkg-query", "-W", "-f",
		`${Package}\t${Version}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n`)
	if err != nil {
		return nil, err
	}
	system.Installed, err = parseInstalled(string(output))
	return system, err
}

func parseInstalled(output string) ([]Installed, error) {
	broken := errors.New("unexpected output of dpkg-query")
	if !strings.HasSuffix(output, "\n") {
		return nil, broken
	}
	installed := []Installed{}
	for line := range strings.Lines(output) {
		field := strings.Split(strings.TrimSuffix(line, "\n"), "\t")
		if len(field) != 5 {
			return nil, broken
		}
		if field[4] == "installed" {
			installed = append(installed, Installed{Name: field[0], Version: field[1], Source: field[2], SourceVersion: field[3]})
		}
	}
	if len(installed) == 0 {
		return nil, broken
	}
	return installed, nil
}
