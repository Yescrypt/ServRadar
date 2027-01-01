package setup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// Tests run as an ordinary user, so they replace these two.
var (
	rootUID = 0
	chown   = (*os.File).Chown
)

const tempPattern = ".setup-*"

func (r *runner) dir() string {
	return filepath.Join(r.Root, "etc/serverqalqon")
}

func (r *runner) path(name string) string {
	return filepath.Join(r.dir(), name)
}

// checkDir makes sure that only root can change what is in the folder.
// Otherwise someone could put a symlink there and make root write elsewhere.
// A missing folder is fine, makeDir creates it.
func (r *runner) checkDir() error {
	info, err := os.Lstat(r.dir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || !ok || int(stat.Uid) != rootUID || info.Mode().Perm()&0o022 != 0 {
		return r.stop("setup.bad_folder", "path", r.dir())
	}
	return nil
}

func (r *runner) makeDir() error {
	err := os.Mkdir(r.dir(), 0o755)
	if errors.Is(err, fs.ErrExist) {
		return r.checkDir()
	}
	if err != nil {
		return err
	}
	f, err := os.Open(r.dir())
	if err != nil {
		return err
	}
	defer f.Close()
	if err := chown(f, rootUID, 0); err != nil {
		return err
	}
	return f.Chmod(0o755) // the umask may have removed bits
}

func (r *runner) writeToken(token string) error {
	return r.writeFile("token", []byte(token+"\n"), 0, 0o600)
}

// writeFile replaces a file in the folder as a whole or not at all. Rename
// replaces a symlink at the target instead of following it.
func (r *runner) writeFile(name string, data []byte, gid int, mode fs.FileMode) error {
	// A killed run may have left a temporary file, possibly with a token.
	stale, err := filepath.Glob(r.path(tempPattern))
	if err != nil {
		return err
	}
	for _, path := range stale {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(r.dir(), tempPattern) // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // does nothing after the rename
	defer f.Close()

	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := chown(f, rootUID, gid); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), r.path(name)); err != nil {
		return err
	}
	return syncDir(r.dir())
}

// syncDir makes the rename survive a power loss.
func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// openRegular opens a file for reading, never through a symlink. O_NONBLOCK
// stops a FIFO from hanging the open.
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func isRegular(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}
