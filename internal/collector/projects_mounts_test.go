package collector

import (
	"strings"
	"testing"
)

const projectTestRoot = "10 1 8:1 / / rw - ext4 /dev/sda1 rw\n"

func projectTestMounts(t *testing.T, text string) projectMounts {
	t.Helper()
	mounts, err := projectParseMounts(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return mounts
}

func TestProjectMountsFind(t *testing.T) {
	mounts := projectTestMounts(t, `1 1 0:2 / / rw - rootfs rootfs rw
10 1 8:1 / / rw,relatime shared:1 master:2 - ext4 /dev/sda1 rw
11 10 0:40 / /srv/dead rw - nfs4 server:/x rw
12 11 8:2 / /srv/dead/local rw - ext4 /dev/sdb1 rw
13 10 0:41 / /auto rw - autofs systemd-1 rw
14 13 8:3 / /auto rw - ext4 /dev/sdc1 rw
15 10 8:4 / /old rw - ext4 /dev/sdd1 rw
16 15 0:42 / /old/hidden rw - nfs4 server:/y rw
17 10 8:5 / /old rw - xfs /dev/sde1 rw
18 10 0:43 / /home/u/my\040disk\012x\134y rw - fuse.sshfs u@h:/ rw
19 10 8:1 /data/shop /var/www/shop rw - ext4 /dev/sda1 rw
20 10 0:44 / /new rw - futurefs none rw
`)
	for name, want := range map[string]string{
		"/": "", "/srv": "", "/srv/deadline": "", "/srv/dead": "nfs4", "/srv/dead/a/b": "nfs4",
		"/srv/dead/local/a":     "nfs4", // a local disk that is only reached through the dead one
		"/auto/a":               "",     // already mounted, the disk covers the autofs
		"/home/u/my disk\nx\\y": "fuse.sshfs",
		"/var/www/shop/a":       "", "/new": "futurefs",
	} {
		if _, got := mounts.find(name); got != want {
			t.Errorf("%q: got %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string]projectLocation{
		"/":               {"8:1", "/"},
		"/data/shop/a":    {"8:1", "/data/shop/a"},
		"/var/www/shop/a": {"8:1", "/data/shop/a"},
		"/auto/a":         {"8:3", "/a"},
	} {
		if got := mounts.locate(name); got != want {
			t.Errorf("%q: got %v, want %v", name, got, want)
		}
	}
}

func TestProjectMountsRefused(t *testing.T) {
	for name, text := range map[string]string{
		"empty": "", "no root": "11 10 8:1 / /srv rw - ext4 x rw\n", "text": projectTestRoot + "hello\n",
		"no separator": "10 1 8:1 / / rw ext4 x rw\n", "id": "x 1 8:1 / / rw - ext4 x rw\n",
		"long line": projectTestRoot + strings.Repeat("x", projectMaxMountLine+1),
	} {
		if _, err := projectParseMounts(strings.NewReader(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzProjectMounts(f *testing.F) {
	f.Add(projectTestRoot+"11 10 0:40 / /srv rw - nfs4 x rw\n", "/srv/a")
	f.Add("10 1 8:1 / / rw - ext4 x rw\n12 11 8:1 / /a rw - ext4 x rw\n11 12 8:1 / /a rw - ext4 x rw\n", "/a/b")
	f.Fuzz(func(t *testing.T, text, name string) {
		mounts, err := projectParseMounts(strings.NewReader(text))
		if err == nil && strings.HasPrefix(name, "/") {
			mounts.locate(name) // must end and not panic
		}
	})
}
