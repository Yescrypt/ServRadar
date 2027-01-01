package checks

import (
	"errors"
	"syscall"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

func TestReadDisks(t *testing.T) {
	const mounts = `35 2 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
54 35 0:46 / /tmp rw shared:108 - tmpfs tmpfs rw
58 35 259:1 / /boot rw shared:112 - ext4 /dev/nvme0n1p1 rw
60 35 259:2 /var/lib/private/x /var/lib/x rw - ext4 /dev/nvme0n1p2 rw
61 35 7:1 / /snap/core/1 ro - squashfs /dev/loop1 ro
62 35 8:1 / /mnt/my\040data rw - xfs /dev/sda1 rw
63 35 0:50 / /tank/a rw - zfs tank/a rw
64 35 0:51 / /tank/b rw - zfs tank/b rw
65 35 8:2 / /gone rw - ext4 /dev/sdb1 rw
66 35 8:3 / /covered rw - ext4 /dev/sdb2 rw
broken
`
	got, hidden := readDisks([]byte(mounts), func(path string, s *syscall.Statfs_t) error {
		if path == "/gone" {
			return errors.New("x")
		}
		*s = syscall.Statfs_t{Bsize: 4096, Blocks: 1000, Bfree: 100, Bavail: 50, Files: 100, Ffree: 25}
		if path == "/covered" {
			s.Type = fuseMagic
		}
		return nil
	})
	names := []string{}
	for _, d := range got {
		names = append(names, d.mount)
	}
	if len(names) != 3 || names[0] != "/" || names[1] != "/mnt/my data" || names[2] != "/tank/a" {
		t.Fatalf("%q", names)
	}
	if len(hidden) != 2 || hidden[0] != "/gone" || hidden[1] != "/covered" {
		t.Errorf("hidden: %q", hidden)
	}
	if d := got[0]; d.free != 50*4096 || int(d.full*10) != 947 || d.filesInUse != 75 {
		t.Errorf("%+v", d)
	}
}

func TestJudgeDisks(t *testing.T) {
	for _, c := range []struct {
		name  string
		disk  disk
		want  model.Severity
		solve bool // an older finding is over
	}{
		{"half", disk{"/", 100 * gigabyte, 50, 10}, "", true},
		{"nearly", disk{"/", 2 * gigabyte, 91, 10}, model.Yellow, false},
		{"full", disk{"/", gigabyte / 2, 98, 10}, model.Red, false},
		{"a large one", disk{"/", 400 * gigabyte, 95, 10}, "", true},
		{"a bit better", disk{"/", 3 * gigabyte, 87, 10}, "", false},
		{"no files left", disk{"/", 100 * gigabyte, 40, 99}, model.Red, false},
		{"few files left", disk{"/", 100 * gigabyte, 40, 92}, model.Yellow, false},
	} {
		result, got := judgeDisks([]disk{c.disk}, nil), model.Severity("")
		if len(result.Findings) > 0 {
			got = result.Findings[0].Severity
		}
		if got != c.want || result.Covers(model.Finding{Subject: "/"}) != c.solve {
			t.Errorf("%s: %q, over: %v", c.name, got, !c.solve)
		}
	}
	if f := judgeDisks([]disk{{"/", gigabyte, 96, 0}}, nil).Findings[0]; !f.Unsure || f.Current != "96%, 1.0 GB" {
		t.Errorf("a red one would fall and rise every hour: %+v", f)
	}
	if f := judgeDisks([]disk{{"/mnt/a b;$(x)", 5 << 20, 99, 0}}, nil).Findings[0]; f.Subject != "/mnt/a?b???x?" || f.Current != "99%, 5 MB" {
		t.Errorf("%+v", f)
	}
	if judgeDisks(nil, nil).Covers(model.Finding{Subject: "/"}) {
		t.Error("no disk was read, and that solved it")
	}
	// Something else is mounted over a full disk, and that solves nothing.
	if r := judgeDisks([]disk{{"/", 100 * gigabyte, 50, 10}}, []string{"/data"}); r.Covers(model.Finding{Subject: "/data"}) || len(r.Notes) != 1 {
		t.Error("a hidden disk counts as solved")
	}
	if r := judgeDisks([]disk{{"/mnt/ы", gigabyte, 92, 0}, {"/mnt/я", gigabyte / 9, 99, 0}}, nil); len(r.Findings) != 1 || r.Findings[0].Severity != model.Red {
		t.Errorf("two with the same name: %+v", r.Findings)
	}
}
