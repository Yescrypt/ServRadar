package checks

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// Reason codes of the disk findings.
const (
	ReasonDiskFull  = "disk_full"
	ReasonDiskFiles = "disk_files" // there is space, but no place for one more file
)

const gigabyte = 1 << 30

// The others are not real disks, are always full, or are not for data.
var diskTypes = []string{"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs"}

// disk is how full one disk is.
type disk struct {
	mount            string
	free             uint64  // bytes that programs may still use
	full, filesInUse float64 // percent
}

// Disks warns before a disk is full: databases and sites stop then, and so does
// this program.
func Disks() Check {
	return Check{Name: "disks", Kinds: []string{KindDisk}, Run: func(context.Context) (Result, error) {
		mounts, err := thisMachine.readFile("proc/self/mountinfo")
		if err != nil {
			return Result{}, err
		}
		return judgeDisks(readDisks(mounts, syscall.Statfs)), nil
	}}
}

// readDisks leaves out a disk that is mounted a second time, as systemd does it
// for the private folders of a service.
func readDisks(mountinfo []byte, ask func(string, *syscall.Statfs_t) error) []disk {
	disks, seen := []disk{}, map[string]bool{}
	for line := range bytes.Lines(mountinfo) { // "35 2 259:2 / / rw shared:1 - ext4 /dev/sda1 rw"
		before, after, found := strings.Cut(string(line), " - ")
		place, kind := strings.Fields(before), strings.Fields(after)
		if !found || len(place) < 5 || len(kind) < 2 || !slices.Contains(diskTypes, kind[0]) {
			continue
		}
		mount, id := unescapeMount(place[4]), place[2]
		if kind[0] == "zfs" { // all parts of a pool share its space
			id, _, _ = strings.Cut(kind[1], "/")
		}
		// An old kernel in /boot fills it, and apt cleans that up itself.
		if seen[id] || mount == "/boot" || strings.HasPrefix(mount, "/boot/") {
			continue
		}
		var s syscall.Statfs_t
		if ask(mount, &s) != nil || s.Blocks == 0 || s.Bfree > s.Blocks {
			continue
		}
		seen[id] = true
		d := disk{mount: mount, free: s.Bavail * uint64(s.Bsize)}
		used := float64(s.Blocks - s.Bfree)
		d.full = 100 * used / max(used+float64(s.Bavail), 1) // as df counts it
		if s.Files > 0 && s.Ffree <= s.Files {
			d.filesInUse = 100 * float64(s.Files-s.Ffree) / float64(s.Files)
		}
		disks = append(disks, d)
	}
	return disks
}

// unescapeMount: the kernel writes a space as \040.
func unescapeMount(text string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(text)
}

// level is "" when all is well. A large disk with many free gigabytes is not
// nearly full, whatever the percent say.
func (d disk) level(percent, free float64) model.Severity {
	left := float64(d.free) / gigabyte
	switch {
	case d.full >= percent+7 && left < free/4, d.filesInUse >= 98:
		return model.Red
	case d.full >= percent && left < free, d.filesInUse >= percent:
		return model.Yellow
	}
	return ""
}

// name is also a part of the command that we show. For a shell "?" is any
// character, so the command still finds the folder.
func (d disk) name() string {
	return strings.Map(func(r rune) rune {
		if r == '/' || r == '.' || r == '_' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '?'
	}, model.CleanName(d.mount))
}

func size(bytes uint64) string {
	if bytes < gigabyte {
		return strconv.FormatUint(bytes>>20, 10) + " MB"
	}
	return fmt.Sprintf("%.1f GB", float64(bytes)/gigabyte)
}

func judgeDisks(disks []disk) Result {
	result := Result{}
	for _, d := range disks {
		level := d.level(90, 20)
		if level == "" {
			continue
		}
		f := finding(KindDisk, level, d.name(), ReasonDiskFull)
		f.Current = strconv.Itoa(int(math.Floor(d.full))) + "%, " + size(d.free)
		if d.filesInUse >= 90 && d.full < 90 {
			f.Reasons, f.Current = []string{ReasonDiskFiles}, strconv.Itoa(int(d.filesInUse))+"%"
		}
		// Around the limit it must not be solved and found again every hour.
		f.Unsure = level == model.Yellow && d.level(88, 24) == model.Red
		result.Findings = append(result.Findings, f)
	}
	result.Covers = func(f model.Finding) bool {
		i := slices.IndexFunc(disks, func(d disk) bool { return d.name() == f.Subject })
		return i < 0 && len(disks) > 0 || i >= 0 && disks[i].level(85, 25) == ""
	}
	return result
}
