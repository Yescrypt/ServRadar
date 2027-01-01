package checks

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	digits = regexp.MustCompile(`[0-9]+`)
	// "Linux version 6.1.0-38-amd64 (...) #1 SMP PREEMPT_DYNAMIC Debian 6.1.147-1 (2025-08-02)"
	debianBuild = regexp.MustCompile(` Debian ([0-9][^ ]*) \(`)
)

const kernelPackage = "linux-image-"

// runningKernel returns the name of the package and the version that runs.
// The version is empty when the package is not known, as in a container.
func (m machine) runningKernel(system *System) (name, version string) {
	release, _ := m.readFile("proc/sys/kernel/osrelease")
	name = kernelPackage + strings.TrimSpace(string(release))
	for _, p := range system.Installed {
		if p.Name == name {
			version = p.Version
		}
	}
	// Debian can update a kernel without giving the package a new name.
	if system.ID == "debian" && version != "" {
		text, _ := m.readFile("proc/version")
		if build := debianBuild.FindStringSubmatch(string(text)); build != nil {
			version = build[1]
		}
	}
	return name, version
}

// kernelChange is the step from the running kernel to another version.
func (m machine) kernelChange(system *System, newVersion string) change {
	name, version := m.runningKernel(system)
	if version == "" {
		return change{}
	}
	c := system.change(name, newVersion)
	c.before = version
	return c
}

// waitingKernel returns the installed kernel that would run after a reboot, or
// nil when it runs already.
func (m machine) waitingKernel(system *System) *Installed {
	name, version := m.runningKernel(system)
	if version == "" {
		return nil
	}
	var newest *Installed
	flavor := digits.ReplaceAllString(name, "")
	for i, p := range system.Installed {
		if digits.ReplaceAllString(p.Name, "") != flavor { // "-generic" and "-lowlatency" are different
			continue
		}
		if newest == nil || slices.Compare(numbers(p.Name), numbers(newest.Name)) > 0 {
			newest = &system.Installed[i]
		}
	}
	if newest.Name == name && newest.Version == version {
		return nil
	}
	return newest
}

// kernelIsGone: kernels are installed, but the package of the running one is
// not. Then nobody can say whether an older and dangerous one still runs.
func (m machine) kernelIsGone(system *System) bool {
	if _, version := m.runningKernel(system); version != "" {
		return false
	}
	return slices.ContainsFunc(system.Installed, func(p Installed) bool {
		rest, isKernel := strings.CutPrefix(p.Name, kernelPackage)
		return isKernel && rest != "" && rest[0] >= '0' && rest[0] <= '9'
	})
}

func numbers(text string) []int {
	list := []int{}
	for _, part := range digits.FindAllString(text, -1) {
		n, _ := strconv.Atoi(part)
		list = append(list, n)
	}
	return list
}
