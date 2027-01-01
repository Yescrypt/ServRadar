package collector

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	journalProgram   = "/usr/bin/journalctl"
	journalTimeout   = 20 * time.Second
	journalMaxOutput = 16 << 20

	loginsMost = 300
	failedMost = 10000 // lines
	failedIPs  = 50
)

// The warnings of this operation, the bot knows them.
const (
	WarnLoginsUnknown = "logins: the journal could not be read"
	WarnLoginsQuiet   = "logins: sshd does not write logins, see LogLevel"
	WarnLoginsCut     = "logins: there are more than could be read"
	WarnLoginsDropped = "logins: the journal dropped messages of sshd"
	WarnShellsUnknown = "logins: not every process could be examined"
)

// A client chooses its user name freely, also "x from 8.8.8.8 port 1 ssh2". So
// a whole line must fit, the address is the last one in it, and the name of a
// successful login, which is a real account, has no spaces.
var (
	loginAccepted = regexp.MustCompile(`^Accepted ([a-z/-]+) for (\S+) from (\S+) port \d+(?: ssh2)?(?:: .*)?$`)
	loginFailed   = regexp.MustCompile(`^Failed \S+ for .* from (\S+) port (\d+) ssh2$`)
	loginClosed   = regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user .* (\S+) port (\d+) \[preauth\]$`)
)

// Everybody can write "sshd" into the journal, but the journal itself adds the
// UID and the program of the writer.
var (
	sshdNames = []string{"sshd", "sshd-session", "sshd-auth"}
	sshdFiles = []string{"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth"}
)

type journalLine struct {
	message    string
	at         time.Time
	unverified bool
}

func readLogins(ctx context.Context, procRoot string) (model.Logins, []string, error) {
	logins, warnings, err := loginsFrom(ctx, func(ctx context.Context, args ...string) ([]byte, error) {
		return runJournal(ctx, journalProgram, args...)
	},
		func(ctx context.Context) ([]byte, error) { return sshRunTest(ctx, sshdProgram) })
	if err != nil {
		return logins, warnings, err
	}
	shells, complete := findShells(ctx, procRoot)
	if logins.Shells = shells; !complete {
		warnings = append(warnings, WarnShellsUnknown)
	}
	return logins, warnings, ctx.Err()
}

func loginsFrom(ctx context.Context, journal func(context.Context, ...string) ([]byte, error), settings func(context.Context) ([]byte, error)) (model.Logins, []string, error) {
	logins, warnings := model.Logins{Accepted: []model.Login{}, Failed: []model.FailedLogins{}, Shells: []model.RemoteShell{}}, []string{}
	matches := []string{}
	for i, name := range sshdNames {
		if i > 0 {
			matches = append(matches, "+")
		}
		matches = append(matches, "_UID=0", "_TRANSPORT=syslog", "SYSLOG_IDENTIFIER="+name)
	}
	// Asked apart from the failures: thousands of them must not hide a login.
	output, err := journal(ctx, append([]string{"--since=-3d", "--grep=^Accepted ", "-n", strconv.Itoa(loginsMost)}, matches...)...)
	if err != nil {
		return logins, append(warnings, WarnLoginsUnknown), ctx.Err()
	}
	accepted := journalLines(output)
	for _, line := range accepted {
		logins.Accepted = append(logins.Accepted, parseLogin(line))
	}
	if len(accepted) >= loginsMost {
		warnings = append(warnings, WarnLoginsCut)
	}
	if len(accepted) == 0 {
		if output, err := settings(ctx); err == nil && sshdIsQuiet(output) {
			warnings = append(warnings, WarnLoginsQuiet)
		}
	}
	if output, err = journal(ctx, append([]string{"--since=-1d", "-n", strconv.Itoa(failedMost)}, matches...)...); err != nil {
		return logins, append(warnings, WarnLoginsUnknown), ctx.Err()
	}
	logins.Failed = countFailed(journalLines(output), logins.Accepted)

	output, err = journal(ctx, "--since=-1d", "-n", "100", "_TRANSPORT=driver", "MESSAGE_ID=a596d6fe7bfa4994828e72309e95d61e")
	if err != nil || bytes.Contains(output, []byte("messages from ssh")) {
		warnings = append(warnings, WarnLoginsDropped)
	}
	return logins, warnings, ctx.Err()
}

func runJournal(ctx context.Context, program string, args ...string) ([]byte, error) {
	if err := sshHideDescriptors(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, journalTimeout)
	defer cancel()
	output := &limitedOutput{most: journalMaxOutput}
	command := exec.CommandContext(ctx, program, append([]string{"--system", "--no-pager", "--quiet", "--reverse", "--output=json",
		"--output-fields=MESSAGE,_EXE"}, args...)...)
	command.Env = []string{"LC_ALL=C"}
	command.Dir = "/"
	command.Stdout = output // stdin and stderr stay nil: /dev/null
	command.WaitDelay = time.Second
	err := command.Run()
	// With --grep it ends with 1 when nothing fits, and then it says nothing.
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 && output.data.Len() == 0 && slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--grep=") }) {
		return nil, nil
	}
	return output.data.Bytes(), err
}

// limitedOutput refuses to grow over most.
type limitedOutput struct {
	data bytes.Buffer
	most int
}

func (o *limitedOutput) Write(p []byte) (int, error) {
	if o.data.Len()+len(p) > o.most {
		return 0, errors.New("output is too large")
	}
	return o.data.Write(p)
}

// journalLines leaves out what another program has written.
func journalLines(output []byte) []journalLine {
	lines := []journalLine{}
	for raw := range bytes.Lines(output) {
		var entry struct {
			Message any    `json:"MESSAGE"` // a list of numbers when it is not text
			Exe     string `json:"_EXE"`
			Time    string `json:"__REALTIME_TIMESTAMP"`
		}
		if json.Unmarshal(raw, &entry) != nil {
			continue
		}
		micros, err := strconv.ParseInt(entry.Time, 10, 64)
		exe := strings.TrimSuffix(entry.Exe, " (deleted)") // after an update of sshd
		if err != nil || exe != "" && !slices.Contains(sshdFiles, exe) {
			continue
		}
		message, _ := entry.Message.(string)
		lines = append(lines, journalLine{message, time.UnixMicro(micros).UTC(), exe == ""})
	}
	return lines
}

// parseLogin never drops a login: one that is not understood has no name.
func parseLogin(line journalLine) model.Login {
	login := model.Login{At: line.at, Unverified: line.unverified}
	if found := loginAccepted.FindStringSubmatch(line.message); found != nil {
		login.Method, login.User, login.IP = model.CleanName(found[1]), model.CleanName(found[2]), plainIP(found[3])
	}
	return login
}

func plainIP(text string) string {
	ip, err := netip.ParseAddr(text)
	if err != nil {
		return ""
	}
	return ip.Unmap().WithZone("").String()
}

// countFailed keeps the most active addresses, and every one that got in.
func countFailed(lines []journalLine, accepted []model.Login) []model.FailedLogins {
	type connection struct{ ip, port string }
	tries := map[connection]int{}
	last := map[string]time.Time{}
	for _, line := range lines {
		found, wrong := loginFailed.FindStringSubmatch(line.message), 1
		if found == nil {
			// Who offers only keys leaves no other line. After wrong passwords
			// this one comes as well and counts nothing.
			found, wrong = loginClosed.FindStringSubmatch(line.message), 0
		}
		if found == nil || plainIP(found[1]) == "" {
			continue
		}
		ip := plainIP(found[1])
		tries[connection{ip, found[2]}] += wrong
		if line.at.After(last[ip]) {
			last[ip] = line.at
		}
	}
	counts := map[string]int{}
	for c, count := range tries {
		counts[c.ip] += max(count, 1)
	}
	all := []model.FailedLogins{}
	for ip, count := range counts {
		all = append(all, model.FailedLogins{IP: ip, Count: count, Last: last[ip]})
	}
	slices.SortFunc(all, func(a, b model.FailedLogins) int { return cmp.Or(b.Count-a.Count, cmp.Compare(a.IP, b.IP)) })
	kept := []model.FailedLogins{}
	for i, f := range all {
		if i < failedIPs || slices.ContainsFunc(accepted, func(l model.Login) bool { return l.IP == f.IP }) {
			kept = append(kept, f)
		}
	}
	return kept
}

// sshdIsQuiet: below INFO there is no line about a login.
func sshdIsQuiet(output []byte) bool {
	for line := range strings.Lines(string(output)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		if strings.EqualFold(key, "loglevel") {
			return slices.Contains([]string{"QUIET", "FATAL", "ERROR"}, strings.ToUpper(value))
		}
	}
	return false
}
