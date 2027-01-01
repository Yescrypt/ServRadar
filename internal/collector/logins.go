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

	loginsMost = 1000
	failedMost = 10000 // lines
	failedIPs  = 50
)

// The warnings of this operation, the bot knows them.
const (
	WarnLoginsUnknown = "logins: the journal could not be read"
	WarnLoginsQuiet   = "logins: sshd does not write logins, see LogLevel"
	WarnLoginsCut     = "logins: there are more than could be read"
	WarnLoginsOther   = "logins: a program that is not known wrote logins as root"
	WarnFailedCut     = "logins: not all failures could be counted"
	WarnFailedUnknown = "logins: the failures of those who got in could not be counted"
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

// loginPAM is a wrong password where sshd asks with "keyboard-interactive".
var loginPAM = regexp.MustCompile(`^error: PAM: .* for .* from (\S+)$`)

// Everybody can write "sshd" into the journal, but the journal itself adds the
// UID and the program of the writer.
var (
	sshdNames = []string{"sshd", "sshd-session", "sshd-auth"}
	sshdFiles = []string{"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth"}
)

// What the journal is asked for, the exact patterns are above.
const failedLines = "^(Failed |Connection (closed|reset) by (authenticating|invalid) user |Disconnected from (authenticating|invalid) user )"

// passwordLines are only those about a wrong password.
const passwordLines = "^(Failed password |Failed keyboard-interactive|error: PAM: )"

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
	cut := errors.Is(err, errJournalCut)
	if err != nil && !cut {
		return logins, append(warnings, WarnLoginsUnknown), ctx.Err()
	}
	accepted, others := journalLines(output)
	if others > 0 {
		warnings = append(warnings, WarnLoginsOther)
	}
	for _, line := range accepted {
		logins.Accepted = append(logins.Accepted, parseLogin(line))
	}
	if cut || len(accepted)+others >= loginsMost {
		warnings = append(warnings, WarnLoginsCut)
	}
	if len(accepted)+others == 0 && !cut {
		// journalctl says the same when nothing fits, when the journal is empty and
		// when it cannot search. Any line at all shows that it can.
		if output, err := journal(ctx, "--since=-3d", "--grep=.", "-n", "1"); err != nil || len(output) == 0 {
			return logins, append(warnings, WarnLoginsUnknown), ctx.Err()
		}
		if output, err := settings(ctx); err == nil && sshdIsQuiet(output) {
			warnings = append(warnings, WarnLoginsQuiet)
		}
	}
	failures := func(pattern string) (lines []journalLine, complete bool) {
		output, err := journal(ctx, append([]string{"--since=-1d", "--grep=" + pattern, "-n", strconv.Itoa(failedMost)}, matches...)...)
		if err != nil && !errors.Is(err, errJournalCut) {
			return nil, false
		}
		lines, others := journalLines(output)
		return lines, err == nil && len(lines)+others < failedMost
	}
	// Passwords are asked for apart: anybody can open thousands of connections
	// without trying one, and that must not push the guesses out.
	tries, allTries := failures(failedLines)
	passwords, allPasswords := failures(passwordLines)
	if !allTries || !allPasswords {
		warnings = append(warnings, WarnFailedCut)
	}
	if addresses := acceptedAddresses(logins.Accepted); !allPasswords && len(addresses) > 0 {
		// The noise of others must not hide that somebody guessed a password, so
		// those who got in are counted once more, alone. Only the end of a line is
		// from sshd: a user name can look like an address too.
		theirs, complete := failures(passwordLines + ".* from (" + strings.Join(addresses, "|") + ")[0-9a-f:]*( port [0-9]+ ssh2)?$")
		if !complete {
			warnings = append(warnings, WarnFailedUnknown)
		}
		known := map[journalLine]bool{}
		for _, line := range theirs {
			known[line] = true
		}
		passwords = append(theirs, slices.DeleteFunc(passwords, func(l journalLine) bool { return known[l] })...)
	}
	countFailed(&logins, tries, passwords)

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
	// The arguments are fixed but for addresses that were parsed before.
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
	if output.data.Len() > 0 && (output.full || ctx.Err() != nil) {
		return output.data.Bytes(), errJournalCut // the newest lines come first
	}
	return output.data.Bytes(), err
}

var errJournalCut = errors.New("the journal is too long")

// limitedOutput refuses to grow over most.
type limitedOutput struct {
	data bytes.Buffer
	most int
	full bool
}

func (o *limitedOutput) Write(p []byte) (int, error) {
	if o.data.Len()+len(p) > o.most {
		o.full = true
		return 0, errors.New("output is too large")
	}
	return o.data.Write(p)
}

// acceptedAddresses are the patterns of the networks that the last ones came from.
func acceptedAddresses(accepted []model.Login) []string {
	patterns := []string{}
	for _, l := range accepted {
		pattern := regexp.QuoteMeta(l.IP)
		if ip, err := netip.ParseAddr(l.IP); err == nil && ip.Is6() {
			// The text of an address is not always as long, so this only has to be
			// wide enough: countFailed looks at the real network.
			first, _, _ := strings.Cut(l.IP, ":")
			pattern = first + ":"
		}
		if l.IP != "" && !slices.Contains(patterns, pattern) && len(patterns) < failedIPs {
			patterns = append(patterns, pattern)
		}
	}
	return patterns
}

// journalLines counts apart what another program has written.
func journalLines(output []byte) (lines []journalLine, others int) {
	lines = []journalLine{}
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
		if err != nil {
			continue
		}
		if exe != "" && !slices.Contains(sshdFiles, exe) {
			others++
			continue
		}
		message, _ := entry.Message.(string)
		lines = append(lines, journalLine{message, time.UnixMicro(micros).UTC(), exe == ""})
	}
	return lines, others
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
func countFailed(logins *model.Logins, lines, passwordLines []journalLine) {
	type connection struct{ ip, port string }
	tries := map[connection]int{}
	last := map[string]model.FailedLogins{} // by network
	see := func(ip string, at time.Time) string {
		network := model.Network(ip)
		if at.After(last[network].Last) {
			last[network] = model.FailedLogins{IP: ip, Last: at}
		}
		return network
	}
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
		see(ip, line.at)
	}
	passwords, asked, askedFailed := map[string]int{}, map[string]int{}, map[string]int{}
	for _, line := range passwordLines {
		if found := loginPAM.FindStringSubmatch(line.message); found != nil && plainIP(found[1]) != "" {
			asked[see(plainIP(found[1]), line.at)]++
			continue
		}
		found := loginFailed.FindStringSubmatch(line.message)
		if found == nil || plainIP(found[1]) == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line.message, "Failed password "):
			passwords[see(plainIP(found[1]), line.at)]++
		case strings.HasPrefix(line.message, "Failed keyboard-interactive"):
			askedFailed[see(plainIP(found[1]), line.at)]++
		}
	}
	// One wrong answer to PAM has one line of PAM, and another one of sshd only
	// after the third in a connection.
	for network := range last {
		if count := max(asked[network], askedFailed[network]); count > 0 {
			passwords[network] += count
		}
		logins.Guesses += passwords[network]
	}
	logins.Guessers = len(passwords)
	counts := map[string]int{}
	for c, count := range tries {
		counts[model.Network(c.ip)] += max(count, 1)
	}
	for network, count := range passwords {
		counts[network] = max(counts[network], count)
	}
	all := []model.FailedLogins{}
	for network, count := range counts {
		all = append(all, model.FailedLogins{IP: last[network].IP, Count: count, Passwords: passwords[network], Last: last[network].Last})
	}
	slices.SortFunc(all, func(a, b model.FailedLogins) int { return cmp.Or(b.Count-a.Count, cmp.Compare(a.IP, b.IP)) })
	for i, f := range all {
		if i < failedIPs || slices.ContainsFunc(logins.Accepted, func(l model.Login) bool { return model.Network(l.IP) == model.Network(f.IP) }) {
			logins.Failed = append(logins.Failed, f)
		}
	}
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
