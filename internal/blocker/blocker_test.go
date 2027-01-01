package blocker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

var testNow = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

func testState(t *testing.T) *state {
	t.Helper()
	s := &state{dir: t.TempDir(), pinned: []string{"198.51.100.7", "2001:db8:77::5"}, now: func() time.Time { return testNow },
		own: func() ([]net.Addr, error) {
			_, v4, _ := net.ParseCIDR("192.0.2.10/32")
			v6 := &net.IPNet{IP: net.ParseIP("2001:db8:1:1::10"), Mask: net.CIDRMask(64, 128)}
			return []net.Addr{v4, v6}, nil
		}}
	if err := s.load(); err != nil {
		t.Fatal(err)
	}
	return s
}

func block(ip string) Request { return Request{Op: OpBlock, IP: ip, For: "hour"} }

func TestRefused(t *testing.T) {
	s := testState(t)
	if err := s.change(Request{Op: OpAllow, IP: "203.0.113.9"}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		r    Request
		want error
	}{
		{block("10.0.0.1"), NotPublic}, {block("127.0.0.1"), NotPublic}, {block("100.64.1.1"), NotPublic},
		{block("169.254.1.1"), NotPublic}, {block("fe80::1"), NotPublic}, {block("fd00::1"), NotPublic}, {block("::1"), NotPublic},
		{block("224.0.0.1"), NotPublic}, {block("::ffff:10.0.0.1"), NotPublic}, {block("255.255.255.255"), NotPublic},
		{block("0.0.0.0"), BadRequest}, {block("203.0.113.0/24"), BadRequest}, {block("example.com"), BadRequest},
		{block("fe80::1%eth0"), BadRequest}, {block(""), BadRequest}, {block("203.0.113.1 } ; flush ruleset"), BadRequest},
		{block("2001:db8:5::/48"), BadRequest}, {block("203.0.113.0/64"), nil},
		{block("192.0.2.10"), OwnAddress}, {block("::ffff:192.0.2.10"), OwnAddress},
		{block("2001:db8:1:1::ffff"), OwnAddress}, // another one in the network of the server
		{block("198.51.100.7"), IsPinned}, {block("2001:db8:77::1234"), IsPinned},
		{block("203.0.113.9"), IsAllowed},
		{Request{Op: OpBlock, IP: "203.0.113.5"}, BadRequest},
		{Request{Op: OpBlock, IP: "203.0.113.5", For: "ever"}, BadRequest},
		{Request{Op: OpUnblock, IP: "203.0.113.5", For: "hour"}, BadRequest},
		{Request{Op: OpDisallow, IP: "198.51.100.7"}, IsPinned},
		{Request{Op: "flush", IP: "203.0.113.5"}, BadRequest},
	} {
		if err := s.change(test.r); !errors.Is(err, test.want) {
			t.Errorf("%+v: %v, want %v", test.r, err, test.want)
		}
	}
}

func TestBlockAndAllow(t *testing.T) {
	s := testState(t)
	do := func(r Request, want error) {
		t.Helper()
		if err := s.change(r); !errors.Is(err, want) {
			t.Fatalf("%+v: %v, want %v", r, err, want)
		}
	}
	do(block("203.0.113.5"), nil)
	do(block("2001:db8:5:6::7"), nil)
	do(Request{Op: OpBlock, IP: "203.0.113.5", For: "week"}, Already)
	do(block("2001:db8:5:6::8"), Already) // the same /64
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	again := testState(t)
	again.dir = s.dir
	if err := again.load(); err != nil {
		t.Fatal(err)
	}
	if got := again.lists().Blocked; len(got) != 2 || got[0].IP != "2001:db8:5:6::/64" || !got[0].Until.Equal(testNow.Add(time.Hour)) {
		t.Errorf("after a restart: %+v", got)
	}
	do(Request{Op: OpUnblock, IP: "2001:db8:5:6::/64"}, nil) // as it is listed
	do(Request{Op: OpAllow, IP: "203.0.113.5"}, nil)
	if got := s.lists(); len(got.Blocked) != 0 || !slices.Equal(got.Allowed, []string{"203.0.113.5"}) {
		t.Errorf("an allowed address stays blocked: %+v", got)
	}
	do(Request{Op: OpDisallow, IP: "203.0.113.5"}, nil)
	do(block("203.0.113.5"), nil)
	s.now = func() time.Time { return testNow.Add(time.Hour) }
	if s.forget(); len(s.Blocks) != 0 {
		t.Errorf("still blocked after the hour: %v", s.Blocks)
	}
	// The clock was wrong when the block was made.
	s.Blocks["203.0.113.5"] = testNow.Add(20 * 365 * 24 * time.Hour)
	if !s.forget() || s.Blocks["203.0.113.5"].Sub(s.now()) != longest {
		t.Errorf("blocked until %v", s.Blocks["203.0.113.5"])
	}
	// The clock is not set yet after a start: the time of the block stays.
	until := s.Blocks["203.0.113.5"]
	s.now = func() time.Time { return time.Unix(60, 0) }
	if s.forget() || !s.Blocks["203.0.113.5"].Equal(until) {
		t.Errorf("blocked until %v, want %v", s.Blocks["203.0.113.5"], until)
	}
	if text := script(s.saved, s.pinned, s.now()); !strings.Contains(text, "203.0.113.5 timeout 604800s") {
		t.Error(text)
	}
}

func TestLimits(t *testing.T) {
	s := testState(t)
	for i := range maxPerHour {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		// Opening again does not give the try back.
		if err := errors.Join(s.change(block(ip)), s.change(Request{Op: OpUnblock, IP: ip})); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.change(block("203.0.113.200")); err != TooMany {
		t.Errorf("one more in the hour: %v", err)
	}
	s.now = func() time.Time { return testNow.Add(time.Hour) }
	for i := range maxBlocks {
		s.Blocks[fmt.Sprintf("198.18.%d.%d", i/250, i%250)] = testNow.Add(3 * time.Hour)
	}
	if err := s.change(block("203.0.113.200")); err != Full {
		t.Errorf("one more than the most: %v", err)
	}
}

func TestClosePorts(t *testing.T) {
	s := testState(t)
	redis := model.ClosedPort{Port: 6379, Proto: "tcp"}
	for _, test := range []struct {
		r    Request
		want error
	}{
		{Request{Op: OpClose, ClosedPort: redis}, nil}, {Request{Op: OpClose, ClosedPort: redis}, nil},
		{Request{Op: OpClose, ClosedPort: model.ClosedPort{Port: 22, Proto: "tcp"}}, IsSSH},
		{Request{Op: OpClose, ClosedPort: model.ClosedPort{Port: 0, Proto: "tcp"}}, BadRequest},
		{Request{Op: OpClose, ClosedPort: model.ClosedPort{Port: 65536, Proto: "tcp"}}, BadRequest},
		{Request{Op: OpClose, ClosedPort: model.ClosedPort{Port: 80, Proto: "tcp dport 1 accept\n"}}, BadRequest},
		{Request{Op: OpClose, ClosedPort: redis, IP: "203.0.113.5"}, BadRequest},
		{Request{Op: OpClose, ClosedPort: redis, For: "hour"}, BadRequest},
		{Request{Op: OpBlock, ClosedPort: redis, IP: "203.0.113.5", For: "hour"}, BadRequest},
		{Request{Op: OpList, ClosedPort: redis}, BadRequest},
	} {
		if err := s.change(test.r); !errors.Is(err, test.want) {
			t.Errorf("%+v: %v, want %v", test.r, err, test.want)
		}
	}
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	again := testState(t)
	again.dir = s.dir
	if err := again.load(); err != nil || !slices.Equal(again.lists().Ports, []model.ClosedPort{redis}) {
		t.Errorf("after a restart: %+v, %v", again.lists().Ports, err)
	}
	text := script(again.saved, again.pinned, testNow)
	for _, want := range []string{"fib daddr type local tcp dport 6379 drop\n", "ip saddr 198.51.100.7 accept\n", "ip6 saddr 2001:db8:77::/64 accept\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in %s", want, text)
		}
	}
	if err := s.change(Request{Op: OpOpen, ClosedPort: redis}); err != nil || !s.empty() {
		t.Errorf("still closed: %+v, %v", s.Ports, err)
	}
	for i := range maxPorts {
		s.Ports = append(s.Ports, model.ClosedPort{Port: 1000 + i, Proto: "udp"})
	}
	if err := s.change(Request{Op: OpClose, ClosedPort: redis}); err != Full {
		t.Errorf("one more than the most: %v", err)
	}
}

func TestParseRequest(t *testing.T) {
	if _, err := parseRequest([]byte(`{"v":1,"op":"list"}`)); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{``, `{}`, `[]`, `{"v":2,"op":"list"}`, `{"v":1,"op":"list"}{}`, `{"v":1,"op":"list","rule":"x"}`,
		`{"v":1,"op":"list"} x`, `{"v":1,"op":"` + strings.Repeat("x", maxRequestSize) + `"}`} {
		if _, err := parseRequest([]byte(bad)); err == nil {
			t.Errorf("accepted: %.60s", bad)
		}
	}
}

func TestParsePinned(t *testing.T) {
	got, err := ParsePinned("203.0.113.5, 2001:db8::1\n203.0.113.5")
	if err != nil || !slices.Equal(got, []string{"203.0.113.5", "2001:db8::1"}) {
		t.Errorf("%v, %v", got, err)
	}
	for _, bad := range []string{"", " ", "203.0.113.0/24", "home", "0.0.0.0"} {
		if _, err := ParsePinned(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// startServer runs the real server with rules that are only written down.
func startServer(t *testing.T, s *server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "b.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, listener) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return path
}

func TestServer(t *testing.T) {
	broken := false
	s := &server{state: *testState(t), botUID: uint32(os.Getuid()), apply: func(context.Context, string) error {
		if broken {
			return errors.New("no such rule")
		}
		return nil
	}}
	s.now = time.Now
	socket := startServer(t, s)
	ask := func(r Request) (Lists, error) { return Ask(context.Background(), socket, r) }

	lists, err := ask(block("203.0.113.5"))
	if err != nil || len(lists.Blocked) != 1 || len(lists.Pinned) != 2 {
		t.Fatalf("%+v, %v", lists, err)
	}
	if _, err := ask(block("198.51.100.7")); err != IsPinned {
		t.Errorf("pinned: %v", err)
	}
	// As if it had waited in the queue until the client was gone.
	late, _ := json.Marshal(Request{V: protocolVersion, Op: OpUnblock, IP: "203.0.113.5", Before: testNow.Add(-time.Second)})
	if err := (&server{state: *testState(t)}).answer(t.Context(), late); err != Failed {
		t.Errorf("a late request: %v", err)
	}
	broken = true
	if _, err := ask(block("203.0.113.6")); err != Failed {
		t.Errorf("broken rules: %v", err)
	}
	broken = false
	// What did not work is not in the list, and not in the file either.
	if lists, err = ask(Request{Op: OpList}); err != nil || len(lists.Blocked) != 1 {
		t.Errorf("%+v, %v", lists, err)
	}
	if data, _ := os.ReadFile(filepath.Join(s.dir, blocksFile)); strings.Contains(string(data), "203.0.113.6") {
		t.Errorf("saved: %s", data)
	}
	// As with a full disk: nobody new, but the way out stays open.
	if err := os.Mkdir(filepath.Join(s.dir, blocksFile+".new"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ask(block("203.0.113.7")); err != Failed {
		t.Errorf("blocked without saving: %v", err)
	}
	if lists, err = ask(Request{Op: OpUnblock, IP: "203.0.113.5"}); err != nil || len(lists.Blocked) != 0 {
		t.Errorf("%+v, %v", lists, err)
	}
}

func TestStrangersAreRefused(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may ask")
	}
	socket := startServer(t, &server{state: *testState(t), botUID: uint32(os.Getuid()) + 1, apply: func(context.Context, string) error { return nil }})
	if _, err := Ask(context.Background(), socket, Request{Op: OpList}); err == nil {
		t.Error("another user got an answer")
	}
}

func TestOff(t *testing.T) {
	if _, err := Ask(context.Background(), filepath.Join(t.TempDir(), "none"), Request{Op: OpList}); err != ErrOff {
		t.Errorf("got %v", err)
	}
}

// TestRealRules starts this program again as root of a network of its own, and
// there the real nft closes real connections.
func TestRealRules(t *testing.T) {
	if os.Getenv("SERVERQALQON_NFT_CHILD") == "1" {
		realRules(t)
		return
	}
	child := exec.Command(os.Args[0], "-test.run=^TestRealRules$", "-test.v")
	child.Env = append(os.Environ(), "SERVERQALQON_NFT_CHILD=1", "PATH=/usr/sbin:/usr/bin:/sbin:/bin")
	child.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}}
	output, err := child.CombinedOutput()
	if strings.Contains(string(output), "the rules work") && err == nil {
		return
	}
	// CI sets this, so that the test cannot be left out there unnoticed.
	if os.Getenv("SERVERQALQON_NEED_NFT") == "" && (len(output) == 0 || strings.Contains(string(output), "cannot be tested here")) {
		t.Skipf("no nft or no network of its own: %v", err)
	}
	t.Fatalf("%v\n%s", err, output)
}

func realRules(t *testing.T) {
	if _, err := os.Stat(NFT); err != nil {
		t.Fatal("cannot be tested here")
	}
	for _, args := range []string{"link set lo up", "addr add 203.0.113.1/32 dev lo", "addr add 203.0.113.5/32 dev lo",
		"addr add 203.0.113.6/32 dev lo", "-6 addr add 2001:db8:1::1/128 dev lo nodad", "-6 addr add 2001:db8:5:6::7/128 dev lo nodad"} {
		if output, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput(); err != nil {
			t.Fatalf("cannot be tested here: ip %s: %s", args, output)
		}
	}
	dial := func(from, to string) (net.Conn, error) {
		dialer := net.Dialer{Timeout: 700 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
		return dialer.Dial("tcp", to)
	}
	listen := func(ip string) string {
		l, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				go func() { // an echo
					buffer := make([]byte, 9)
					for {
						n, err := conn.Read(buffer)
						if err != nil {
							return
						}
						_, _ = conn.Write(buffer[:n])
					}
				}()
			}
		}()
		return l.Addr().String()
	}
	server4, server6, attacker4 := listen("203.0.113.1"), listen("2001:db8:1::1"), listen("203.0.113.5")
	expect := func(when, from, to string, open bool) {
		t.Helper()
		conn, err := dial(from, to)
		if err == nil {
			conn.Close()
		}
		if (err == nil) != open {
			t.Errorf("%s: %s to %s: %v, want open: %v", when, from, to, err, open)
		}
	}
	apply := func(text string) {
		t.Helper()
		if err := runNFT(context.Background(), text); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	apply(script(saved{}, nil, now))
	expect("nothing blocked", "203.0.113.5", server4, true)
	// From the first block on the kernel follows the connections, see table.
	apply(script(saved{Blocks: map[string]time.Time{"203.0.113.6": now.Add(time.Hour)}}, nil, now))
	session, err := dial("203.0.113.5", server4)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	blocked := script(saved{Blocks: map[string]time.Time{"203.0.113.5": now.Add(time.Hour), "2001:db8:5:6::/64": now.Add(time.Hour), "203.0.113.6": now.Add(-time.Hour)}}, nil, now)
	apply(blocked)
	apply(blocked) // as every minute
	expect("blocked", "203.0.113.5", server4, false)
	expect("blocked /64", "2001:db8:5:6::7", server6, false)
	expect("another address", "203.0.113.1", server4, true)
	expect("a block that has ended", "203.0.113.6", server4, true)
	expect("from the server", "203.0.113.1", attacker4, true)
	_ = session.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := session.Write([]byte("hi")); err != nil {
		t.Error(err)
	}
	if n, err := session.Read(make([]byte, 9)); n != 2 {
		t.Errorf("the open session was cut: %v", err)
	}

	// A list of the server itself ends: the kernel opens the address in time.
	apply(script(saved{Blocks: map[string]time.Time{"203.0.113.5": now.Add(3 * time.Second)}}, nil, now))
	expect("short block", "203.0.113.5", server4, false)
	time.Sleep(3 * time.Second)
	expect("after the time", "203.0.113.5", server4, true)

	full := map[string]time.Time{}
	for i := range maxBlocks {
		full[fmt.Sprintf("198.18.%d.%d", i/250, i%250)] = now.Add(time.Hour)
	}
	full["203.0.113.5"] = now.Add(time.Hour)
	apply(script(saved{Blocks: full}, nil, now))
	expect("with many others", "203.0.113.5", server4, false)
	if err := runNFT(context.Background(), script(saved{}, nil, now)+"nonsense\n"); err == nil {
		t.Error("nonsense was accepted")
	}
	expect("after a script that failed", "203.0.113.5", server4, false)
	portsOfAnotherNetwork(t, apply)
	apply(noTable)
	expect("all removed", "203.0.113.5", server4, true)
	if output, err := exec.Command(NFT, "list", "tables").CombinedOutput(); err != nil || len(output) > 0 {
		t.Errorf("left behind: %s %v", output, err)
	}
	if !t.Failed() {
		t.Log("the rules work")
	}
}

// portsOfAnotherNetwork closes ports for a second network behind a real cable:
// what goes through "lo" is from the server itself and always gets in.
func portsOfAnotherNetwork(t *testing.T, apply func(string)) {
	t.Helper()
	run := func(args string) {
		t.Helper()
		if output, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %s", args, output)
		}
	}
	type try struct {
		from, to string
		answer   chan error
	}
	tries, outside := make(chan try), make(chan string)
	defer close(tries)
	go func() {
		// This thread moves to the other network, and ends with the goroutine.
		runtime.LockOSThread()
		if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
			close(outside)
			return
		}
		outside <- fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), syscall.Gettid())
		for next := range tries {
			if strings.HasPrefix(next.from, "ip ") { // a command for that network
				output, err := exec.Command("ip", strings.Fields(next.from)[1:]...).CombinedOutput()
				if err != nil {
					err = fmt.Errorf("%s: %w: %s", next.from, err, output)
				}
				next.answer <- err
				continue
			}
			dialer := net.Dialer{Timeout: 700 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(next.from)}}
			conn, err := dialer.Dial("tcp", next.to)
			if err == nil {
				conn.Close()
			}
			next.answer <- err
		}
	}()
	path, ok := <-outside
	if !ok {
		t.Fatal("no second network")
	}
	there := func(from, to string) error {
		answer := make(chan error)
		tries <- try{from, to, answer}
		return <-answer
	}
	run("link add name here type veth peer name there")
	run("link set there netns " + path)
	// The bridge stands for that of Docker.
	for _, args := range []string{"link add name docker9 type bridge", "link set here master docker9", "link set here up", "link set docker9 up",
		"addr add 203.0.113.129/25 dev docker9", "addr add 172.30.0.1/24 dev docker9", "-6 addr add 2001:db8:9::1/64 dev docker9 nodad"} {
		run(args)
	}
	for _, args := range []string{"ip link set there up", "ip addr add 203.0.113.130/25 dev there", "ip addr add 203.0.113.131/25 dev there",
		"ip addr add 172.30.0.2/24 dev there", "ip -6 addr add 2001:db8:9::2/64 dev there nodad"} {
		if err := there(args, ""); err != nil {
			t.Fatal(err)
		}
	}
	listen := func(address string) (string, int) {
		l, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		port := l.Addr().(*net.TCPAddr).Port
		return strconv.Itoa(port), port
	}
	closed, number := listen(":0")
	other, _ := listen(":0")
	expect := func(when, from, to string, open bool) {
		t.Helper()
		if err := there(from, to); (err == nil) != open {
			t.Errorf("%s: %s to %s: %v, want open: %v", when, from, to, err, open)
		}
	}
	apply(script(saved{}, nil, time.Now()))
	expect("nothing closed", "203.0.113.130", "203.0.113.129:"+closed, true)
	expect("nothing closed", "2001:db8:9::2", "[2001:db8:9::1]:"+closed, true)
	apply(script(saved{Ports: []model.ClosedPort{{Port: number, Proto: "tcp"}}}, []string{"203.0.113.131"}, time.Now()))
	expect("closed", "203.0.113.130", "203.0.113.129:"+closed, false)
	expect("closed", "2001:db8:9::2", "[2001:db8:9::1]:"+closed, false)
	expect("another port", "203.0.113.130", "203.0.113.129:"+other, true)
	expect("a pinned address", "203.0.113.131", "203.0.113.129:"+closed, true)
	expect("a container", "172.30.0.2", "172.30.0.1:"+closed, true)
	conn, err := net.DialTimeout("tcp", "203.0.113.129:"+closed, time.Second)
	if err != nil {
		t.Errorf("the server itself: %v", err)
	} else {
		conn.Close()
	}
	apply(script(saved{Ports: []model.ClosedPort{{Port: number, Proto: "udp"}}}, []string{"2001:db8:9::77"}, time.Now()))
	expect("only udp is closed", "203.0.113.130", "203.0.113.129:"+closed, true)
}

// A block that a wrong clock made too long is shortened in the file too, even
// by a request that fails afterwards.
func TestShortenedIsSaved(t *testing.T) {
	s := testState(t)
	if err := s.change(block("192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	for ip := range s.Blocks {
		s.Blocks[ip] = s.now().AddDate(3, 0, 0)
	}
	if err := s.change(Request{Op: OpUnblock, IP: "not an address"}); err == nil {
		t.Fatal("accepted")
	}
	data, err := os.ReadFile(filepath.Join(s.dir, "blocks.json"))
	if err != nil || strings.Contains(string(data), strconv.Itoa(s.now().Year()+3)) || !strings.Contains(string(data), "192.0.2.1") {
		t.Errorf("%s %v", data, err)
	}
}
