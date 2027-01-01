package checks

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

func noNewPorts(context.Context, []store.KnownPort) ([]store.KnownPort, error) { return nil, nil }

func checkPorts(t *testing.T, server assess.Server, memory func(context.Context, []store.KnownPort) ([]store.KnownPort, error)) *Report {
	t.Helper()
	report, err := Run(t.Context(), []Check{Ports(server, memory)})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func describe(findings []model.Finding) string {
	all := []string{}
	for _, f := range findings {
		all = append(all, strings.Join(append([]string{string(f.Severity), f.Subject}, f.Reasons...), " "))
	}
	return strings.Join(all, "|")
}

func host(proto, address string, port int, process string) assess.Server {
	return assess.Server{NetworkRead: true, Ports: []model.Port{{Proto: proto, Address: address, Port: port, Process: process}}}
}

func docker(image, address string, hostPort, port int) assess.Server {
	return assess.Server{NetworkRead: true, Containers: []model.Container{{Name: "c", Image: image, State: "running",
		Ports: []model.PublishedPort{{Proto: "tcp", HostAddress: address, HostPort: hostPort, ContainerPort: port}}}},
		Ports: []model.Port{{Proto: "tcp", Address: address, Port: hostPort, Process: "docker-proxy"}}}
}

func TestPortRules(t *testing.T) {
	const pg = "red postgresql 5432/tcp exposed_db"
	tests := []struct {
		name   string
		server assess.Server
		want   string
	}{
		{"local", host("tcp", "127.0.0.1", 5432, "postgres"), ""},
		{"local, IPv6", host("tcp6", "::1", 5432, "postgres"), ""},
		{"everywhere", host("tcp", "0.0.0.0", 5432, "postgres"), pg},
		{"everywhere, IPv6", host("tcp6", "::", 5432, "postgres"), pg},
		{"private", host("tcp", "10.0.0.5", 5432, "postgres"), ""},
		{"private 172", host("tcp", "172.31.0.5", 5432, "postgres"), ""},
		{"not private 172", host("tcp", "172.32.0.5", 5432, "postgres"), pg},
		{"Tailscale", host("tcp", "100.100.1.1", 5432, "postgres"), ""},
		{"private, IPv6", host("tcp6", "fd00::5", 5432, "postgres"), ""},
		{"public address", host("tcp", "203.0.113.5", 5432, "postgres"), pg},
		{"address not understood", host("tcp", "?", 5432, "postgres"), pg},
		{"redis on another port", host("tcp", "0.0.0.0", 6380, "redis-server"), "red redis 6380/tcp exposed_db"},
		{"owner not found", host("tcp", "0.0.0.0", 6379, ""), "red redis 6379/tcp exposed_db guessed_by_port"},
		{"java", host("tcp6", "::", 9200, "java"), "red elasticsearch 9200/tcp exposed_db guessed_by_port"},
		{"memcached, UDP", host("udp", "0.0.0.0", 11211, "memcached"), "red memcached 11211/udp exposed_db"},
		{"UDP on the number of a database", host("udp", "0.0.0.0", 5432, "x"), ""},
		{"Docker API", host("tcp6", "::", 2375, "dockerd"), "red docker 2375/tcp exposed_docker_api guessed_by_port"},
		{"Docker Swarm", host("tcp6", "::", 2377, "dockerd"), ""},
		{"ollama", host("tcp", "0.0.0.0", 11434, "ollama"), "yellow ollama 11434/tcp exposed_ai"},
		{"web", host("tcp", "0.0.0.0", 443, "nginx"), ""},
		{"other", host("tcp", "0.0.0.0", 3000, "node"), ""},
		{"container", docker("postgres:16", "0.0.0.0", 15432, 5432), "red postgresql 15432/tcp exposed_db published_by_docker"},
		{"container, long name", docker("ghcr.io:5000/x/Postgres:16@sha256:ab", "::", 5432, 5432), pg + " published_by_docker"},
		{"container, own image", docker("mydb", "0.0.0.0", 7000, 3306), "red mysql 7000/tcp exposed_db published_by_docker guessed_by_port"},
		{"container, local", docker("postgres", "127.0.0.1", 5432, 5432), ""},
		{"exporter", docker("x/redis-exporter", "0.0.0.0", 9121, 9121), ""},
		{"panel", docker("phpmyadmin/phpmyadmin:5", "0.0.0.0", 8080, 80), "yellow phpmyadmin 8080/tcp exposed_panel published_by_docker"},
		{"web container on 5432 outside", docker("nginx", "0.0.0.0", 5432, 80), ""},
	}
	for _, test := range tests {
		if got := describe(checkPorts(t, test.server, noNewPorts).Findings); got != test.want {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
		}
	}
	both := host("tcp", "0.0.0.0", 5432, "postgres")
	both.Ports = append(both.Ports, model.Port{Proto: "tcp6", Address: "::", Port: 5432, Process: "postgres"},
		model.Port{Proto: "tcp", Address: "203.0.113.5", Port: 5432, Process: "postgres"})
	if got := describe(checkPorts(t, both, noNewPorts).Findings); got != pg {
		t.Errorf("one port with several addresses: %q", got)
	}
}

func TestNewPorts(t *testing.T) {
	server := assess.Server{NetworkRead: true, Ports: []model.Port{
		{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Process: "node"}, {Proto: "tcp6", Address: "::", Port: 8080, Process: "node"},
		{Proto: "tcp", Address: "0.0.0.0", Port: 443, Process: "nginx"}, {Proto: "tcp", Address: "0.0.0.0", Port: 6379, Process: "redis-server"},
		{Proto: "tcp", Address: "127.0.0.1", Port: 9000, Process: "php-fpm"}, {Proto: "tcp", Address: "10.0.0.5", Port: 9100, Process: "x"},
		{Proto: "udp", Address: "0.0.0.0", Port: 50000, Process: "x"}, {Proto: "udp", Address: "0.0.0.0", Port: 51820, Process: "x"},
		{Proto: "udp", Address: "0.0.0.0", Port: 1194, Process: "openvpn"}}}
	var asked []store.KnownPort
	everything := func(_ context.Context, open []store.KnownPort) ([]store.KnownPort, error) {
		asked = open
		return open, nil
	}
	report := checkPorts(t, server, everything)
	names := []string{}
	for _, p := range asked {
		names = append(names, p.Process)
	}
	if want := []string{"nginx", "openvpn", "redis-server", "node"}; !slices.Equal(names, want) {
		t.Errorf("remembered %v, want %v", names, want)
	}
	if got, want := describe(report.Findings), "red redis 6379/tcp exposed_db|yellow port 1194/udp new_port opened_by|yellow port 8080/tcp new_port opened_by"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}

	asked = nil
	server.NetworkRead = false
	report = checkPorts(t, server, everything)
	if asked != nil || len(report.Findings) != 1 || len(report.Notes) != 1 || report.Covers(model.Finding{Kind: KindPort}) {
		t.Errorf("incomplete list: asked %v, %+v", asked, report)
	}
	server.NetworkRead = true
	failed := func(context.Context, []store.KnownPort) ([]store.KnownPort, error) { return nil, errors.New("x") }
	if report = checkPorts(t, server, failed); len(report.Notes) != 1 || report.Covers(model.Finding{Kind: KindPort}) {
		t.Errorf("database failed: %+v", report)
	}
}

// SSH is on 2222, and somebody else waits on the ports that look usual.
func TestUsualPorts(t *testing.T) {
	everything := func(_ context.Context, open []store.KnownPort) ([]store.KnownPort, error) { return open, nil }
	for _, c := range []struct {
		name   string
		server assess.Server
		want   string
	}{
		{"sshd", host("tcp", "0.0.0.0", 22, "sshd"), ""},
		{"ssh.socket", host("tcp6", "::", 22, "systemd"), ""},
		{"caddy", host("tcp", "0.0.0.0", 443, "caddy"), ""},
		{"web container", docker("my/site", "0.0.0.0", 80, 8080), ""},
		{"moved sshd", host("tcp", "0.0.0.0", 2222, "sshd"), "yellow port 2222/tcp new_port opened_by"},
		{"nc on 22", host("tcp", "0.0.0.0", 22, "nc"), "yellow port 22/tcp new_port opened_by"},
		{"python on 443", host("tcp", "0.0.0.0", 443, "python3"), "yellow port 443/tcp new_port opened_by"},
		{"unknown on 80", host("tcp", "0.0.0.0", 80, ""), "yellow port 80/tcp new_port"},
		{"container on 22", docker("my/tool", "0.0.0.0", 22, 22), "yellow port 22/tcp new_port published_by_docker"},
	} {
		if got := describe(checkPorts(t, c.server, everything).Findings); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestPortCovers(t *testing.T) {
	server := assess.Server{NetworkRead: true, Containers: []model.Container{{Name: "on", State: "running"}, {Name: "off", State: "exited"}}}
	report := checkPorts(t, server, noNewPorts)
	for container, want := range map[string]bool{"": true, "on": true, "off": false, "deleted": true} {
		if report.Covers(model.Finding{Kind: KindPort, Container: container}) != want {
			t.Errorf("container %q: %v", container, !want)
		}
	}
	server.NoDocker = true
	if report = checkPorts(t, server, noNewPorts); report.Covers(model.Finding{Kind: KindPort, Container: "deleted"}) {
		t.Error("Docker is switched off")
	}
}

// A user opens thousands of ports with a program called redis-server.
func TestManyPorts(t *testing.T) {
	server := assess.Server{NetworkRead: true, Ports: []model.Port{{Proto: "tcp", Address: "::", Port: 27017, Process: "mongod"}}}
	for port := range 3000 {
		server.Ports = append(server.Ports, model.Port{Proto: "tcp", Address: "0.0.0.0", Port: 2000 + port, Process: "redis-server"})
	}
	report := checkPorts(t, server, noNewPorts)
	if len(report.Findings) != maxPortFindings || !strings.Contains(describe(report.Findings), "mongodb 27017") {
		t.Errorf("%d findings: %.300s", len(report.Findings), describe(report.Findings))
	}
	if len(report.Notes) != 1 || report.Notes[0].Params["count"] != "2951" || report.Covers(model.Finding{Kind: KindPort}) {
		t.Errorf("%+v", report.Notes)
	}
}

// The same with ports that a service could have, and a real one that is unusual.
func TestManyPortsOfUser(t *testing.T) {
	server := assess.Server{NetworkRead: true, Ports: []model.Port{{Proto: "tcp", Address: "::", Port: 30000, Process: "mongod", Unit: "mongod.service"}}}
	for port := range 3000 {
		server.Ports = append(server.Ports, model.Port{Proto: "tcp", Address: "0.0.0.0", Port: 2000 + port, Process: "redis-server", Unit: "user-1000.slice"})
	}
	report := checkPorts(t, server, noNewPorts)
	if !strings.Contains(describe(report.Findings), "mongodb 30000") {
		t.Errorf("the service is hidden: %.300s", describe(report.Findings))
	}
	for _, f := range report.Findings {
		if f.ByUser() != (f.Port != 30000) {
			t.Errorf("owner of %+v", f)
		}
	}
}

func TestDatabaseOnPrivateAddress(t *testing.T) {
	open := ListPorts([]model.Port{{Proto: "tcp", Address: "10.0.0.5", Port: 5432, Process: "postgres"},
		{Proto: "tcp", Address: "127.0.0.1", Port: 6379, Process: "redis-server"}, {Proto: "tcp", Address: "10.0.0.5", Port: 80, Process: "nginx"}}, nil)
	private := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("fe80::1")}
	if got := insideNotes(open, private); len(got) != 1 || got[0].Params["port"] != "5432" {
		t.Errorf("%+v", got)
	}
	if got := insideNotes(open, append(private, netip.MustParseAddr("8.8.8.8"))); len(got) != 0 {
		t.Errorf("with a public address: %+v", got)
	}
}

func TestClosedPortIsNoFinding(t *testing.T) {
	server := docker("postgres:16", "0.0.0.0", 15432, 5432)
	server.ClosedPorts = []model.ClosedPort{{Port: 15432, Proto: "udp"}}
	if report := checkPorts(t, server, noNewPorts); len(report.Findings) != 1 {
		t.Errorf("only udp is closed: %s", describe(report.Findings))
	}
	server.ClosedPorts = []model.ClosedPort{{Port: 15432, Proto: "tcp"}}
	if report := checkPorts(t, server, noNewPorts); len(report.Findings) != 0 {
		t.Errorf("closed: %s", describe(report.Findings))
	}
}

func TestMarkSSH(t *testing.T) {
	known := model.SSHConfig{Installed: true, Known: true, Ports: []int{2222}}
	for _, test := range []struct {
		name string
		p    OpenPort
		ssh  model.SSHConfig
		err  error
		want bool
	}{
		{"its port", OpenPort{Proto: "tcp", Port: 2222}, known, nil, true},
		{"its process", OpenPort{Proto: "tcp", Port: 2200, Process: "sshd"}, known, nil, true},
		{"systemd waits for it", OpenPort{Proto: "tcp", Port: 2200, Process: "systemd"}, known, nil, true},
		{"udp", OpenPort{Proto: "udp", Port: 2222}, known, nil, false},
		{"another", OpenPort{Proto: "tcp", Port: 6379, Process: "redis-server"}, known, nil, false},
		{"no sshd", OpenPort{Proto: "tcp", Port: 6379}, model.SSHConfig{}, nil, false},
		{"settings not known", OpenPort{Proto: "tcp", Port: 6379}, model.SSHConfig{Installed: true}, nil, true},
		{"no answer", OpenPort{Proto: "tcp", Port: 6379}, model.SSHConfig{}, errors.New("x"), true},
		{"a container", OpenPort{Proto: "tcp", Port: 6379, Container: "c"}, model.SSHConfig{}, errors.New("x"), false},
	} {
		open := []OpenPort{test.p}
		if MarkSSH(open, test.ssh, test.err); open[0].SSH != test.want {
			t.Errorf("%s: %v", test.name, open[0].SSH)
		}
	}
}
