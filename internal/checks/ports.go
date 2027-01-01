package checks

import (
	"cmp"
	"context"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/Yescrypt/serverqalqon/internal/assess"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

// Reason codes of the port findings.
const (
	ReasonExposedDocker = "exposed_docker_api" // equal to root for everybody
	ReasonExposedDB     = "exposed_db"
	ReasonExposedPanel  = "exposed_panel"
	ReasonExposedAI     = "exposed_ai"
	ReasonNewPort       = "new_port"
	ReasonOpenedBy      = "opened_by" // beside new_port, when the program is known

	ReasonPublished = "published_by_docker" // the rules of UFW do not apply to it
	ReasonByNumber  = "guessed_by_port"     // the program was not recognized
)

// A user can open thousands of ports. The rest is counted in a note.
const maxPortFindings = 50

// Scope tells who can reach a port.
type Scope string

const (
	ScopeLocal    Scope = "local"    // only this server
	ScopeInternal Scope = "internal" // a private network or VPN
	ScopePublic   Scope = "public"   // everybody, unless the provider has a firewall
)

// OpenPort is one port with everything that is known about it.
type OpenPort struct {
	Proto     string // "tcp" or "udp"
	Port      int
	Process   string // of the host, empty when the owner was not found
	Container string // name, empty for the host
	Scope     Scope
	Service   string // "postgresql", ... or "" when it is nothing special
	Guessed   bool   // only the number tells the service
	Owner     string // user ID when a user's session opened it, "" for a service
	SSH       bool   // set by MarkSSH: the owner may come in here

	inside int // port in the container
}

// service is a program that should not be open to everybody.
type service struct {
	name      string
	severity  model.Severity
	reason    string
	processes []string
	images    []string // last part of the name, without the tag
	ports     []int    // the usual ones
}

var services = []service{
	{"docker", model.Red, ReasonExposedDocker, nil, nil, []int{2375}}, // by number only: dockerd has harmless ports too
	{"postgresql", model.Red, ReasonExposedDB, []string{"postgres"},
		[]string{"postgres", "postgresql", "postgis", "timescaledb", "timescaledb-ha", "pgvector"}, []int{5432}},
	{"mysql", model.Red, ReasonExposedDB, []string{"mysqld", "mariadbd"},
		[]string{"mysql", "mysql-server", "mariadb", "percona", "percona-server"}, []int{3306, 33060}},
	{"redis", model.Red, ReasonExposedDB, []string{"redis-server", "valkey-server", "redis-sentinel", "keydb-server"},
		[]string{"redis", "redis-stack", "redis-stack-server", "valkey", "keydb"}, []int{6379}},
	{"mongodb", model.Red, ReasonExposedDB, []string{"mongod", "mongos"},
		[]string{"mongo", "mongodb", "mongodb-community-server"}, []int{27017}},
	{"elasticsearch", model.Red, ReasonExposedDB, nil, []string{"elasticsearch", "opensearch"}, []int{9200, 9300}},
	{"memcached", model.Red, ReasonExposedDB, []string{"memcached"}, []string{"memcached"}, []int{11211}},
	{"phpmyadmin", model.Yellow, ReasonExposedPanel, nil, []string{"phpmyadmin"}, nil},
	{"adminer", model.Yellow, ReasonExposedPanel, nil, []string{"adminer"}, nil},
	{"ollama", model.Yellow, ReasonExposedAI, []string{"ollama"}, []string{"ollama"}, []int{11434}},
}

// Ports judges what can be reached from outside. It cannot see the firewall of
// the provider, so the texts say "may be open".
func Ports(server assess.Server, memory func(ctx context.Context, open []store.KnownPort) ([]store.KnownPort, error)) Check {
	return Check{Name: "ports", Kinds: []string{KindPort}, Run: func(ctx context.Context) (Result, error) {
		// What the owner has closed waits for nobody outside. When it is opened
		// again it is told like a new one.
		open := slices.DeleteFunc(ListPorts(server.Ports, server.Containers), func(p OpenPort) bool {
			return slices.Contains(server.ClosedPorts, p.Closed())
		})
		result := Result{Covers: func(f model.Finding) bool { return portCovered(f, server) }}
		for _, p := range open {
			if f, bad := judgePort(p); bad {
				result.Findings = append(result.Findings, f)
			}
		}
		if server.NetworkRead {
			// An incomplete list would make ports look closed and then new.
			fresh, err := newPorts(ctx, open, memory)
			if err != nil {
				return Result{}, err
			}
			result.Findings = append(result.Findings, fresh...)
		} else {
			result.Notes = append(result.Notes, assess.Note{Code: "network_unknown"})
		}
		addresses, err := interfaceAddresses()
		if err != nil {
			return Result{}, err
		}
		result.Notes = append(result.Notes, insideNotes(open, addresses)...)
		cutPorts(&result)
		return result, nil
	}}
}

// insideNotes tells about databases on a private address when the server has no
// public one. In a cloud such as AWS the provider then often passes a public
// address on to the private one, and only the owner can know that.
func insideNotes(open []OpenPort, addresses []netip.Addr) []assess.Note {
	if slices.ContainsFunc(addresses, func(a netip.Addr) bool { return scopeOf(a.String()) == ScopePublic }) {
		return nil
	}
	notes := []assess.Note{}
	for _, p := range open {
		dangerous := slices.ContainsFunc(services, func(s service) bool { return s.name == p.Service && s.severity == model.Red })
		if p.Scope != ScopeInternal || !dangerous {
			continue
		}
		note := assess.Note{Code: "port_inside", Params: map[string]string{"service": p.Service, "port": strconv.Itoa(p.Port)}}
		if !slices.ContainsFunc(notes, func(n assess.Note) bool { return n.Params["port"] == note.Params["port"] }) && len(notes) < maxPortFindings {
			notes = append(notes, note)
		}
	}
	return notes
}

// cutPorts keeps the ports that an ordinary user cannot fake: those that his
// session did not open come first. Then the usual ones: a port that is taken
// cannot be opened again.
func cutPorts(result *Result) {
	result.Findings = joinSame(result.Findings)
	if len(result.Findings) <= maxPortFindings {
		return
	}
	usual := func(f model.Finding) int {
		if f.Container != "" || f.Port < 1024 || slices.ContainsFunc(services, func(s service) bool { return slices.Contains(s.ports, f.Port) }) {
			return 0
		}
		return 1
	}
	byUser := func(f model.Finding) int {
		if f.ByUser() {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(result.Findings, func(a, b model.Finding) int {
		return cmp.Or(byUser(a)-byUser(b), usual(a)-usual(b), b.Severity.Rank()-a.Severity.Rank(), a.Port-b.Port)
	})
	result.Notes = append(result.Notes, assess.Note{Code: "ports_cut",
		Params: map[string]string{"count": strconv.Itoa(len(result.Findings) - maxPortFindings)}})
	result.Findings = slices.Clone(result.Findings[:maxPortFindings])
	result.Covers = func(model.Finding) bool { return false }
}

// joinSame leaves one finding for a port that is open with IPv4 and IPv6.
func joinSame(all []model.Finding) []model.Finding {
	seen := map[string]bool{}
	return slices.DeleteFunc(all, func(f model.Finding) bool {
		again := seen[f.Fingerprint]
		seen[f.Fingerprint] = true
		return again
	})
}

// portCovered: a port of a stopped container is closed for now, but it opens
// again with the container, so nothing was solved.
func portCovered(f model.Finding, server assess.Server) bool {
	if !server.NetworkRead {
		return false
	}
	if f.Container == "" {
		return true
	}
	return !server.NoDocker && !slices.ContainsFunc(server.Containers, func(c model.Container) bool {
		return c.Name == f.Container && c.State != "running"
	})
}

func judgePort(p OpenPort) (model.Finding, bool) {
	if p.Scope != ScopePublic || p.Service == "" {
		return model.Finding{}, false
	}
	s := services[slices.IndexFunc(services, func(s service) bool { return s.name == p.Service })]
	f := portFinding(p, s.severity, p.Service, s.reason)
	if p.Guessed {
		f.Reasons = append(f.Reasons, ReasonByNumber)
	}
	return f, true
}

func portFinding(p OpenPort, severity model.Severity, name, reason string) model.Finding {
	f := finding(KindPort, severity, name+" "+strconv.Itoa(p.Port)+"/"+p.Proto, reason)
	f.Port, f.Container, f.Owner = p.Port, p.Container, p.Owner
	if p.Container != "" {
		f.Reasons = append(f.Reasons, ReasonPublished)
	}
	return f
}

// newPorts tells about ports that were not open when ServerQalqon was installed.
func newPorts(ctx context.Context, open []OpenPort, memory func(context.Context, []store.KnownPort) ([]store.KnownPort, error)) ([]model.Finding, error) {
	public, byKey := []store.KnownPort{}, map[store.KnownPort]OpenPort{}
	for _, p := range open {
		// Programs that only ask something get a random high UDP port for it.
		if p.Scope != ScopePublic || p.Proto == "udp" && p.Port >= 32768 {
			continue
		}
		key := store.KnownPort{Proto: p.Proto, Port: p.Port, Process: cmp.Or(p.Container, p.Process)}
		if _, known := byKey[key]; !known {
			byKey[key] = p
			public = append(public, key)
		}
	}
	fresh, err := memory(ctx, public)
	if err != nil {
		return nil, err
	}
	findings := []model.Finding{}
	for _, key := range fresh {
		p := byKey[key]
		if p.Service != "" || usualPort(p) {
			continue // the first is told anyway, the others are for everybody
		}
		// The program is not in the subject: its owner is not found every time.
		f := portFinding(p, model.Yellow, "port", ReasonNewPort)
		if f.Current = key.Process; p.Container == "" && p.Process != "" {
			f.Reasons = append(f.Reasons, ReasonOpenedBy)
		}
		findings = append(findings, f)
	}
	return findings, nil
}

var webServers = []string{"nginx", "apache2", "httpd", "caddy", "haproxy", "traefik", "lighttpd", "litespeed", "lshttpd", "openlitespeed", "envoy", "varnishd"}

// usualPort: everybody has SSH and a site. The number alone says nothing: where
// SSH was moved to another port, something else can wait on 22. A name can be
// faked, so this only keeps the usual quiet and proves nothing.
func usualPort(p OpenPort) bool {
	switch {
	case p.Proto != "tcp":
		return false
	case p.Port == 22: // systemd listens for sshd on newer Ubuntu
		return p.Container == "" && (p.Process == "sshd" || p.Process == "systemd")
	case p.Port == 80 || p.Port == 443:
		return p.Container != "" || slices.Contains(webServers, p.Process)
	}
	return false
}

// ListPorts joins the ports of the host with those that Docker publishes.
func ListPorts(ports []model.Port, containers []model.Container) []OpenPort {
	list := []OpenPort{}
	published := map[OpenPort]bool{}
	for _, c := range containers {
		for _, p := range c.Ports {
			if p.HostPort == 0 {
				continue
			}
			open := OpenPort{Proto: p.Proto, Port: p.HostPort, Container: c.Name, Scope: scopeOf(p.HostAddress), inside: p.ContainerPort}
			open.Service, open.Guessed = recognize(open, func(s service) bool { return slices.Contains(s.images, imageName(c.Image)) })
			list = append(list, open)
			published[OpenPort{Proto: p.Proto, Port: p.HostPort}] = true
		}
	}
	for _, p := range ports {
		open := OpenPort{Proto: strings.TrimSuffix(p.Proto, "6"), Port: p.Port, Process: p.Process, Scope: scopeOf(p.Address), inside: p.Port}
		if user, ok := strings.CutPrefix(p.Unit, "user-"); ok && user != "0.slice" {
			open.Owner = strings.TrimSuffix(user, ".slice")
		}
		if p.Process == "docker-proxy" && published[OpenPort{Proto: open.Proto, Port: open.Port}] {
			continue // it only passes the port of a container on
		}
		open.Service, open.Guessed = recognize(open, func(s service) bool { return slices.Contains(s.processes, p.Process) })
		list = append(list, open)
	}
	slices.SortFunc(list, func(a, b OpenPort) int {
		return cmp.Or(a.Port-b.Port, cmp.Compare(a.Proto, b.Proto), cmp.Compare(a.Container, b.Container),
			cmp.Compare(a.Owner, b.Owner), // a service first, it stands for the port then
			cmp.Compare(a.Process, b.Process), cmp.Compare(a.Scope, b.Scope))
	})
	return slices.Compact(list)
}

// Closed is this port as the blocker knows it.
func (p OpenPort) Closed() model.ClosedPort { return model.ClosedPort{Port: p.Port, Proto: p.Proto} }

// MarkSSH finds the ports that must stay open, so that the owner does not lock
// himself out. When the settings of sshd are not known, that is every port of the host.
func MarkSSH(open []OpenPort, ssh model.SSHConfig, err error) {
	unknown := err != nil || ssh.Installed && !ssh.Known
	for i, p := range open {
		// systemd can listen for sshd, on a port that sshd itself does not know.
		named := slices.Contains([]string{"sshd", "dropbear", "systemd"}, p.Process)
		open[i].SSH = p.Proto == "tcp" && p.Container == "" && (unknown || named || slices.Contains(ssh.Ports, p.Port))
	}
}

// recognize trusts the name first. The number is for programs like java, whose
// name says nothing, and for a proxy in front of a database.
func recognize(p OpenPort, named func(service) bool) (name string, guessed bool) {
	if p.Proto == "udp" && p.inside != 11211 { // only memcached is dangerous there
		return "", false
	}
	for _, s := range services {
		if named(s) {
			return s.name, false
		}
	}
	for _, s := range services {
		if slices.Contains(s.ports, p.inside) || p.Container == "" && slices.Contains(s.ports, p.Port) {
			return s.name, true
		}
	}
	return "", false
}

// imageName: "ghcr.io/x/postgres:16@sha256:..." -> "postgres".
func imageName(image string) string {
	image, _, _ = strings.Cut(image, "@")
	name, _, _ := strings.Cut(path.Base(image), ":")
	return strings.ToLower(name)
}

// carrierNAT is used by Tailscale and by providers for their own networks.
var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

// scopeOf calls an address public when it is not understood.
func scopeOf(address string) Scope {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return ScopePublic
	}
	ip = ip.Unmap().WithZone("")
	switch {
	case ip.IsLoopback():
		return ScopeLocal
	case ip.IsPrivate(), ip.IsLinkLocalUnicast(), carrierNAT.Contains(ip):
		return ScopeInternal
	}
	return ScopePublic
}
