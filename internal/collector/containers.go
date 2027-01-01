package collector

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

const (
	dockerSocket       = "/var/run/docker.sock"
	dockerTimeout      = 10 * time.Second // for one request
	dockerMaxList      = 16 << 20
	dockerMaxContainer = 4 << 20
	dockerMaxPath      = 4096 // PATH_MAX
)

// The warnings that mean "there are no containers" and not "some are missing".
const (
	WarnDockerMissing    = "docker: not installed"
	WarnDockerNotRunning = "docker: not running"
)

// The errors are fixed texts: those of net/http and encoding/json can quote
// the answer, and the answer contains passwords from Env.
var (
	errDockerMissing    = errors.New(WarnDockerMissing)
	errDockerNotRunning = errors.New(WarnDockerNotRunning)
	errDockerRequest    = errors.New("docker: request failed")
	errDockerGone       = errors.New("docker: container is gone")
	errDockerTooLarge   = errors.New("docker: answer is too large")
	errDockerJSON       = errors.New("docker: answer is not understood")
)

var dockerID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// readContainers lists all Docker containers, stopped ones too.
func readContainers(ctx context.Context) ([]model.Container, []string, error) {
	return dockerReadAll(ctx, dockerSocket)
}

func dockerReadAll(ctx context.Context, socket string) ([]model.Container, []string, error) {
	containers, warnings := []model.Container{}, []string{}
	client := dockerClient(socket)
	defer client.CloseIdleConnections()

	ids, err := dockerList(ctx, client)
	if err != nil {
		return containers, append(warnings, dockerListWarning(err)), ctx.Err()
	}
	for _, id := range ids {
		if !dockerID.MatchString(id) {
			warnings = append(warnings, "docker: skipped a container with an unexpected id")
			continue
		}
		container, problems, err := dockerInspect(ctx, client, id)
		if ctx.Err() != nil {
			return containers, warnings, ctx.Err()
		}
		if errors.Is(err, errDockerGone) {
			continue // removed since we asked for the list
		}
		if err != nil {
			slog.Warn("cannot read container", "id", id[:12], "error", err)
			warnings = append(warnings, "docker: could not read container "+id[:12])
			continue
		}
		containers = append(containers, container)
		warnings = append(warnings, problems...)
	}
	slices.SortFunc(containers, func(a, b model.Container) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	return containers, warnings, nil
}

func dockerListWarning(err error) string {
	if errors.Is(err, errDockerMissing) || errors.Is(err, errDockerNotRunning) {
		return err.Error()
	}
	slog.Warn("cannot list containers", "error", err)
	return "docker: could not read the container list"
}

// dockerClient talks to the unix socket and to nothing else. Its transport has
// no Proxy, so HTTP_PROXY from the environment is ignored.
func dockerClient(socket string) *http.Client {
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}
	return &http.Client{
		Transport:     &http.Transport{DialContext: dial},
		Timeout:       dockerTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// dockerList returns the ids of all containers.
func dockerList(ctx context.Context, client *http.Client) ([]string, error) {
	var list []struct{ Id string }
	if err := dockerGet(ctx, client, "/containers/json?all=1", dockerMaxList, &list); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(list))
	for _, entry := range list {
		ids = append(ids, entry.Id)
	}
	return ids, nil
}

// dockerGet is the only place that sends a request, and it can only send GET.
func dockerGet(ctx context.Context, client *http.Client, path string, limit int64, answer any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return errDockerRequest
	}
	response, err := client.Do(request)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errDockerMissing
	case errors.Is(err, syscall.ECONNREFUSED):
		return errDockerNotRunning
	case err != nil:
		return errDockerRequest
	}
	defer response.Body.Close()

	if response.StatusCode == http.StatusNotFound {
		return errDockerGone
	}
	if response.StatusCode != http.StatusOK {
		return errDockerRequest
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return errDockerRequest
	}
	if int64(len(body)) > limit {
		return errDockerTooLarge
	}
	if json.Unmarshal(body, answer) != nil {
		return errDockerJSON
	}
	return nil
}

// dockerDetails has only the fields we need from GET /containers/{id}/json.
// https://docs.docker.com/reference/api/engine/version/v1.52/
type dockerDetails struct {
	Name  string
	State struct {
		Status    string
		Pid       int
		StartedAt string
	}
	Config struct {
		Image      string
		WorkingDir string
		Env        dockerVersions
	}
	HostConfig struct {
		Privileged bool
		Binds      []string // "/host/path:/container/path:options"
	}
	Mounts []struct {
		Source string
	}
	NetworkSettings struct {
		// Key "8080/tcp". The value is null when the port is not published.
		Ports map[string][]dockerBinding
	}
}

type dockerBinding struct {
	HostIp   string
	HostPort string
}

// dockerVersions is Env without everything we may not keep. The filter sits in
// the decoder, so no other code ever holds the passwords that Env contains.
type dockerVersions map[string]string

func (v *dockerVersions) UnmarshalJSON(data []byte) error {
	var env []string
	if json.Unmarshal(data, &env) != nil {
		return errDockerJSON
	}
	*v = dockerVersions{}
	for _, entry := range env {
		name, value, _ := strings.Cut(entry, "=")
		switch name {
		case "NODE_VERSION", "PHP_VERSION", "PYTHON_VERSION", "NGINX_VERSION",
			"PG_VERSION", "PG_MAJOR", "MYSQL_VERSION", "MARIADB_VERSION", "REDIS_VERSION":
			(*v)[name] = model.CleanName(value)
		}
	}
	return nil
}

func dockerInspect(ctx context.Context, client *http.Client, id string) (model.Container, []string, error) {
	var details dockerDetails
	if err := dockerGet(ctx, client, "/containers/"+id+"/json", dockerMaxContainer, &details); err != nil {
		return model.Container{}, nil, err
	}
	container := model.Container{
		ID:         id,
		Name:       model.CleanName(strings.TrimPrefix(details.Name, "/")),
		Image:      model.CleanName(details.Config.Image),
		State:      model.CleanName(details.State.Status),
		PID:        details.State.Pid,
		StartedAt:  dockerTime(details.State.StartedAt),
		WorkingDir: details.Config.WorkingDir,
		Privileged: details.HostConfig.Privileged,
		DockerSock: dockerHasSocket(details),
		Versions:   details.Config.Env,
	}
	if container.Versions == nil {
		container.Versions = map[string]string{}
	}

	var warnings []string
	if !dockerPlainPath(container.WorkingDir) {
		// This path will be opened later. A cleaned path is a different
		// folder, so no path is better than a wrong one.
		container.WorkingDir = ""
		warnings = append(warnings, "docker: unusual working folder in container "+container.Name)
	}
	ports, complete := dockerPorts(details.NetworkSettings.Ports)
	container.Ports = ports
	if !complete {
		warnings = append(warnings, "docker: could not read all ports of container "+container.Name)
	}
	return container, warnings, nil
}

// dockerPlainPath accepts long paths, unlike CleanName: they are real folders.
func dockerPlainPath(path string) bool {
	isHidden := func(r rune) bool { return !unicode.IsPrint(r) }
	return len(path) <= dockerMaxPath && utf8.ValidString(path) && !strings.ContainsFunc(path, isHidden)
}

// dockerTime returns the zero time, meaning unknown, for anything unexpected.
// Docker itself sends year 1 for a container that never started.
func dockerTime(text string) time.Time {
	started, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return time.Time{}
	}
	return started.UTC()
}

// dockerHasSocket tells whether the container can reach docker.sock. Mounting
// it read-only changes nothing: a socket can still be connected to.
func dockerHasSocket(details dockerDetails) bool {
	for _, mount := range details.Mounts {
		if dockerGivesSocket(mount.Source) {
			return true
		}
	}
	for _, bind := range details.HostConfig.Binds {
		source, _, _ := strings.Cut(bind, ":")
		if dockerGivesSocket(source) {
			return true
		}
	}
	return false
}

// dockerGivesSocket is also true for a parent folder, such as /run or /.
// shortcut: a source that is a symlink to such a folder is missed, resolve
// links here if that turns up in practice.
func dockerGivesSocket(source string) bool {
	if source == "" {
		return false // tmpfs
	}
	folder := strings.TrimSuffix(path.Clean(source), "/") + "/"
	return strings.HasPrefix("/var/run/docker.sock/", folder) ||
		strings.HasPrefix("/run/docker.sock/", folder)
}

// dockerPorts lists the ports published on the host. The second result is
// false when some entry was not understood.
func dockerPorts(published map[string][]dockerBinding) ([]model.PublishedPort, bool) {
	ports, complete := []model.PublishedPort{}, true
	for key, bindings := range published {
		number, proto, _ := strings.Cut(key, "/")
		for _, binding := range bindings {
			containerPort, err1 := strconv.ParseUint(number, 10, 16)
			hostPort, err2 := strconv.ParseUint(binding.HostPort, 10, 16)
			if err1 != nil || err2 != nil || hostPort == 0 {
				complete = false
				continue
			}
			ports = append(ports, model.PublishedPort{
				Proto:         model.CleanName(proto),
				HostAddress:   model.CleanName(binding.HostIp),
				HostPort:      int(hostPort),
				ContainerPort: int(containerPort),
			})
		}
	}
	// Go walks a map in random order, the answer should not change each time.
	slices.SortFunc(ports, func(a, b model.PublishedPort) int {
		return cmp.Or(cmp.Compare(a.HostPort, b.HostPort), cmp.Compare(a.Proto, b.Proto),
			cmp.Compare(a.HostAddress, b.HostAddress))
	})
	return ports, complete
}
