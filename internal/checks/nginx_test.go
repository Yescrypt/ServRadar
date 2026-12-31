package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// writeNginx makes a root folder. The names are relative to /etc/nginx.
func writeNginx(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, nginxFolder, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// describeNginx writes servers in a short form that is easy to compare.
func describeNginx(config nginxConfig) string {
	lines := []string{}
	for _, server := range config.servers {
		line := strings.Join(server.names, ",")
		for _, listen := range server.listens {
			line += " " + listen.address.String()
			if listen.tls {
				line += "/tls"
			}
			if listen.isDefault {
				line += "/default"
			}
		}
		if server.closes {
			line += " closes"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func TestReadNginxDebian(t *testing.T) {
	config := readNginx("../../testdata/nginx/debian")
	want := `one.example.com 0.0.0.0:8080
_ 0.0.0.0:80/default [::]:80/default
shop.example.com,www.shop.example.com 0.0.0.0:443/tls [::]:443/tls
shop.example.com 0.0.0.0:80`
	if got := describeNginx(config); got != want || config.problem != "" {
		t.Errorf("problem %q, got\n%s\nwant\n%s", config.problem, got, want)
	}
}

func TestReadNginxSyntax(t *testing.T) {
	for name, test := range map[string]struct {
		text, want string
		problem    bool
	}{
		"no listen":      {text: `server { server_name a; }`, want: "a 0.0.0.0:80"},
		"only unix":      {text: `server { server_name a; listen unix:/a; }`, want: "a"},
		"addresses":      {text: `server { listen *:81; listen 10.0.0.5; listen [::1]:82; listen localhost:83; }`, want: " 0.0.0.0:81 10.0.0.5:80 [::1]:82 127.0.0.1:83"},
		"ssl on":         {text: `server { listen 1; ssl on; }`, want: " 0.0.0.0:1/tls"},
		"ssl on in http": {text: `server { listen 1; } server { listen 2; ssl off; } ssl on;`, want: " 0.0.0.0:1/tls\n 0.0.0.0:2"},
		"ssl is shared":  {text: `server { listen 1 ssl; } server { listen 1; }`, want: " 0.0.0.0:1/tls\n 0.0.0.0:1/tls"},
		"closes":         {text: `server { listen 1; return 444; }`, want: " 0.0.0.0:1 closes"},
		"quotes":         {text: `server { server_name "a;b" 'c}' "~^\"x{2}$"; listen 1; }`, want: `a;b,c},~^\"x{2}$ 0.0.0.0:1`},
		"lua":            {text: `server { listen 1; content_by_lua_block { if x then y = {"it's"} end } server_name a; }`, want: "a 0.0.0.0:1"},
		"name in listen": {text: `server { listen my.host:80; server_name a; } server { listen 1; }`, want: "a\n 0.0.0.0:1", problem: true},
		"port range":     {text: `server { listen 80-90; }`, problem: true},
		"open quote":     {text: `server { listen 1; } server { server_name "a; }`, want: " 0.0.0.0:1\n 0.0.0.0:80", problem: true},
		"not closed":     {text: `server { listen 1;`, want: " 0.0.0.0:1", problem: true},
		"no semicolon":   {text: `server { listen 1 }`, want: " 0.0.0.0:80", problem: true},
		"last backslash": {text: `a \`, problem: true},
		"deep":           {text: strings.Repeat("a {", 1000), problem: true},
	} {
		t.Run(name, func(t *testing.T) {
			// In its own file, so that a missing bracket is not healed by http.
			config := readNginx(writeNginx(t, map[string]string{"nginx.conf": "http { include a.conf; }", "a.conf": test.text}))
			if got := describeNginx(config); got != test.want {
				t.Errorf("got\n%s\nwant\n%s", got, test.want)
			}
			if (config.problem == "/etc/nginx/a.conf") != test.problem || !test.problem && config.problem != "" {
				t.Errorf("problem %q", config.problem)
			}
		})
	}
}

func TestReadNginxIncludes(t *testing.T) {
	const main = "http { include sites/*; server { listen 9; } }"
	server := func(port int) string { return fmt.Sprintf("server { listen %d; }", port) }
	for name, test := range map[string]struct {
		files   map[string]string
		change  func(folder string) error
		want    int // servers
		problem string
	}{
		"nothing matches": {want: 1},
		"glob in folder": {files: map[string]string{"nginx.conf": "http { include s*/[!b]/x.conf; }",
			"sites/a/x.conf": server(1), "sites/b/x.conf": server(2), "sites/c/y.conf": server(3)}, want: 1},
		"missing file": {files: map[string]string{"nginx.conf": "http { include no.conf; server {} }"}, want: 1, problem: "/etc/nginx/no.conf"},
		"loop": {files: map[string]string{"sites/a": server(1) + "include sites/b;", "sites/b": "include sites/a;"},
			want: 3, problem: "/etc/nginx/sites/a"}, // a, a again through b, and the last one
		"fifo": {files: map[string]string{"sites/a": server(1)}, want: 2, problem: "/etc/nginx/sites/pipe",
			change: func(folder string) error { return syscall.Mkfifo(folder+"/sites/pipe", 0o644) }},
		"broken link": {files: map[string]string{"sites/a": server(1)}, want: 2, problem: "/etc/nginx/sites/link",
			change: func(folder string) error { return os.Symlink("gone", folder+"/sites/link") }},
		"huge file": {files: map[string]string{"sites/a": strings.Repeat("#", maxNginxFileSize+1)}, want: 1, problem: "/etc/nginx/sites/a"},
		"closed file": {files: map[string]string{"sites/a": server(1)}, want: 1, problem: "/etc/nginx/sites/a",
			change: func(folder string) error { return os.Chmod(folder+"/sites/a", 0) }},
		"closed folder": {files: map[string]string{"sites/a": server(1)}, want: 1, problem: "/etc/nginx/sites",
			change: func(folder string) error { return os.Chmod(folder+"/sites", 0) }},
	} {
		t.Run(name, func(t *testing.T) {
			if strings.HasPrefix(name, "closed") && os.Getuid() == 0 {
				t.Skip("root can read everything")
			}
			files := map[string]string{"nginx.conf": main}
			for path, content := range test.files {
				files[path] = content
			}
			root := writeNginx(t, files)
			if test.change != nil {
				folder := filepath.Join(root, nginxFolder)
				if err := test.change(folder); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.Chmod(folder+"/sites", 0o755) })
			}
			config := readNginx(root)
			if len(config.servers) != test.want || config.problem != test.problem {
				t.Errorf("%d servers, problem %q", len(config.servers), config.problem)
			}
		})
	}
}

func TestReadNginxLimits(t *testing.T) {
	config := readNginx(writeNginx(t, map[string]string{
		"nginx.conf": "http {" + strings.Repeat("server {}", maxNginxServers+3) + "}"}))
	if len(config.servers) != maxNginxServers || config.dropped != 3 {
		t.Errorf("%d servers, %d dropped", len(config.servers), config.dropped)
	}

	// Every file includes all files of the next level: 20^5 reads without a limit.
	files := map[string]string{"nginx.conf": "http { include 0/*; }"}
	for level := range 5 {
		for i := range 20 {
			files[fmt.Sprintf("%d/%d", level, i)] = fmt.Sprintf("include %d/*;", level+1)
		}
	}
	start := time.Now()
	if config := readNginx(writeNginx(t, files)); config.problem == "" {
		t.Error("the limit of files is not reported")
	}
	if spent := time.Since(start); spent > 20*time.Second {
		t.Errorf("took %v", spent)
	}
}

// Includes that match nothing and countless names cost only time and memory.
func TestReadNginxHostileOwner(t *testing.T) {
	for name, text := range map[string]string{
		"lookups": strings.Repeat("include /*/*/x;\n", maxNginxLookups),
		"names":   "server_name" + strings.Repeat(" a", maxNginxEntries) + "; server_name b;",
		"listens": strings.Repeat("listen 80;", maxNginxEntries+1),
		"pattern": "include /" + strings.Repeat("*", maxNginxPattern) + ";",
	} {
		root := writeNginx(t, map[string]string{"nginx.conf": "http { server { include bad; } server { server_name good.com; } }", "bad": text})
		start := time.Now()
		config := readNginx(root)
		if config.problem != "/etc/nginx/bad" || len(config.servers) != 2 || len(config.servers[0].names) > maxNginxEntries {
			t.Errorf("%s: problem %q", name, config.problem)
		}
		if spent := time.Since(start); spent > 5*time.Second {
			t.Errorf("%s took %v", name, spent)
		}
	}
}

func FuzzReadNginxText(f *testing.F) {
	f.Add(`http { server { listen 80; server_name "a" ${b}\; } }`)
	f.Fuzz(func(t *testing.T, text string) {
		r := nginxReader{root: t.TempDir(), open: map[string]bool{}}
		_ = r.readBlock(&nginxText{text: text}, nginxScope{kind: "http"}, 0, true)
		r.finish()
	})
}
