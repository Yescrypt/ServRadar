package feeds

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

// testFeeds returns Feeds with an empty database. Every connection, to any
// host, ends in handler, which can tell the hosts apart by r.Host. The checks
// of the addresses stay as they are. Pauses take no time.
func testFeeds(t *testing.T, handler http.HandlerFunc, privateScopes ...string) *Feeds {
	t.Helper()
	saved, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { saved.Close() })
	f := New(saved, "test", privateScopes)
	f.client.wait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	testServer(t, f, handler)
	return f
}

// testServer replaces the server, for example by one that fails.
func testServer(t *testing.T, f *Feeds, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	f.client.resting = map[string]time.Time{}
	f.client.http.Transport = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // the test server's certificate has another name
	}
}

// testOffline answers every request with an error.
func testOffline(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }

// testLater moves the clock of f.
func testLater(f *Feeds, by time.Duration) {
	now := f.client.now()
	f.client.now = func() time.Time { return now.Add(by) }
}

// testSample returns a real answer from testdata/feeds.
func testSample(t *testing.T, name string) []byte {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("../../testdata/feeds", name))
	if err != nil {
		t.Fatal(err)
	}
	return content
}

func TestClientRetries(t *testing.T) {
	cases := map[string]struct {
		answers []int // status codes in order, the last one repeats
		header  string
		tries   int
		ok      bool
	}{
		"429 then fine":       {[]int{429, 200}, "1", 2, true},
		"500 three times":     {[]int{500, 503, 500, 200}, "", 4, true},
		"500 for ever":        {[]int{500}, "", 4, false},
		"404 is final":        {[]int{404}, "", 1, false},
		"unreasonable pause":  {[]int{429}, "3600", 1, false},
		"unreadable pause":    {[]int{503, 200}, "soon", 2, true},
		"unasked not changed": {[]int{304}, "", 1, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			tries := 0
			f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
				code := c.answers[min(tries, len(c.answers)-1)]
				tries++
				w.Header().Set("Retry-After", c.header)
				w.WriteHeader(code)
				_, _ = io.WriteString(w, `{"a":1}`)
			})
			var target struct{ A int }
			_, err := f.client.do(t.Context(), request{address: "https://pypi.org/x", read: jsonInto(&target)})
			if (err == nil) != c.ok || tries != c.tries || c.ok && target.A != 1 {
				t.Errorf("%d tries, error %v, got %+v", tries, err, target)
			}
		})
	}
}

func TestClientPauses(t *testing.T) {
	f := testFeeds(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	var pauses []time.Duration
	f.client.wait = func(_ context.Context, pause time.Duration) error {
		pauses = append(pauses, pause)
		return nil
	}
	_, _ = f.client.do(t.Context(), request{address: "https://pypi.org/x"})
	if len(pauses) != maxRetries || pauses[0] != 7*time.Second {
		t.Errorf("got %v", pauses)
	}
	for try, want := range []time.Duration{1, 2, 4} {
		if got := pauseAfter(io.ErrUnexpectedEOF, try); got < want*time.Second || got > want*time.Second*3/2 {
			t.Errorf("pause %d is %v", try, got)
		}
	}
	for _, value := range []string{"99999999999", "Fri, 31 Dec 9999 23:59:59 GMT"} {
		if got := f.client.retryAfter(value); got > longestPause {
			t.Errorf("%s gives %v", value, got)
		}
	}
	at := f.client.now().Add(20 * time.Second).UTC().Format(http.TimeFormat)
	if got := f.client.retryAfter(at); got < 15*time.Second || got > 20*time.Second {
		t.Errorf("date gives %v", got)
	}
}

func TestClientHostRests(t *testing.T) {
	tries := 0
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		tries++
		testOffline(w, r)
	})
	ask := func(address string) error {
		_, err := f.client.do(t.Context(), request{address: address})
		return err
	}
	for range maxFailures {
		if err := ask("https://pypi.org/1"); errors.Is(err, errHostRest) {
			t.Error("the host rests too early")
		}
	}
	if err := ask("https://pypi.org/2"); !errors.Is(err, errHostRest) || tries != 4*maxFailures {
		t.Errorf("%d tries, %v", tries, err)
	}
	if err := ask("https://api.osv.dev/1"); errors.Is(err, errHostRest) {
		t.Error("another host rests too")
	}
	testLater(f, 2*hostRestTime)
	if err := ask("https://pypi.org/3"); errors.Is(err, errHostRest) {
		t.Error("the host rests for ever")
	}
}

func TestClientOneBadAddress(t *testing.T) {
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			testOffline(w, r)
		}
	})
	for range 3 * maxFailures {
		_, _ = f.client.do(t.Context(), request{address: "https://pypi.org/bad"})
		_, err := f.client.do(t.Context(), request{address: "https://pypi.org/x", read: func(io.Reader) error { return nil }})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestClientAddresses(t *testing.T) {
	asked := 0
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		asked++
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	})
	for _, address := range []string{"http://pypi.org/x", "https://example.com/x", "https://pypi.org.example.com/x",
		"https://pypi.org:8443/x", "https://pypi.org@example.com/x", "https://a:b@pypi.org/x", "://"} {
		if _, err := f.client.do(t.Context(), request{address: address}); !errors.Is(err, errAddress) || asked != 0 {
			t.Errorf("%s: %v, asked %d", address, err, asked)
		}
	}
	for _, to := range []string{"https://example.com/", "http://pypi.org/", "https://api.osv.dev/"} {
		asked = 0
		if _, err := f.client.do(t.Context(), request{address: "https://pypi.org/?to=" + to}); !errors.Is(err, errAddress) || asked != 1 {
			t.Errorf("redirect to %s: %v, asked %d", to, err, asked)
		}
	}
	asked = 0
	if _, err := f.client.do(t.Context(), request{address: "https://pypi.org/?to=%2F%3Fto%3D%252Fend"}); err == nil || asked < 2 {
		t.Errorf("a redirect on the same host was not followed: %v, asked %d", err, asked)
	}
}

func TestClientBadContent(t *testing.T) {
	var target struct{ A string }
	cases := map[string]struct {
		handler http.HandlerFunc
		want    error
		tries   int
	}{
		"HTML": {func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>token hunter2</html>") }, errContent, 1},
		"60 MB": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, strings.Repeat(" ", 60<<20)+`{"A":"x"}`)
		}, errTooLarge, 1},
		"many small parts": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"B":[`+strings.Repeat("{},", maxCommas+1)+`{}]}`)
		}, errTooLarge, 1},
		"cut off": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			_, _ = io.WriteString(w, `{"A":"`)
		}, io.ErrUnexpectedEOF, 4},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			tries := 0
			f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) { tries++; c.handler(w, r) })
			_, err := f.client.do(t.Context(), request{address: "https://pypi.org/x?name=secret", read: jsonInto(&target)})
			if !errors.Is(err, c.want) || tries != c.tries || target.A != "" {
				t.Errorf("%d tries, %v", tries, err)
			}
			if strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "secret") {
				t.Errorf("the error quotes the request or the answer: %v", err)
			}
		})
	}
}

func TestClientETag(t *testing.T) {
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "ServerQalqon/test" {
			t.Errorf("agent %q", r.Header.Get("User-Agent"))
		}
		w.Header().Set("ETag", `"one"`)
		if r.Header.Get("If-None-Match") == `"one"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = io.WriteString(w, "{}")
	})
	var target struct{}
	first, err := f.client.do(t.Context(), request{address: "https://pypi.org/x", read: jsonInto(&target)})
	if err != nil || first.etag != `"one"` || first.unchanged {
		t.Fatalf("%+v %v", first, err)
	}
	second, err := f.client.do(t.Context(), request{address: "https://pypi.org/x", etag: first.etag, read: jsonInto(&target)})
	if err != nil || second.etag != `"one"` || !second.unchanged {
		t.Errorf("%+v %v", second, err)
	}
}

func TestPrivateNames(t *testing.T) {
	f := testFeeds(t, testOffline, "@Acme", "corp/", "other/*", "My_Tool", " ", "in-*", "@lab-*", "py_*")
	for name, want := range map[string]bool{
		"npm @acme/ui": true, "npm @acme-labs/ui": false, "npm acme": false, "npm @ACME/x": true, "Packagist corp/billing": true,
		"Packagist corporate/x": false, "Packagist other/x": true, "Packagist others/x": false, "npm in-x": true, "Packagist in-x/y": true, "npm inx": false,
		"npm @lab-a/ui": true, "npm @lab/ui": false, "PyPI py-x": true, "PyPI my-tool": true, "PyPI django": false,
	} {
		ecosystem, name, _ := strings.Cut(name, " ")
		if got := f.isPrivate(model.Package{Ecosystem: ecosystem, Name: name}); got != want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestStatus(t *testing.T) {
	f := testFeeds(t, testOffline)
	check := func(source string, stale, never bool) {
		t.Helper()
		all, err := f.Status(t.Context())
		if err != nil || len(all) != 4 {
			t.Fatalf("%v %v", all, err)
		}
		for _, s := range all {
			if s.Source == source && (s.Stale != stale || s.UpdatedAt.IsZero() != never) {
				t.Errorf("got %+v", s)
			}
		}
	}
	check(SourceKEV, true, true)
	if err := f.store.SaveFeeds(t.Context(), f.updated(SourceKEV)); err != nil {
		t.Fatal(err)
	}
	check(SourceKEV, false, false)
	check(SourceOSV, true, true)
	testLater(f, 49*time.Hour)
	check(SourceKEV, true, false)
}

func TestStatusFromTheFuture(t *testing.T) {
	f := testFeeds(t, testOffline)
	if err := f.store.SaveFeeds(t.Context(), f.updated(SourceKEV)); err != nil {
		t.Fatal(err)
	}
	testLater(f, -100*time.Hour)
	all, err := f.Status(t.Context())
	if err != nil || !all[1].Stale {
		t.Errorf("%+v %v", all, err)
	}
}
