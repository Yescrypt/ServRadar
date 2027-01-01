package feeds

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOwnReleasesParse(t *testing.T) {
	list, err := parseOwnReleases(strings.NewReader(string(testSample(t, "github-releases-cli.json"))))
	if err != nil || len(list) != 2 || list[0] != (OwnRelease{"2.108.0", false}) {
		t.Fatalf("real answer: %+v %v", list, err)
	}
	// Made up in the same format: the real answers have none of these cases.
	list, err = parseOwnReleases(strings.NewReader(`[
		{"tag_name":"v1.2.0","name":"1.2.0 [Security]","body":null},
		{"tag_name":"v1.1.0","name":"1.1.0","body":"fix [SECURITY] hole"},
		{"tag_name":"v1.0.3","draft":true},
		{"tag_name":"v1.0.2","prerelease":true},
		{"tag_name":"v1.0.1-rc1"},
		{"tag_name":"1.0.1"},
		{"tag_name":"v1.0.0\n<b>"},
		{"tag_name":"v1.0.0","name":"security"}]`))
	want := []OwnRelease{{"1.2.0", true}, {"1.1.0", true}, {"1.0.0", false}}
	if err != nil || !slices.Equal(list, want) {
		t.Errorf("got %+v %v, want %+v", list, err, want)
	}
}

func TestOwnReleases(t *testing.T) {
	body := string(testSample(t, "github-releases-serverqalqon.json"))
	asked := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		asked++
		if r.Host != "api.github.com" || r.URL.Path != "/repos/Yescrypt/ServerQalqon/releases" ||
			r.UserAgent() != "ServerQalqon/test" || r.Header.Get("Authorization") != "" {
			t.Error("request:", r.Host, r.URL.Path, r.UserAgent())
		}
		_, _ = io.WriteString(w, body)
	}
	f := testFeeds(t, handler)
	get := func(want ...OwnRelease) {
		t.Helper()
		list, err := f.OwnReleases(t.Context())
		if err != nil || !slices.Equal(list, want) {
			t.Errorf("got %+v %v, want %+v", list, err, want)
		}
	}
	get() // no release yet
	get()
	if asked != 1 {
		t.Error("the empty answer was not saved, asked", asked)
	}
	body = `[{"tag_name":"v0.2.0"}]`
	testLater(f, 24*time.Hour)
	get(OwnRelease{Version: "0.2.0"})
	body = "[]"
	testLater(f, 24*time.Hour)
	get(OwnRelease{Version: "0.2.0"}) // releases do not disappear
	testServer(t, f, testOffline)
	testLater(f, 24*time.Hour)
	get(OwnRelease{Version: "0.2.0"}) // the old copy is better than nothing

	f = testFeeds(t, testOffline)
	if list, err := f.OwnReleases(t.Context()); err == nil {
		t.Error("not known is not the same as none:", list)
	}
}
