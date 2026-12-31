package feeds

import (
	"bytes"
	"io"
	"net/http"
	"path"
	"strings"
	"testing"
	"time"
)

func testRelease(t *testing.T, l Lifecycle, name string) Release {
	t.Helper()
	for _, r := range l.Releases {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("no release %s in %+v", name, l)
	return Release{}
}

// testDay sets the clock of f to noon of a day.
func testDay(f *Feeds, year int, month time.Month, day int) {
	f.client.now = func() time.Time { return time.Date(year, month, day, 12, 0, 0, 0, time.UTC) }
}

func TestLifecycles(t *testing.T) {
	asked, broken := 0, "redis"
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		asked++
		product := path.Base(r.URL.Path)
		if product == broken {
			_, _ = io.WriteString(w, "<html></html>")
			return
		}
		_, _ = w.Write(testSample(t, "eol-"+product+".json"))
	})
	testDay(f, 2026, 12, 31)
	get := func() map[string]Lifecycle {
		t.Helper()
		all, err := f.Lifecycles(t.Context())
		if err != nil || len(all) != len(eolProducts) {
			t.Fatalf("%v %v", all, err)
		}
		return all
	}
	status := func() time.Time {
		all, _ := f.Status(t.Context())
		return all[3].UpdatedAt
	}
	first := get()
	if !first["redis"].CheckedAt.IsZero() || first["redis"].Releases != nil || first["nginx"].CheckedAt.IsZero() {
		t.Fatalf("one failing product: %+v", first["redis"])
	}
	if !status().IsZero() {
		t.Error("a partial success looks fresh")
	}
	broken, asked = "", 0
	all := get()
	if asked != 1 || status().IsZero() {
		t.Errorf("asked %d, status %v", asked, status())
	}
	// 8.2 ends today, which is not yet ended.
	php := testRelease(t, all["php"], "8.2")
	if php.Ended || !php.EndsAt.Equal(time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)) || php.Latest != "8.2.37" {
		t.Errorf("%+v", php)
	}
	if r := testRelease(t, all["nginx"], "1.31"); r.Ended || !r.EndsAt.IsZero() {
		t.Errorf("no date: %+v", r)
	}
	if !testRelease(t, all["nodejs"], "24").LTS || testRelease(t, all["nodejs"], "25").LTS {
		t.Error("LTS is wrong")
	}
	testServer(t, f, testOffline)
	testDay(f, 2027, 1, 2)
	old := get()["php"]
	if !testRelease(t, old, "8.2").Ended || old.CheckedAt != all["php"].CheckedAt {
		t.Errorf("a date that passed while offline: %+v", old)
	}
}

func TestLifecyclesNothing(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"offline": testOffline,
		"HTML":    func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html></html>") },
	} {
		f := testFeeds(t, handler)
		all, err := f.Lifecycles(t.Context())
		if err != nil || len(all) != len(eolProducts) || !all["php"].CheckedAt.IsZero() || all["php"].Releases != nil {
			t.Errorf("%s: %+v %v", name, all["php"], err)
		}
	}
}

func TestParseEOL(t *testing.T) {
	answer := `{"result":{"name":"x","releases":[
		{"name":"yes","isEol":true,"eolFrom":null},
		{"name":"no","isEol":false,"eolFrom":null,"isLts":true},
		{"name":"missing"},
		{"name":"date","eolFrom":"2000-01-01"}]}}`
	releases, err := parseEOL(strings.NewReader(answer), "x")
	if err != nil {
		t.Fatal(err)
	}
	f := testFeeds(t, testOffline)
	got := f.lifecycle("x", releases, time.Time{}).Releases
	if len(got) != 3 || !got[0].Ended || got[1].Ended || !got[1].LTS || !got[2].Ended {
		t.Errorf("%+v", got)
	}
	for _, bad := range []string{answer, `{"result":{"name":"y","releases":[]}}`} {
		if _, err := parseEOL(strings.NewReader(bad), "y"); err == nil {
			t.Errorf("taken: %s", bad)
		}
	}
}

func FuzzParseEOL(f *testing.F) {
	f.Add([]byte(`{"result":{"name":"php","releases":[{"name":"8","isEol":false,"latest":{"name":"8.1"}}]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		releases, err := parseEOL(bytes.NewReader(data), "php")
		if err == nil && len(releases) == 0 {
			t.Error("an empty answer is taken")
		}
	})
}

func TestParseEOLCleansNames(t *testing.T) {
	body := `{"result":{"name":"php","releases":[{"name":"8\u001b[31m","isEol":false,"latest":{"name":"8.1\u202e"}}]}}`
	releases, err := parseEOL(strings.NewReader(body), "php")
	if err != nil || releases[0].Name != "8[31m" || releases[0].Latest.Name != "8.1" {
		t.Errorf("%+v %v", releases, err)
	}
}
