package feeds

import (
	"bytes"
	"io"
	"net/http"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

var (
	testNext    = model.Package{Ecosystem: ecosystemNPM, Name: "next", Version: "15.0.0"}
	testDjango  = model.Package{Ecosystem: ecosystemPyPI, Name: "django", Version: "4.2.16"}
	testLaravel = model.Package{Ecosystem: ecosystemPackagist, Name: "laravel/framework", Version: "10.36.0"}
)

func testDate(t *testing.T, f *Feeds, p model.Package) ReleaseDate {
	t.Helper()
	date, err := f.ReleaseDate(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	return date
}

func TestReleaseDate(t *testing.T) {
	cases := map[string]struct {
		p       model.Package
		sample  string
		address string
		want    string
	}{
		"npm":       {testNext, "npm-next.json", "/next", "2024-10-21T18:22:34.996Z"},
		"PyPI":      {testDjango, "pypi-django-4.2.16.json", "/pypi/django/4.2.16/json", "2024-09-03T14:02:02.046515Z"},
		"Packagist": {testLaravel, "packagist-laravel-framework.json", "/p2/laravel/framework.json", "2023-12-12T16:23:22Z"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			asked := 0
			f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
				asked++
				if r.URL.Path != c.address {
					t.Errorf("asked %s", r.URL.Path)
				}
				_, _ = w.Write(testSample(t, c.sample))
			})
			first := testDate(t, f, c.p)
			if !first.Known || first.Withdrawn || first.At.Format(time.RFC3339Nano) != c.want {
				t.Fatalf("%+v", first)
			}
			if second := testDate(t, f, c.p); second != first || asked != 1 {
				t.Errorf("saved: %+v, asked %d", second, asked)
			}
			testServer(t, f, testOffline)
			testLater(f, 1000*time.Hour)
			if old := testDate(t, f, c.p); old != first {
				t.Errorf("offline: %+v", old)
			}
		})
	}
}

func TestReleaseDateUnknown(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"offline": testOffline,
		"HTML":    func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html></html>") },
		"404":     http.NotFound,
	} {
		f := testFeeds(t, handler)
		for _, p := range []model.Package{testNext, testDjango, testLaravel} {
			if date := testDate(t, f, p); date != (ReleaseDate{}) {
				t.Errorf("%s: %+v", name, date)
			}
		}
	}
}

func TestReleaseDateNotSaved(t *testing.T) {
	body, asked := "", 0
	f := testFeeds(t, func(w http.ResponseWriter, _ *http.Request) {
		asked++
		_, _ = io.WriteString(w, body)
	})
	for _, body = range []string{
		`{"time":{}}`,
		`{"versions":{"time":{"15.0.0":"2020-01-01T00:00:00Z"}}}`, // not at the top level
		`{"time":{"15.0.0":"2999-01-01T00:00:00Z"}}`,
		`{"time":{"15.0.0":7}}`,
	} {
		if date := testDate(t, f, testNext); date.Known {
			t.Errorf("%s: %+v", body, date)
		}
	}
	if asked != 4 {
		t.Errorf("asked %d times", asked)
	}
}

func TestReleaseDateYanked(t *testing.T) {
	body := `{"urls":[{"upload_time_iso_8601":"2020-02-01T00:00:00Z","yanked":false},
		{"upload_time_iso_8601":"2020-01-01T00:00:00Z","yanked":false}]}`
	f := testFeeds(t, testBody(&body))
	first := testDate(t, f, testDjango)
	body = `{"urls":[{"upload_time_iso_8601":"2020-02-01T00:00:00Z","yanked":true},
		{"upload_time_iso_8601":"2020-03-01T00:00:00Z","yanked":true}]}`
	testLater(f, 25*time.Hour)
	second := testDate(t, f, testDjango)
	if first.Withdrawn || !second.Withdrawn || first.At.Month() != time.February || second.At.Month() != time.March {
		t.Errorf("%+v then %+v", first, second)
	}
}

// Without the mark nothing is inherited: it would be the date of another version.
func TestPackagistNotMinified(t *testing.T) {
	body := `{"packages":{"a/b":[{"version":"2","published-time":"2020-01-01T00:00:00Z"},{"version":"1"}]}}`
	if date, err := parsePackagistDate(strings.NewReader(body), "a/b", "1"); err != nil || date.Known {
		t.Errorf("%+v %v", date, err)
	}
}

func TestPackagistDates(t *testing.T) {
	body := `{"minified":"composer/2.0","packages":{"a/b":[{"version":"v3","published-time":"2020-01-01T00:00:00Z"},{"version":"v2"},
		{"version":"v1","published-time":"__unset","time":"2019-01-01T00:00:00Z"}]}}`
	for version, known := range map[string]bool{"3": true, "v2": true, "1": false, "4": false} {
		date, err := parsePackagistDate(strings.NewReader(body), "a/b", version)
		if err != nil || date.Known != known {
			t.Errorf("%s: %+v %v", version, date, err)
		}
	}
}

func TestReleaseAddresses(t *testing.T) {
	asked := []string{}
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.RequestURI)
		w.WriteHeader(http.StatusNotFound)
	}, "@acme", "corp")
	testDate(t, f, model.Package{Ecosystem: ecosystemNPM, Name: "@babel/core", Version: "7.0.0"})
	if len(asked) != 1 || asked[0] != "/@babel%2Fcore" {
		t.Fatalf("asked %q", asked)
	}
	for _, p := range []model.Package{
		{Ecosystem: ecosystemNPM, Name: "@acme/ui", Version: "1.0.0"},
		{Ecosystem: ecosystemPackagist, Name: "corp/billing", Version: "1.0.0"},
		{Ecosystem: ecosystemNPM, Name: "next", Version: "1.0.0", Uncomparable: true},
		{Ecosystem: ecosystemNPM, Name: "../x", Version: "1.0.0"},
		{Ecosystem: ecosystemNPM, Name: "a/b", Version: "1.0.0"},
		{Ecosystem: ecosystemPyPI, Name: "django", Version: "../1"},
		{Ecosystem: ecosystemPyPI, Name: "Django", Version: "1"},
		{Ecosystem: ecosystemPackagist, Name: "a/..", Version: "1"},
		{Ecosystem: "Ubuntu", Name: "nginx", Version: "1"},
	} {
		if date := testDate(t, f, p); date.Known || len(asked) != 1 {
			t.Errorf("%+v: asked %q", p, asked)
		}
	}
}

func TestReleaseDateBigAnswer(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(10))
	version := `"1.0.0":{"description":"` + strings.Repeat("x", 1000) + `"},`
	var start, peak runtime.MemStats
	f := testFeeds(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"versions":{`)
		for i := range 30000 {
			_, _ = io.WriteString(w, version)
			if i%1000 == 0 {
				var now runtime.MemStats
				runtime.ReadMemStats(&now)
				peak.HeapAlloc = max(peak.HeapAlloc, now.HeapAlloc)
			}
		}
		_, _ = io.WriteString(w, `"last":{}},"time":{"15.0.0":"2024-10-21T18:22:34.996Z"}}`)
	})
	runtime.GC()
	runtime.ReadMemStats(&start)
	if date := testDate(t, f, testNext); !date.Known {
		t.Fatal("not found")
	}
	if peak.HeapAlloc > start.HeapAlloc+15<<20 {
		t.Errorf("the heap grew by %d MB", (peak.HeapAlloc-start.HeapAlloc)>>20)
	}
}

func FuzzParseNPMDate(f *testing.F) {
	f.Add([]byte(`{"versions":{"a":[1,{}]},"time":{"1.0.0":"2020-01-01T00:00:00Z"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseNPMDate(bytes.NewReader(data), "1.0.0")
	})
}

func FuzzParsePyPIDate(f *testing.F) {
	f.Add([]byte(`{"urls":[{"upload_time_iso_8601":"2020-01-01T00:00:00Z","yanked":true}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if date, _ := parsePyPIDate(bytes.NewReader(data)); !date.Known && date.Withdrawn {
			t.Error("withdrawn without a date")
		}
	})
}

func FuzzParsePackagistDate(f *testing.F) {
	f.Add([]byte(`{"packages":{"a/b":[{"version":"v1","published-time":"2020-01-01T00:00:00Z"}]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parsePackagistDate(bytes.NewReader(data), "a/b", "1")
	})
}
