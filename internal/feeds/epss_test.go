package feeds

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestEPSS(t *testing.T) {
	asked := []string{}
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Query().Get("cve"))
		_, _ = w.Write(testSample(t, "epss.json"))
	})
	cves := []string{"CVE-2025-29927", "CVE-2021-44228", "CVE-2099-99999", "CVE-2021-44228", "GHSA-x&a=1"}
	get := func() map[string]Probability {
		t.Helper()
		found, err := f.EPSS(t.Context(), cves)
		if err != nil || len(found) != 4 {
			t.Fatalf("%v %v", found, err)
		}
		return found
	}
	first := get()
	unknown, known := first["CVE-2099-99999"], first["CVE-2025-29927"]
	if !known.Known || known.Value != 0.99026 || unknown.Known || unknown.CheckedAt.IsZero() ||
		!first["GHSA-x&a=1"].CheckedAt.IsZero() {
		t.Fatalf("%+v", first)
	}
	get()
	if len(asked) != 1 || asked[0] != "CVE-2021-44228,CVE-2025-29927,CVE-2099-99999" {
		t.Fatalf("asked %q", asked)
	}
	testServer(t, f, testOffline)
	testLater(f, 25*time.Hour)
	if old := get()["CVE-2025-29927"]; old != known {
		t.Errorf("offline: %+v, want %+v", old, known)
	}
}

func TestEPSSBatches(t *testing.T) {
	cves := []string{}
	for i := range 250 {
		cves = append(cves, fmt.Sprintf("CVE-2020-%04d", i+1000))
	}
	sizes, failAt := []int{}, 0
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		batch := strings.Split(r.URL.Query().Get("cve"), ",")
		sizes = append(sizes, len(batch))
		if len(sizes) == failAt {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// One usable value, one out of range, one not a number, one not asked.
		fmt.Fprintf(w, `{"status":"OK","data":[{"cve":%q,"epss":"0.5"},{"cve":%q,"epss":"1.5"},`+
			`{"cve":%q,"epss":"NaN"},{"cve":"CVE-1999-0001","epss":"0.1"}]}`, batch[0], batch[1], batch[2])
	})
	failAt = 2
	found, err := f.EPSS(t.Context(), cves)
	if err != nil || len(found) != 250 || len(sizes) != 3 || !found[cves[0]].Known || !found[cves[100]].CheckedAt.IsZero() || !found[cves[200]].Known {
		t.Fatalf("after a failed batch: %d entries, batches %v, %v", len(found), sizes, err)
	}
	if status, _ := f.Status(t.Context()); !status[2].UpdatedAt.IsZero() {
		t.Error("a partial success looks fresh")
	}
	sizes, failAt = nil, 0
	found, err = f.EPSS(t.Context(), cves)
	if err != nil || len(found) != 250 || fmt.Sprint(sizes) != "[100]" || found[cves[101]].Known || found[cves[102]].Known {
		t.Fatalf("batches %v, %v", sizes, err)
	}
	if status, _ := f.Status(t.Context()); status[2].UpdatedAt.IsZero() {
		t.Error("the status is not saved")
	}
	g := testFeeds(t, func(w http.ResponseWriter, _ *http.Request) {
		sizes = append(sizes, 0)
		_, _ = io.WriteString(w, `{"status":"OK","data":[]}`)
	})
	sizes = nil
	if _, err := g.EPSS(t.Context(), cves); err != nil || len(sizes) != 3 {
		t.Errorf("%d requests for 250, %v", len(sizes), err)
	}
}

func TestEPSSNothing(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"offline": testOffline,
		"HTML":    func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html></html>") },
	} {
		f := testFeeds(t, handler)
		found, err := f.EPSS(t.Context(), []string{"CVE-2021-44228"})
		if err != nil || len(found) != 1 || found["CVE-2021-44228"] != (Probability{}) {
			t.Errorf("%s: %+v %v", name, found, err)
		}
	}
}

func FuzzParseEPSS(f *testing.F) {
	f.Add([]byte(`{"status":"OK","data":[{"cve":"CVE-2021-44228","epss":"0.9"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		scores, _ := parseEPSS(bytes.NewReader(data))
		for _, value := range scores {
			if !(value >= 0 && value <= 1) {
				t.Errorf("value %v", value)
			}
		}
	})
}

func TestEPSSKeepsAKnownValue(t *testing.T) {
	f := testFeeds(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(testSample(t, "epss.json")) })
	first, err := f.EPSS(t.Context(), []string{"CVE-2021-44228"})
	if err != nil || !first["CVE-2021-44228"].Known {
		t.Fatalf("%+v %v", first, err)
	}
	testLater(f, 25*time.Hour)
	testServer(t, f, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"status":"OK","data":[]}`)) })
	second, err := f.EPSS(t.Context(), []string{"CVE-2021-44228"})
	if err != nil || second["CVE-2021-44228"] != first["CVE-2021-44228"] {
		t.Errorf("got %+v, before %+v, %v", second, first, err)
	}
}

// One batch that is refused does not take the others with it.
func TestEPSSOneBadBatch(t *testing.T) {
	cves := []string{}
	for i := range 250 {
		cves = append(cves, "CVE-2020-"+strconv.Itoa(10000+i))
	}
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, cves[0]) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"status":"OK","data":[{"cve":"` + cves[249] + `","epss":"0.5"}]}`))
	})
	found, err := f.EPSS(t.Context(), cves)
	if err != nil || !found[cves[249]].Known || !found[cves[0]].CheckedAt.IsZero() {
		t.Errorf("%+v %+v %v", found[cves[249]], found[cves[0]], err)
	}
	all, err := f.Status(t.Context())
	if err != nil || !all[2].Stale {
		t.Errorf("%+v %v", all, err)
	}
}
