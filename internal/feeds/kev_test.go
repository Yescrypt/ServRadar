package feeds

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// testKEVList builds a list with n entries.
func testKEVList(n int) string {
	entries := []string{}
	for i := range n {
		entries = append(entries, fmt.Sprintf(`{"cveID":"CVE-2020-%04d","dateAdded":"bad"}`, i+1000))
	}
	return fmt.Sprintf(`{"count":%d,"vulnerabilities":[%s]}`, n, strings.Join(entries, ","))
}

// testBody answers with what *body holds at the time of the request.
func testBody(body *string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, *body) }
}

func TestKEV(t *testing.T) {
	asked := 0
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		asked++
		w.Header().Set("ETag", `"one"`)
		if r.Header.Get("If-None-Match") == `"one"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write(testSample(t, "kev.json"))
	})
	get := func() KEV {
		t.Helper()
		kev, err := f.KEV(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return kev
	}
	first := get()
	log4j := first.CVEs["CVE-2021-44228"]
	if len(first.CVEs) != 5 || !log4j.Ransomware || !log4j.AddedAt.Equal(time.Date(2021, 12, 10, 0, 0, 0, 0, time.UTC)) ||
		first.CheckedAt.IsZero() {
		t.Fatalf("%+v", first)
	}
	if second := get(); asked != 1 || second.CheckedAt != first.CheckedAt || len(second.CVEs) != 5 {
		t.Fatalf("asked %d, %+v", asked, second)
	}
	testLater(f, 7*time.Hour)
	unchanged := get()
	if asked != 2 || !unchanged.CheckedAt.After(first.CheckedAt) || len(unchanged.CVEs) != 5 {
		t.Fatalf("304: asked %d, %+v", asked, unchanged)
	}
	testServer(t, f, testOffline)
	testLater(f, 7*time.Hour)
	if old := get(); old.CheckedAt != unchanged.CheckedAt || len(old.CVEs) != 5 {
		t.Errorf("offline: %+v", old)
	}
}

func TestKEVNothing(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"offline": testOffline,
		"HTML":    func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html></html>") },
	} {
		f := testFeeds(t, handler)
		kev, err := f.KEV(t.Context())
		if err != nil || kev.CVEs != nil || !kev.CheckedAt.IsZero() {
			t.Errorf("%s: %+v %v", name, kev, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := f.KEV(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: cancelled gives %v", name, err)
		}
	}
}

func TestKEVShorter(t *testing.T) {
	body := testKEVList(100)
	f := testFeeds(t, testBody(&body))
	for _, step := range []struct {
		body string
		want int
	}{
		{body, 100},
		{testKEVList(0), 100},
		{"<html></html>", 100},
		{testKEVList(75), 100},
		{testKEVList(85), 85},
	} {
		body = step.body
		kev, err := f.KEV(t.Context())
		if err != nil || len(kev.CVEs) != step.want {
			t.Errorf("got %d, want %d, %v", len(kev.CVEs), step.want, err)
		}
		testLater(f, 7*time.Hour)
	}
}

func TestParseKEVOdd(t *testing.T) {
	odd := func(n, bad int) (int, error) {
		text := testKEVList(n)
		text = strings.Replace(text, "CVE-2020", "XXX", bad)
		list, err := parseKEV(strings.NewReader(text))
		return len(list), err
	}
	if n, err := odd(200, 2); n != 198 || err != nil {
		t.Errorf("1%%: %d %v", n, err)
	}
	if _, err := odd(200, 3); err == nil {
		t.Error("more than 1% odd entries are taken")
	}
	wrongCount := strings.Replace(testKEVList(3), `"count":3`, `"count":4`, 1)
	if _, err := parseKEV(strings.NewReader(wrongCount)); err == nil {
		t.Error("a wrong count is taken")
	}
}

func FuzzParseKEV(f *testing.F) {
	f.Add([]byte(testKEVList(2)))
	f.Fuzz(func(t *testing.T, data []byte) {
		list, err := parseKEV(bytes.NewReader(data))
		if err == nil && len(list) == 0 {
			t.Error("an empty list is taken")
		}
	})
}

func TestParseKEVSpelling(t *testing.T) {
	body := `{"count":1,"vulnerabilities":[{"cveID":" cve-2024-1234 ","dateAdded":"2024-01-01"}]}`
	list, err := parseKEV(strings.NewReader(body))
	if _, ok := list["CVE-2024-1234"]; err != nil || !ok {
		t.Errorf("%v %v", list, err)
	}
}
