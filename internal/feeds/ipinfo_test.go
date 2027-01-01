package feeds

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestIPInfo(t *testing.T) {
	files := map[string]string{"maxmind-geo-lite": "ripe-geo.json", "prefix-overview": "ripe-prefix.json",
		"abuse-contact-finder": "ripe-abuse.json", "whois": "ripe-whois.json"}
	asked := []string{}
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Host+" "+r.URL.Query().Get("resource"))
		file := files[strings.Split(r.URL.Path, "/")[2]]
		if file == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(testSample(t, file))
	})
	ip := netip.MustParseAddr("::ffff:193.0.6.139")
	want := IPInfo{Country: "NL", City: "Amsterdam", Point: "52.37,4.89", Provider: "RIPE-NCC-AS Reseaux IP Europeens Network Coordination Centre (RIPE NCC)",
		Network: "RIPE-NCC", Range: "193.0.0.0/21", Owner: "RIPE Network Coordination Centre", Abuse: "abuse@ripe.net"}
	for range 2 { // the second time from the saved copy
		if got, err := f.IPInfo(t.Context(), ip); err != nil || got != want {
			t.Fatalf("%+v %v", got, err)
		}
	}
	if len(asked) != 4 || asked[0] != "stat.ripe.net 193.0.6.139" {
		t.Errorf("asked %q", asked)
	}

	// Later one part has no answer: the old copy is better than half a new one.
	testLater(f, 25*time.Hour)
	files["whois"] = ""
	if got, err := f.IPInfo(t.Context(), ip); err != nil || got != want {
		t.Errorf("old copy: %+v %v", got, err)
	}
	// Another address: the rest is told, an unknown country stays empty.
	files["maxmind-geo-lite"] = "ripe-geo-unknown.json"
	got, err := f.IPInfo(t.Context(), netip.MustParseAddr("1.1.1.1"))
	if err != nil || got.Country != "" || got.Network != "" || got.Abuse != "abuse@ripe.net" {
		t.Errorf("parts: %+v %v", got, err)
	}
	testServer(t, f, testOffline)
	if got, err := f.IPInfo(t.Context(), netip.MustParseAddr("8.8.8.8")); err == nil {
		t.Errorf("offline: %+v", got)
	}
}

// An inside address tells something about the network of the owner.
func TestIPInfoOnlyPublic(t *testing.T) {
	f := testFeeds(t, func(_ http.ResponseWriter, r *http.Request) { t.Errorf("asked %s", r.URL) })
	for _, ip := range []string{"127.0.0.1", "10.0.2.2", "192.168.1.5", "172.16.0.1", "100.64.0.1", "169.254.1.1", "::1", "fd00::1", "fe80::1", "0.0.0.0", "224.0.0.1", "::ffff:10.0.0.1"} {
		if _, err := f.IPInfo(t.Context(), netip.MustParseAddr(ip)); err != ErrNotPublic {
			t.Errorf("%s: %v", ip, err)
		}
	}
}
