package feeds

import (
	"net/http"
	"net/netip"
	"testing"
	"time"
)

func TestDevice(t *testing.T) {
	file, asked := "", []string{}
	f := testFeeds(t, func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Host+r.URL.Path)
		if file == "shodan-unknown.json" {
			w.WriteHeader(http.StatusNotFound)
		}
		_, _ = w.Write(testSample(t, file))
	})
	ip := netip.MustParseAddr("2001:db8::1")
	for name, want := range map[string]Device{
		"router":  {Asked: true, Seen: true, Kind: "router", Ports: "2000, 8291"},
		"iot":     {Asked: true, Seen: true, Kind: "iot", Ports: "161, 8008, 8009, 9000, 9080"},
		"server":  {Asked: true, Seen: true, Kind: "server", Ports: "80, 443, 9200", Holes: 2},
		"vpn":     {Asked: true, Seen: true, Kind: "server", Via: "vpn", Ports: "22, 80, 443, 500, 1080, 1723, 4500, 8765", Holes: 3},
		"tor":     {Asked: true, Seen: true, Via: "tor", Ports: "80, 443, 9001, 9002"},
		"unknown": {Asked: true},
	} {
		file, ip, asked = "shodan-"+name+".json", ip.Next(), nil
		for range 2 { // the second time from the saved copy
			if got, err := f.Device(t.Context(), ip); err != nil || got != want {
				t.Errorf("%s: %+v %v", name, got, err)
			}
		}
		if len(asked) != 1 || asked[0] != "internetdb.shodan.io/"+ip.String() {
			t.Errorf("%s: asked %q", name, asked)
		}
	}
	testLater(f, 25*time.Hour)
	testServer(t, f, testOffline)
	if got, err := f.Device(t.Context(), ip); err != nil || !got.Asked {
		t.Errorf("the old copy: %+v %v", got, err)
	}
	if got, err := f.Device(t.Context(), netip.MustParseAddr("8.8.8.8")); err == nil || got.Asked {
		t.Errorf("offline: %+v", got)
	}
	testServer(t, f, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) })
	if got, err := f.Device(t.Context(), netip.MustParseAddr("9.9.9.9")); err == nil {
		t.Errorf("a strange answer: %+v", got)
	}
	if _, err := f.Device(t.Context(), netip.MustParseAddr("10.0.2.2")); err != ErrNotPublic {
		t.Errorf("an inside address: %v", err)
	}
}
