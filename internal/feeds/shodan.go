// This file asks InternetDB, a free service of Shodan, what kind of device has an
// address. It is free only when no money is made with it, so the owner switches it
// on himself. Shodan looks at every address about once a week.
package feeds

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

const (
	shodanAddress = "https://internetdb.shodan.io/"
	shodanPeriod  = 24 * time.Hour
	shodanLimit   = 1 << 20 // real answers have a few KB
	shodanPorts   = 10      // that are shown
)

// Device is what Shodan has seen at an address. What is empty is not known.
type Device struct {
	Asked bool   // false: switched off, or no answer
	Seen  bool   // Shodan knows this address
	Kind  string // "router", "camera", "nas", "iot", "windows", "server"
	Via   string // "tor", "vpn", "scanner": the real person is somewhere else
	Ports string // "22, 80, 443"
	Holes int    // known vulnerabilities, guessed from versions
}

// Device never reports that an address is harmless: not seen is not known.
func (f *Feeds) Device(ctx context.Context, ip netip.Addr) (Device, error) {
	ip = ip.Unmap().WithZone("")
	if !model.Outside(ip) {
		return Device{}, ErrNotPublic
	}
	saved, err := f.savedCopy(ctx, "shodan:"+ip.String())
	if err != nil {
		return Device{}, err
	}
	var old Device
	known := json.Unmarshal(saved.Body, &old) == nil
	if known && f.isFresh(saved, shodanPeriod) {
		return old, nil
	}
	var reply shodanReply
	_, err = f.client.do(ctx, request{address: shodanAddress + ip.String(), read: jsonInto(&reply), limit: shodanLimit})
	device := Device{Asked: true}
	switch {
	case hasStatus(err, http.StatusNotFound):
	case err == nil && reply.Ports != nil:
		device = reply.device()
	case known:
		return old, nil
	case err == nil:
		return Device{}, errContent
	default:
		return Device{}, err
	}
	body, err := json.Marshal(device)
	if err != nil {
		return Device{}, err
	}
	return device, f.store.SaveFeeds(ctx, store.FeedEntry{Key: saved.Key, Body: body, FetchedAt: f.checkTime()})
}

type shodanReply struct {
	CPEs  []string `json:"cpes"` // "cpe:/o:mikrotik:routeros:6.48.1"
	Ports []int    `json:"ports"`
	Tags  []string `json:"tags"`
	Vulns []string `json:"vulns"`
}

func (r shodanReply) device() Device {
	d := Device{Asked: true, Seen: true, Kind: r.kind(), Holes: len(r.Vulns)}
	for _, via := range []string{"tor", "vpn", "scanner"} {
		if d.Via == "" && slices.Contains(r.Tags, via) {
			d.Via = via
		}
	}
	slices.Sort(r.Ports)
	ports := []string{}
	for _, port := range r.Ports[:min(len(r.Ports), shodanPorts)] {
		ports = append(ports, strconv.Itoa(port))
	}
	if len(r.Ports) > shodanPorts {
		ports = append(ports, "...")
	}
	d.Ports = strings.Join(ports, ", ")
	return d
}

// deviceMakers are the makers in a CPE that tell what the device is. The order
// counts: a router with a web server is a router.
var deviceMakers = []struct {
	kind   string
	makers []string
}{
	{"router", []string{"mikrotik", "tp-link", "zyxel", "draytek", "netgear", "dlink", "d-link", "ubiquiti", "openwrt", "ruijienetworks", "tendacn", "keenetic"}},
	{"camera", []string{"hikvision", "dahuasecurity", "dahua", "axis", "vivotek", "foscam", "reolink", "xiongmaitech"}},
	{"nas", []string{"synology", "qnap"}},
}

var serverMakers = []string{"canonical", "debian", "redhat", "centos", "almalinux", "rockylinux", "openbsd", "apache", "mysql", "mariadb"}

// kind is "" when it is not clear: a wrong word is worse than none.
func (r shodanReply) kind() string {
	makers := []string{}
	windows := slices.Contains(r.Ports, 3389) // remote desktop
	for _, cpe := range r.CPEs {
		if parts := strings.Split(cpe, ":"); len(parts) >= 4 {
			makers = append(makers, parts[2])
			windows = windows || parts[2] == "microsoft" && strings.HasPrefix(parts[3], "windows")
		}
	}
	made := func(by []string) bool {
		return slices.ContainsFunc(makers, func(m string) bool { return slices.Contains(by, m) })
	}
	for _, device := range deviceMakers {
		if made(device.makers) {
			return device.kind
		}
	}
	switch {
	case slices.Contains(r.Tags, "iot"):
		return "iot"
	case slices.Contains(r.Ports, 8291): // only MikroTik has its Winbox there
		return "router"
	case windows:
		return "windows"
	case slices.Contains(r.Tags, "cloud") || made(serverMakers):
		return "server"
	}
	return ""
}
