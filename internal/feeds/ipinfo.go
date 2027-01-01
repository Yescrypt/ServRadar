// This file asks RIPEstat, a free service of the RIPE NCC, who an address
// belongs to and where it is about. It is asked when the owner wants to know it
// or somebody is guessing passwords, and only about an address of somebody else.
package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/store"
)

const (
	ripeAddress  = "https://stat.ripe.net/data/"
	ipInfoPeriod = 24 * time.Hour
	ipInfoLimit  = 1 << 20 // real answers have a few KB
)

// IPInfo is what is known about an address. What is empty is not known.
type IPInfo struct {
	Country  string // two letters
	City     string // often unknown, and never exact
	Point    string // "52.37,4.89", the middle of the city
	Provider string
	Network  string // the name in the whois data
	Range    string
	Owner    string
	Abuse    string // where to complain
	Device   Device // of another source, see shodan.go
}

// ErrNotPublic: an address of the own network is nobody else's business.
var ErrNotPublic = errors.New("not a public address")

// IPInfo asks the four questions. One without an answer only leaves its fields
// empty, the error is for when there was none at all.
func (f *Feeds) IPInfo(ctx context.Context, ip netip.Addr) (IPInfo, error) {
	ip = ip.Unmap().WithZone("")
	if !model.Outside(ip) {
		return IPInfo{}, ErrNotPublic
	}
	saved, err := f.savedCopy(ctx, "ip:"+ip.String())
	if err != nil {
		return IPInfo{}, err
	}
	var old IPInfo
	known := json.Unmarshal(saved.Body, &old) == nil
	if known && f.isFresh(saved, ipInfoPeriod) {
		return old, nil
	}
	var info IPInfo
	failed := []error{}
	for _, ask := range []func(context.Context, string, *IPInfo) error{f.ipPlace, f.ipProvider, f.ipAbuse, f.ipWhois} {
		if err := ask(ctx, ip.String(), &info); err != nil {
			failed = append(failed, err)
		}
	}
	if len(failed) > 0 { // not saved, so that the rest is asked next time
		if known {
			return old, nil
		}
		if info == (IPInfo{}) {
			return IPInfo{}, errors.Join(failed...)
		}
		return info, nil
	}
	body, err := json.Marshal(info)
	if err != nil {
		return IPInfo{}, err
	}
	return info, f.store.SaveFeeds(ctx, store.FeedEntry{Key: saved.Key, Body: body, FetchedAt: f.checkTime()})
}

// askRIPE reads the field "data" of an answer into target, a pointer.
func askRIPE[T any](ctx context.Context, f *Feeds, call, ip string, target *T) error {
	var reply struct {
		Status string `json:"status"`
		Data   *T     `json:"data"`
	}
	address := ripeAddress + call + "/data.json?resource=" + ip
	if _, err := f.client.do(ctx, request{address: address, read: jsonInto(&reply), limit: ipInfoLimit}); err != nil {
		return err
	}
	if reply.Status != "ok" || reply.Data == nil {
		return errContent
	}
	*target = *reply.Data
	return nil
}

func (f *Feeds) ipPlace(ctx context.Context, ip string, info *IPInfo) error {
	var data struct {
		Resources []struct {
			Locations []struct {
				Country   string  `json:"country"`
				City      string  `json:"city"`
				Latitude  float64 `json:"latitude"`
				Longitude float64 `json:"longitude"`
			} `json:"locations"`
		} `json:"located_resources"`
	}
	if err := askRIPE(ctx, f, "maxmind-geo-lite", ip, &data); err != nil {
		return err
	}
	if len(data.Resources) == 0 || len(data.Resources[0].Locations) == 0 {
		return nil
	}
	place := data.Resources[0].Locations[0]
	if code := place.Country; len(code) == 2 && strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" { // "?" is not known
		info.Country, info.City = code, model.CleanName(place.City)
		// Without a city it is the middle of the country: a map would show a wrong house.
		if info.City != "" && math.Abs(place.Latitude) <= 90 && math.Abs(place.Longitude) <= 180 {
			info.Point = strconv.FormatFloat(place.Latitude, 'f', 2, 64) + "," + strconv.FormatFloat(place.Longitude, 'f', 2, 64)
		}
	}
	return nil
}

func (f *Feeds) ipProvider(ctx context.Context, ip string, info *IPInfo) error {
	var data struct {
		ASNs []struct {
			Holder string `json:"holder"`
		} `json:"asns"`
	}
	if err := askRIPE(ctx, f, "prefix-overview", ip, &data); err != nil {
		return err
	}
	if len(data.ASNs) > 0 {
		info.Provider = model.CleanName(data.ASNs[0].Holder)
	}
	return nil
}

func (f *Feeds) ipAbuse(ctx context.Context, ip string, info *IPInfo) error {
	var data struct {
		Contacts []string `json:"abuse_contacts"`
	}
	if err := askRIPE(ctx, f, "abuse-contact-finder", ip, &data); err != nil {
		return err
	}
	if len(data.Contacts) > 0 {
		info.Abuse = model.CleanName(data.Contacts[0])
	}
	return nil
}

// ipWhois takes only the names of the network. The rest can be about persons.
func (f *Feeds) ipWhois(ctx context.Context, ip string, info *IPInfo) error {
	var data struct {
		Records [][]struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"records"`
	}
	if err := askRIPE(ctx, f, "whois", ip, &data); err != nil {
		return err
	}
	for _, record := range data.Records {
		for _, line := range record {
			var field *string
			switch strings.ToLower(line.Key) { // every registry has its own names
			case "netname":
				field = &info.Network
			case "inetnum", "inet6num", "netrange":
				field = &info.Range
			case "descr", "organization", "orgname", "org-name", "owner":
				field = &info.Owner
			}
			if field != nil && *field == "" {
				*field = model.CleanName(line.Value)
			}
		}
	}
	return nil
}
