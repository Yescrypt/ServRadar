package checks

import (
	"encoding/json"
	"io"
	"os"
)

const esmStatus = "/var/lib/ubuntu-advantage/status.json"

// ReadESM tells whether Ubuntu Pro gives this server security updates after the
// normal end of support. known is false when that cannot be read.
func ReadESM() (enabled, known bool) { return readESM(esmStatus) }

func readESM(name string) (enabled, known bool) {
	file, err := os.Open(name)
	if err != nil {
		return false, false
	}
	defer file.Close()
	var status struct {
		Attached *bool `json:"attached"`
		Services []struct {
			Name   string `json:"name"`
			Status string `json:"status"` // missing when the server has no subscription
		} `json:"services"`
	}
	if json.NewDecoder(io.LimitReader(file, 1<<20)).Decode(&status) != nil || status.Attached == nil {
		return false, false
	}
	for _, service := range status.Services {
		if service.Name == "esm-infra" && service.Status == "enabled" {
			return *status.Attached, true
		}
	}
	return false, true
}
