package checks

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

func TestSSH(t *testing.T) {
	safe := model.SSHConfig{Installed: true, Known: true, PasswordAuthentication: "no", KbdInteractiveAuthentication: "no",
		PermitRootLogin: "prohibit-password", PermitEmptyPasswords: "no", PubkeyAuthentication: "yes"}
	with := func(change func(*model.SSHConfig)) model.SSHConfig { c := safe; change(&c); return c }
	tests := []struct {
		name   string
		config model.SSHConfig
		want   string // severity, subject and reasons of every finding
		covers bool
	}{
		{"safe", safe, "", true},
		{"root with a key only", with(func(c *model.SSHConfig) { c.PermitRootLogin = "yes" }), "", true},
		{"passwords", with(func(c *model.SSHConfig) { c.PasswordAuthentication = "yes" }), "yellow passwords ssh_password", true},
		{"passwords for root", with(func(c *model.SSHConfig) { c.PasswordAuthentication, c.PermitRootLogin = "yes", "yes" }),
			"yellow passwords ssh_password ssh_root_password", true},
		{"keyboard-interactive", with(func(c *model.SSHConfig) { c.KbdInteractiveAuthentication = "yes" }),
			"yellow passwords ssh_keyboard_interactive", true},
		{"no keys", with(func(c *model.SSHConfig) { c.PasswordAuthentication, c.PubkeyAuthentication = "yes", "no" }),
			"yellow passwords ssh_password ssh_keys_off", true},
		{"empty passwords", with(func(c *model.SSHConfig) {
			c.PasswordAuthentication, c.PermitEmptyPasswords, c.HasMatch = "yes", "yes", true
		}),
			"red empty_passwords ssh_empty_passwords ssh_match|yellow passwords ssh_password ssh_match", true},
		{"allowed only for some", with(func(c *model.SSHConfig) { c.HasMatch = true }), "", true},
		{"not loaded", with(func(c *model.SSHConfig) { c.ReloadPending = true }), "", false},
		{"unknown", model.SSHConfig{Installed: true, PasswordAuthentication: "yes"}, "", false},
		{"not installed", model.SSHConfig{}, "", true},
	}
	for _, test := range tests {
		report, err := Run(t.Context(), []Check{SSH(func(context.Context) (model.SSHConfig, []string, error) { return test.config, nil, nil })})
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, f := range report.Findings {
			got = append(got, strings.Join(append([]string{string(f.Severity), f.Subject}, f.Reasons...), " "))
		}
		if strings.Join(got, "|") != test.want {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
		}
		if report.Covers(model.Finding{Kind: KindSSH}) != test.covers || (len(report.Notes) == 0) != (test.covers && !test.config.HasMatch) {
			t.Errorf("%s: covers %v, notes %+v", test.name, !test.covers, report.Notes)
		}
	}
	report, err := Run(t.Context(), []Check{SSH(func(context.Context) (model.SSHConfig, []string, error) { return safe, nil, errors.New("busy") })})
	if err != nil || len(report.Notes) != 1 || report.Covers(model.Finding{Kind: KindSSH}) {
		t.Errorf("collector failed: %+v, %v", report, err)
	}
}

func TestPasswordsOff(t *testing.T) {
	off := model.SSHConfig{Installed: true, Known: true, PasswordAuthentication: "no", KbdInteractiveAuthentication: "no"}
	if !PasswordsOff(off) {
		t.Error("keys only")
	}
	for name, change := range map[string]func(*model.SSHConfig){"unknown": func(c *model.SSHConfig) { c.Known = false }, "match": func(c *model.SSHConfig) { c.HasMatch = true },
		"not loaded": func(c *model.SSHConfig) { c.ReloadPending = true }, "keyboard": func(c *model.SSHConfig) { c.KbdInteractiveAuthentication = "yes" },
		"another sshd": func(c *model.SSHConfig) { c.Installed = false }} {
		if c := off; true {
			change(&c)
			if PasswordsOff(c) {
				t.Errorf("%s: passwords count as off", name)
			}
		}
	}
}
