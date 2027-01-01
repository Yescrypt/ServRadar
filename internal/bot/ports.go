package bot

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/Yescrypt/serverqalqon/internal/blocker"
	"github.com/Yescrypt/serverqalqon/internal/checks"
	"github.com/Yescrypt/serverqalqon/internal/model"
	"github.com/Yescrypt/serverqalqon/internal/telegram"
)

const (
	portsMost       = 60 // shown lines
	portButtonsMost = 60 // Telegram allows 100
	portsInRow      = 3
)

// portList is what is open, and what the owner has closed.
type portList struct {
	open       []checks.OpenPort
	complete   bool
	closed     []model.ClosedPort
	blockerErr error
}

// readPorts tells the owner when it fails.
func (b *Bot) readPorts(ctx context.Context) (portList, bool) {
	limited, cancel := context.WithTimeout(ctx, portsTime)
	defer cancel()
	open, complete, err := b.Server.Ports(limited)
	if err != nil {
		slog.Warn("cannot read the ports", "error", err)
		_ = b.send(ctx, b.collectorError(err), nil)
		return portList{}, false
	}
	lists, err := b.askBlocker(ctx, blocker.Request{Op: blocker.OpList})
	return portList{open, complete, lists.Ports, err}, true
}

func portName(p model.ClosedPort) string { return number(p.Port) + "/" + p.Proto }

// ports answers /ports.
func (b *Bot) ports(ctx context.Context) {
	list, ok := b.readPorts(ctx)
	if !ok {
		return
	}
	lines, toClose := []string{b.t("bot.ports", nil)}, []choice{}
	for _, scope := range []checks.Scope{checks.ScopePublic, checks.ScopeInternal, checks.ScopeLocal} {
		some := slices.DeleteFunc(slices.Clone(list.open), func(p checks.OpenPort) bool {
			return p.Scope != scope || scope != checks.ScopeLocal && slices.Contains(list.closed, p.Closed())
		})
		if len(some) == 0 {
			continue
		}
		lines = append(lines, "", b.t("bot.ports_"+string(scope), nil))
		for i, p := range some {
			if i == portsMost {
				lines = append(lines, b.t("bot.more", map[string]string{"count": number(len(some) - i)}))
				break
			}
			lines = append(lines, b.portLine(p))
			one := choice{"🔒 " + portName(p.Closed()), "port " + portName(p.Closed())}
			if scope == checks.ScopePublic && !p.SSH && !slices.Contains(toClose, one) {
				toClose = append(toClose, one)
			}
		}
	}
	if len(list.open) == 0 {
		lines = append(lines, "", b.t("bot.ports_none", nil))
	}
	if !list.complete {
		lines = append(lines, "", b.t("bot.ports_incomplete", nil))
	}
	toOpen := []choice{}
	if len(list.closed) > 0 {
		lines = append(lines, "", b.t("bot.ports_closed", nil))
	}
	for _, p := range list.closed {
		lines = append(lines, b.portLine(list.find(p)))
		toOpen = append(toOpen, choice{"🔓 " + portName(p), "port " + portName(p)})
	}
	rows := [][]telegram.Button{}
	switch {
	case errors.Is(list.blockerErr, blocker.ErrOff):
		lines = append(lines, "", b.t("bot.ports_off", nil))
	case list.blockerErr != nil:
		lines = append(lines, "", b.blockError(list.blockerErr))
	case len(toOpen)+len(toClose) > 0:
		lines = append(lines, "", b.t("bot.ports_hint", nil))
		choices := append(toOpen, toClose...)
		for row := range slices.Chunk(choices[:min(len(choices), portButtonsMost)], portsInRow) {
			rows = append(rows, b.buttons(ctx, "", row)...)
		}
	}
	_ = b.send(ctx, strings.Join(lines, "\n"), rows)
}

// find has the program of a port that can be reached from outside, when one listens there.
func (l portList) find(port model.ClosedPort) checks.OpenPort {
	for _, p := range l.open {
		if p.Closed() == port && p.Scope != checks.ScopeLocal {
			return p
		}
	}
	return checks.OpenPort{Port: port.Port, Proto: port.Proto}
}

// portLine has no name for a port where nothing listens, or where the name is not known.
func (b *Bot) portLine(p checks.OpenPort) string {
	name := p.Process
	if !strings.Contains(name, ")") {
		name, _, _ = strings.Cut(name, " (") // the kernel cuts long names: "next-server (v1"
	}
	params := map[string]string{"port": number(p.Port), "proto": p.Proto, "name": name}
	switch {
	case p.Container != "":
		params["name"] = p.Container
		return b.t("bot.port_container", params)
	case name == "":
		return b.t("bot.port_unknown", params)
	}
	return b.t("bot.port_process", params)
}

// askPort is the question before a port is closed or opened. The text is
// "6379", typed by the owner, or "6379/tcp".
func (b *Bot) askPort(ctx context.Context, text string) {
	digits, proto, _ := strings.Cut(strings.ToLower(text), "/")
	port, err := strconv.Atoi(digits)
	if err != nil || port < 1 || port > 65535 || proto != "" && proto != "tcp" && proto != "udp" {
		_ = b.send(ctx, b.t("bot.port_usage", nil), nil)
		return
	}
	list, ok := b.readPorts(ctx)
	if !ok {
		return
	}
	if list.blockerErr != nil {
		_ = b.send(ctx, b.blockError(list.blockerErr), nil)
		return
	}
	found := false
	for _, one := range []string{"tcp", "udp"} {
		p := model.ClosedPort{Port: port, Proto: one}
		if proto != "" && proto != one {
			continue
		}
		if slices.Contains(list.closed, p) {
			found = true
			b.portQuestion(ctx, list.find(p), "open")
			continue
		}
		open := slices.IndexFunc(list.open, func(o checks.OpenPort) bool { return o.Closed() == p && o.Scope != checks.ScopeLocal })
		if open < 0 {
			continue
		}
		found = true
		if list.isSSH(p) {
			_ = b.send(ctx, b.t("bot.block_error_ssh", nil), nil)
			continue
		}
		b.portQuestion(ctx, list.open[open], "close")
	}
	if !found {
		_ = b.send(ctx, b.t("bot.port_not_open", map[string]string{"port": digits}), nil)
	}
}

func (l portList) isSSH(port model.ClosedPort) bool {
	return slices.ContainsFunc(l.open, func(p checks.OpenPort) bool { return p.Closed() == port && p.SSH })
}

func (b *Bot) portQuestion(ctx context.Context, p checks.OpenPort, action string) {
	// The line is put in afterwards: its tags must not be escaped.
	text := strings.Replace(b.t("bot.port_sure_"+action, nil), "[port]", b.portLine(p), 1)
	params := map[string]string{"port": portName(p.Closed())}
	_ = b.send(ctx, text, b.buttons(ctx, "", []choice{{b.t("bot.button_port_"+action, params), "port_" + action + " " + portName(p.Closed())}}))
}

// changePort does what the question was about. Since then SSH may have moved to
// this port, so that is looked at again.
func (b *Bot) changePort(ctx context.Context, action, value string) error {
	digits, proto, _ := strings.Cut(value, "/")
	port, err := strconv.Atoi(digits)
	if err != nil {
		return err
	}
	p, op, back := model.ClosedPort{Port: port, Proto: proto}, blocker.OpOpen, "close"
	if action == "port_close" {
		op, back = blocker.OpClose, "open"
		list, ok := b.readPorts(ctx)
		if !ok {
			return nil
		}
		if list.isSSH(p) {
			return b.send(ctx, b.t("bot.block_error_ssh", nil), nil)
		}
	}
	if _, err := b.askBlocker(ctx, blocker.Request{Op: op, ClosedPort: p}); err != nil {
		return b.send(ctx, b.blockError(err), nil)
	}
	params := map[string]string{"port": portName(p)}
	return b.send(ctx, b.t("bot.port_done_"+op, params), b.buttons(ctx, "", []choice{{b.t("bot.button_port_"+back, params), "port " + portName(p)}}))
}
