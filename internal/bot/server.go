package bot

import (
	"context"
	"slices"
	"time"

	"github.com/Yescrypt/servradar/internal/checks"
	"github.com/Yescrypt/servradar/internal/collectclient"
	"github.com/Yescrypt/servradar/internal/collector"
	"github.com/Yescrypt/servradar/internal/config"
	"github.com/Yescrypt/servradar/internal/model"
	"github.com/Yescrypt/servradar/internal/scan"
	"github.com/Yescrypt/servradar/internal/store"
)

// Local is the server that this program runs on.
type Local struct {
	Config config.Config
	Socket string // of the collector
	Saved  *store.Store
	Data   scan.Databases
}

func (l Local) input() scan.Input {
	return scan.Input{Config: l.Config, Socket: l.Socket, Saved: l.Saved, Data: l.Data, Now: time.Now()}
}

// Scan checks everything.
func (l Local) Scan(ctx context.Context) (*scan.Result, error) { return scan.Run(ctx, l.input()) }

// Recheck looks at one finding again.
func (l Local) Recheck(ctx context.Context, f model.Finding) (*scan.Checked, error) {
	return scan.Recheck(ctx, l.input(), f)
}

// Ports lists the open ports. complete is false when some may be missing.
func (l Local) Ports(ctx context.Context) (open []checks.OpenPort, complete bool, err error) {
	ports, warnings, err := collectclient.Ports(ctx, l.Socket)
	if err != nil {
		return nil, false, err
	}
	containers, more, err := collectclient.Containers(ctx, l.Socket)
	// Most servers have no Docker, and that is no problem.
	more = slices.DeleteFunc(more, func(w string) bool {
		return w == collector.WarnDockerMissing || w == collector.WarnDockerNotRunning
	})
	return checks.ListPorts(ports, containers), err == nil && len(warnings)+len(more) == 0, nil
}
