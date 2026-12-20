package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prezmc/dnserv/internal/api"
	"github.com/prezmc/dnserv/internal/cluster"
	"github.com/prezmc/dnserv/internal/neighbors"
	"github.com/prezmc/dnserv/internal/update"
)

// neighborsDir is the volume DNServ shares with its updater, where the
// hardware address helper writes the host's neighbor table.
func neighborsDir() string {
	return filepath.Dir(envOr("DNSERV_UPDATER_SOCKET", update.SocketPath))
}

// runNeighbors runs the hardware address helper container (dnserv
// -neighbors): see internal/neighbors.
func runNeighbors(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	h := &neighbors.Helper{Dir: neighborsDir(), Version: version, Log: log.With("component", "neighbors")}
	return h.Run(ctx)
}

// macs ties the hardware address helper into the node: the table it
// writes, and starting or stopping it through the updater when the
// setting changes.
type macs struct {
	table   *neighbors.Table
	sidecar *update.Client
	log     *slog.Logger

	direct atomic.Bool // own address on the network: no helper needed

	mu     sync.Mutex
	note   string
	helper *update.NeighborsState
	want   chan bool
}

func newMACs(log *slog.Logger) *macs {
	return &macs{
		table:   neighbors.NewTable(filepath.Join(neighborsDir(), neighbors.FileName)),
		sidecar: update.NewClient(envOr("DNSERV_UPDATER_SOCKET", update.SocketPath)),
		log:     log.With("component", "neighbors"),
		want:    make(chan bool, 1),
	}
}

// lookup is the function filtering and history use, or nil when the
// feature is off.
func (m *macs) lookup(on bool) func(netip.Addr) (string, bool) {
	if !on {
		return nil
	}
	return m.table.MAC
}

// Set asks for the helper to run or not (the latest wish wins).
func (m *macs) Set(on bool) {
	select {
	case <-m.want:
	default:
	}
	m.want <- on
}

// Run reads the helper's table and follows the setting until ctx ends.
func (m *macs) Run(ctx context.Context) {
	stop := make(chan struct{})
	m.direct.Store(neighbors.OwnAddress())
	go m.table.Watch(stop, neighbors.ReadOwn)
	defer close(stop)
	for {
		select {
		case <-ctx.Done():
			return
		case on := <-m.want:
			m.sync(ctx, on)
		}
	}
}

// sync starts or removes the helper through the updater. Without an
// updater nothing changes here: the owner adds the helper by hand.
func (m *macs) sync(ctx context.Context, on bool) {
	// With its own address on the network (macvlan, ipvlan, no
	// container), DNServ reads its own table and needs no helper. One
	// that is already there (added by hand, or started before) is left
	// alone; its rows only add to DNServ's own.
	if m.direct.Load() {
		m.mu.Lock()
		m.note = ""
		m.mu.Unlock()
		if on {
			m.log.Info("hardware addresses: reading this server's own neighbor table; no helper needed")
		}
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	st, err := m.sidecar.Status(cctx)
	note := ""
	var helper *update.NeighborsState
	switch {
	case err != nil:
		if on && !m.table.Status().Running {
			note = "This server has no updater to start the helper, so add it by hand (see the instructions)."
		}
	case !st.Neighbors:
		if on && !m.table.Status().Running {
			note = update.ErrNoNeighbors.Error()
		}
	case on && st.Helper == nil, !on && st.Helper != nil && st.Helper.Managed:
		h, err := m.sidecar.SetNeighbors(cctx, on)
		if err != nil {
			note = "Couldn't " + map[bool]string{true: "start", false: "remove"}[on] + " the helper: " + err.Error()
			m.log.Warn("hardware address helper", "on", on, "err", err)
		} else {
			helper = h
			m.log.Info("hardware address helper", "on", on, "container", h.Container)
		}
	default:
		helper = st.Helper
	}
	m.mu.Lock()
	m.note, m.helper = note, helper
	m.mu.Unlock()
}

// Status is this server's helper status for the dashboard.
func (m *macs) Status() api.MACStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return api.MACStatus{Status: m.table.Status(), Helper: m.helper, Note: m.note, Direct: m.direct.Load()}
}

// peerMACStatus asks a node about its hardware address helper.
const peerMACStatus = "macs.status"

// wireMACStatus answers the other nodes and gathers theirs.
func wireMACStatus(cl *cluster.Cluster, m *macs, adm *api.API) {
	cl.Handle(peerMACStatus, func(context.Context, json.RawMessage) (any, error) {
		return m.Status(), nil
	})
	adm.MACStatus = func(ctx context.Context) []api.NodeMACs {
		out := []api.NodeMACs{{Server: cl.Name(), MACStatus: m.Status()}}
		for _, r := range cl.AskPeers(ctx, peerMACStatus, nil) {
			n := api.NodeMACs{Server: r.Name}
			if r.Err != nil {
				n.Unreachable = r.Err.Error()
			} else if err := json.Unmarshal(r.Body, &n.MACStatus); err != nil {
				n.Unreachable = err.Error()
			}
			out = append(out, n)
		}
		return out
	}
}
