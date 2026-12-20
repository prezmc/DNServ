package api

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/prezmc/dnserv/internal/neighbors"
	"github.com/prezmc/dnserv/internal/store"
	"github.com/prezmc/dnserv/internal/update"
)

// MACStatus is the hardware address helper on one server.
type MACStatus struct {
	neighbors.Status
	// Helper is the helper container, as the updater sees it (nil: no
	// updater, or no helper).
	Helper *update.NeighborsState `json:"helper,omitempty"`
	// Note says what went wrong starting or stopping the helper.
	Note string `json:"note,omitempty"`
	// Direct is true when the server has its own address on the network
	// (macvlan, ipvlan, no container) and reads its own neighbor table
	// instead of needing the helper.
	Direct bool `json:"direct,omitempty"`
}

// NodeMACs is one server's helper status.
type NodeMACs struct {
	Server string `json:"server"`
	MACStatus
	Unreachable string `json:"unreachable,omitempty"`
}

func (a *API) routesMACs(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/devices/macs", a.authed(store.PermDevices, a.macsGet))
}

// macsOn reports whether devices are identified by hardware address.
func (a *API) macsOn() bool { return a.Neighbors != nil && a.Effective().Devices.ByMAC }

// macOf returns the hardware address at a client IP address now, when
// the feature is on.
func (a *API) macOf(ip netip.Addr) string {
	if !a.macsOn() {
		return ""
	}
	m, _ := a.Neighbors.MAC(ip)
	return m
}

// deviceFor returns the named device for a client key: a device id, an
// IP address or a hardware address. An IP address is matched by the
// hardware address it has now when that is known: a device's old
// address that DHCP gave to another device isn't that device any more.
func (a *API) deviceFor(st *store.State, key string) *store.Device {
	if d := st.DeviceByAddr(key); d != nil {
		if ip, err := netip.ParseAddr(key); err == nil && len(d.MACs) > 0 {
			if m := a.macOf(ip); m != "" && !slices.Contains(d.MACs, m) {
				return a.deviceByMAC(st, m)
			}
		}
		return d
	}
	if ip, err := netip.ParseAddr(key); err == nil {
		if m := a.macOf(ip); m != "" {
			return a.deviceByMAC(st, m)
		}
	}
	return nil
}

func (a *API) deviceByMAC(st *store.State, mac string) *store.Device {
	for _, d := range st.Devices {
		if slices.Contains(d.MACs, mac) {
			return d
		}
	}
	return nil
}

// ipOfMAC is an IP address a hardware address has now, or had last in
// this server's history.
func (a *API) ipOfMAC(mac string) (netip.Addr, bool) {
	if a.Neighbors != nil {
		if ip, ok := a.Neighbors.IPOf(mac); ok {
			return ip, true
		}
	}
	if a.Analytics != nil {
		return a.Analytics.LastIP(mac)
	}
	return netip.Addr{}, false
}

func (a *API) macsGet(w http.ResponseWriter, r *http.Request, p *Principal) {
	var nodes []NodeMACs
	if a.MACStatus != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		nodes = a.MACStatus(ctx)
	}
	writeJSON(w, http.StatusOK, map[string]any{"on": a.Effective().Devices.ByMAC, "servers": nodes})
}
