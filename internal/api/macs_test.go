package api

import (
	"net/netip"
	"testing"
	"time"

	"github.com/prezmc/dnserv/internal/neighbors"
	"github.com/prezmc/dnserv/internal/querylog"
)

func TestDevicesByMAC(t *testing.T) {
	e := newEnv(t)
	ql := querylog.New(100)
	e.api.QueryLog = ql
	tab := neighbors.NewTable(t.TempDir() + "/none.json")
	e.api.Neighbors = tab
	admin, _ := e.setupAdmin()

	const phone = "da:a1:19:00:00:01"
	now := time.Unix(1_800_000_000, 0)
	v4, v6 := netip.MustParseAddr("192.168.1.21"), netip.MustParseAddr("fd00::21")
	ql.Add(querylog.Entry{Time: now, Client: v4, Name: "a.example", Type: "A", Result: querylog.Answered})
	ql.Add(querylog.Entry{Time: now, Client: v6, Name: "b.example", Type: "A", Result: querylog.Answered})
	tab.Set([]neighbors.Entry{{IP: v4, MAC: phone}, {IP: v6, MAC: phone}})

	// Off: two addresses, no hardware addresses shown.
	var devs []deviceView
	admin.want(200, "GET", "/api/v1/devices", nil, &devs)
	if len(devs) != 2 || devs[0].MAC != "" {
		t.Fatalf("off: %+v", devs)
	}

	admin.want(200, "PATCH", "/api/v1/settings", map[string]any{"device_macs": true}, nil)
	admin.want(200, "GET", "/api/v1/devices", nil, &devs)
	if len(devs) != 1 || devs[0].MAC != phone || !devs[0].Private || len(devs[0].Addrs) != 2 || devs[0].Queries != 2 {
		t.Fatalf("on: %+v", devs)
	}

	// Name it by hardware address; it was saved at .20 once.
	admin.want(400, "POST", "/api/v1/devices", map[string]any{"name": "Phone", "addrs": []string{}, "macs": []string{"nope"}}, nil)
	var d struct {
		ID   string
		MACs []string `json:"macs"`
	}
	admin.want(201, "POST", "/api/v1/devices", map[string]any{"name": "Phone", "addrs": []string{"192.168.1.20"}, "macs": []string{"DA-A1-19-00-00-01"}}, &d)
	if len(d.MACs) != 1 || d.MACs[0] != phone {
		t.Fatalf("saved %+v", d)
	}
	admin.want(400, "POST", "/api/v1/devices", map[string]any{"name": "Other", "addrs": []string{}, "macs": []string{phone}}, nil) // taken
	admin.want(200, "GET", "/api/v1/devices", nil, &devs)
	if len(devs) != 1 || devs[0].ID != d.ID || devs[0].Queries != 2 || len(devs[0].SeenAddrs) != 2 {
		t.Fatalf("named: %+v", devs)
	}
	// Saving without macs keeps them.
	admin.want(200, "PUT", "/api/v1/devices/"+d.ID, map[string]any{"name": "Phone 2", "addrs": []string{"192.168.1.20"}}, &d)
	if len(d.MACs) != 1 {
		t.Fatalf("macs dropped: %+v", d)
	}

	// Its recent queries, from wherever it is now.
	var qr struct {
		Queries     []querylog.Entry
		DeviceNames map[string]string `json:"device_names"`
	}
	admin.want(200, "GET", "/api/v1/queries?client="+d.ID, nil, &qr)
	if len(qr.Queries) != 2 || qr.DeviceNames["192.168.1.21"] != "Phone 2" {
		t.Fatalf("queries: %+v", qr)
	}
	admin.want(200, "GET", "/api/v1/queries?client="+phone, nil, &qr)
	if len(qr.Queries) != 2 {
		t.Fatalf("queries by hardware address: %+v", qr)
	}

	var st struct {
		On bool `json:"on"`
	}
	admin.want(200, "GET", "/api/v1/devices/macs", nil, &st)
	if !st.On {
		t.Fatal("status says off")
	}
}
