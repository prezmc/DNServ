package api

import (
	"testing"
	"time"

	"github.com/prezmc/dnserv/internal/store"
	"github.com/prezmc/dnserv/internal/usage"
)

func TestUsageChoice(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin()

	var v usageView
	admin.want(200, "GET", "/api/v1/usage", nil, &v)
	// A new install starts on by default, but holds the first summary
	// back for a day so the admin sees the choice first.
	u := e.api.Store.State().Usage
	if v.Choice != "yes" || !v.Default || v.StartsAt == nil || !u.Default || u.By != "setup" {
		t.Fatalf("new install must start on by default: %+v", v)
	}
	if u.SendingAt(usage.Schema, u.At.Add(time.Hour)) || !u.SendingAt(usage.Schema, u.At.Add(store.UsageGrace)) {
		t.Fatal("default yes must wait a day, then send")
	}
	admin.want(400, "PUT", "/api/v1/usage", map[string]any{}, nil)
	v = usageView{}
	admin.want(200, "PUT", "/api/v1/usage", map[string]any{"send": true}, &v)
	if v.Choice != "yes" || v.Default || !e.api.Store.State().Usage.SendingAt(usage.Schema, time.Now()) {
		t.Fatalf("after yes: %+v", v)
	}
	v = usageView{}
	admin.want(200, "PUT", "/api/v1/usage", map[string]any{"send": false}, &v)
	if v.Choice != "no" || e.api.Store.State().Usage.Sending(usage.Schema) {
		t.Fatalf("after no: %+v", v)
	}
	// The default never overrides a choice made (existing installs, or
	// a "no" here).
	if _, err := e.api.Store.Apply(store.NewCommand(store.OpUsageChoice, "setup", store.UsageChoice{Send: true, Schema: usage.Schema, Default: true})); err != nil {
		t.Fatal(err)
	}
	if e.api.Store.State().Usage.Choice != "no" {
		t.Fatal("default overrode an admin's no")
	}
	// Not a settings change, but audited.
	st := e.api.Store.State()
	if len(st.ConfigVersions) != 0 {
		t.Fatal("usage choice made a settings version")
	}
	n := 0
	for _, a := range st.Audit {
		if a.Op == store.OpUsageChoice {
			n++
		}
	}
	if n != 3 { // default on, yes, no
		t.Fatalf("audited %d choices", n)
	}
}

func TestUsageStatsHoldNoNames(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin()
	s, err := e.api.UsageStats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	r := usage.Build(s, "dev", "", "2026-W46", "x")
	if r.Servers != 1 || r.UpstreamMode == "" {
		t.Fatalf("report: %+v", r)
	}
}

func TestUsageAskAgainOnNewSchema(t *testing.T) {
	u := store.UsagePrefs{Choice: "yes", Schema: usage.Schema - 1}
	if u.Sending(usage.Schema) {
		t.Fatal("an older yes must not cover a bigger report")
	}
}
