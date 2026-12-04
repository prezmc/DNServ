package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prezmc/dnserv/internal/config"
)

func mustApply(t *testing.T, s *Store, op string, d any) {
	t.Helper()
	if _, err := s.Apply(NewCommand(op, "test", d)); err != nil {
		t.Fatalf("%s: %v", op, err)
	}
}

func TestUsersAndPersistence(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, s, OpUserCreate, UserCreate{ID: "a1", Username: "admin", Role: RoleAdmin, PasswordHash: "h"})
	mustApply(t, s, OpUserCreate, UserCreate{ID: "p1", Username: "pat", Role: RolePower, Perms: []string{PermRules}, PasswordHash: "h"})
	if _, err := s.Apply(NewCommand(OpUserCreate, "test", UserCreate{ID: "x", Username: "PAT", Role: RoleViewer, PasswordHash: "h"})); err == nil {
		t.Fatal("duplicate username (different case) accepted")
	}
	if _, err := s.Apply(NewCommand(OpUserCreate, "test", UserCreate{ID: "v", Username: "vic", Role: RolePower, Perms: []string{PermUsers}, PasswordHash: "h"})); err == nil {
		t.Fatal("power user given an admin-only permission")
	}

	st := s.State()
	if !st.Users["p1"].Has(PermRules) || st.Users["p1"].Has(PermUpstream) || !st.Users["p1"].Has(PermDashboard) {
		t.Fatal("power user permissions wrong")
	}

	// The last admin can't be removed or demoted.
	if _, err := s.Apply(NewCommand(OpUserDelete, "test", IDOnly{ID: "a1"})); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("deleting last admin: %v", err)
	}
	viewer := RoleViewer
	if _, err := s.Apply(NewCommand(OpUserUpdate, "test", UserUpdate{ID: "a1", Role: &viewer})); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("demoting last admin: %v", err)
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.State(); len(got.Users) != 2 || got.Version != st.Version || len(got.Audit) == 0 {
		t.Fatalf("state not persisted: users=%d version=%d audit=%d", len(got.Users), got.Version, len(got.Audit))
	}
}

func TestTOTPReplayAndRecovery(t *testing.T) {
	s, _ := Open(t.TempDir())
	mustApply(t, s, OpUserCreate, UserCreate{ID: "a1", Username: "admin", Role: RoleAdmin, PasswordHash: "h"})
	mustApply(t, s, OpTOTPBegin, TOTPBegin{ID: "a1", Secret: "S"})
	mustApply(t, s, OpTOTPConfirm, TOTPConfirm{ID: "a1", Step: 100, RecoveryHashes: []string{"r1", "r2"}})
	st := s.State()
	if !st.Users["a1"].MFAEnrolled() || !st.SetupDone {
		t.Fatal("enrollment didn't complete setup")
	}
	if _, err := s.Apply(NewCommand(OpTOTPUsed, "test", TOTPUsed{ID: "a1", Step: 100})); err == nil {
		t.Fatal("replayed step accepted")
	}
	mustApply(t, s, OpTOTPUsed, TOTPUsed{ID: "a1", Step: 101})
	mustApply(t, s, OpRecoveryUsed, RecoveryUsed{ID: "a1", Hash: "r1"})
	if _, err := s.Apply(NewCommand(OpRecoveryUsed, "test", RecoveryUsed{ID: "a1", Hash: "r1"})); err == nil {
		t.Fatal("recovery code used twice")
	}
	mustApply(t, s, OpMFAReset, IDOnly{ID: "a1"})
	if s.State().Users["a1"].MFAEnrolled() {
		t.Fatal("MFA still enrolled after reset")
	}
}

func TestSettingsOverlayAndReset(t *testing.T) {
	s, _ := Open(t.TempDir())
	var notified int
	s.Subscribe(func(old, new *State) { notified++ })
	mode := "recursive"
	rules := []string{"||ads.example^"}
	mustApply(t, s, OpSettingsUpdate, Settings{UpstreamMode: &mode, Rules: &rules})

	base := config.Default()
	eff := s.State().Settings.Overlay(base)
	if eff.Upstream.Mode != "recursive" || len(eff.Filtering.Rules) != 1 {
		t.Fatalf("overlay: %+v", eff.Upstream.Mode)
	}
	if base.Upstream.Mode == "recursive" {
		t.Fatal("overlay modified base")
	}
	mustApply(t, s, OpSettingsReset, SettingsReset{Fields: []string{"upstream_mode"}})
	if s.State().Settings.UpstreamMode != nil || s.State().Settings.Rules == nil {
		t.Fatal("reset cleared the wrong fields")
	}
	if _, err := s.Apply(NewCommand(OpSettingsReset, "test", SettingsReset{Fields: []string{"nope"}})); err == nil {
		t.Fatal("unknown field reset accepted")
	}
	if notified != 2 {
		t.Fatalf("subscribers notified %d times, want 2", notified)
	}
}

func TestConfigHistoryAndRestore(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, s, OpUserCreate, UserCreate{ID: "a1", Username: "admin", Role: RoleAdmin, PasswordHash: "h"})
	if n := len(s.State().ConfigVersions); n != 0 {
		t.Fatalf("account change made %d versions", n)
	}
	on, off := true, false
	mustApply(t, s, OpSettingsUpdate, Settings{BlockBypass: &on})
	mustApply(t, s, OpDeviceSave, Device{ID: "d1", Name: "Laptop", Addrs: []string{"192.168.1.20"}})
	mustApply(t, s, OpSettingsUpdate, Settings{BlockBypass: &off})
	mustApply(t, s, OpSettingsUpdate, Settings{BlockBypass: &off}) // no change: no version
	vs := s.State().ConfigVersions
	if len(vs) != 4 || vs[0].Summary != "before the first recorded change" {
		t.Fatalf("versions: %d %+v", len(vs), vs[0])
	}
	// Back to just after the first change: bypass on, no devices.
	mustApply(t, s, OpConfigRestore, VersionID{ID: vs[1].ID})
	st := s.State()
	if st.Settings.BlockBypass == nil || !*st.Settings.BlockBypass || len(st.Devices) != 0 || st.Users["a1"] == nil {
		t.Fatalf("restore: bypass %v devices %d", st.Settings.BlockBypass, len(st.Devices))
	}
	if len(st.ConfigVersions) != 5 {
		t.Fatal("a restore should be a version of its own, so it can be undone")
	}
	if _, err := s.Apply(NewCommand(OpConfigRestore, "t", VersionID{ID: 999})); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing version: %v", err)
	}
	for i := 0; i < MaxVersions+5; i++ {
		v := i%2 == 0
		mustApply(t, s, OpSettingsUpdate, Settings{BlockBypass: &v})
	}
	if n := len(s.State().ConfigVersions); n != MaxVersions {
		t.Fatalf("kept %d versions", n)
	}
}

func TestBackupRestoreKeepsCluster(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, s, OpClusterInit, ClusterInit{ID: "c1", CACert: "ca", CAKey: "k", Node: Node{ID: "n1", Name: "one", Addr: "x:1"}})
	mustApply(t, s, OpUserCreate, UserCreate{ID: "a1", Username: "admin", Role: RoleAdmin, PasswordHash: "h"})
	data := s.State().BackupData()
	mustApply(t, s, OpUserCreate, UserCreate{ID: "a2", Username: "later", Role: RoleAdmin, PasswordHash: "h"})
	if _, err := s.Apply(NewCommand(OpBackupRestore, "t", BackupRestore{Data: BackupData{Users: map[string]*User{}}})); err == nil {
		t.Fatal("restored a backup with no admin")
	}
	mustApply(t, s, OpBackupRestore, BackupRestore{Data: data, From: "one"})
	st := s.State()
	if st.Users["a2"] != nil || st.Users["a1"] == nil || st.Cluster.ID != "c1" || len(st.Cluster.Nodes) != 1 {
		t.Fatalf("after restore: users %d cluster %q", len(st.Users), st.Cluster.ID)
	}
	if _, err := s.Apply(NewCommand(OpBackupConfig, "t", BackupConfig{Every: "daily", At: "03:00"})); err == nil {
		t.Fatal("schedule without a key accepted")
	}
	mustApply(t, s, OpBackupConfig, BackupConfig{PublicKey: "pk", Salt: "s", Every: "daily", At: "03:00", Keep: 7})
	if a := st.Audit; len(a) > 0 && strings.Contains(string(s.State().Audit[len(s.State().Audit)-1].After), "pk") {
		t.Fatal("audit log holds the backup key")
	}
}

func TestRiskDismiss(t *testing.T) {
	st := NewState()
	at := time.Date(2026, 11, 10, 20, 0, 0, 0, time.UTC)
	cmd := func(d RiskDismiss) Command {
		c := NewCommand(OpRiskDismiss, "admin", d)
		c.Time = at
		return c
	}
	if _, a, err := apply(st, cmd(RiskDismiss{Name: "Bad.Example."})); err != nil || a == nil {
		t.Fatalf("dismiss: %v %v", a, err)
	}
	if !st.Dismissed["bad.example"].Equal(at) {
		t.Fatalf("dismissed = %v", st.Dismissed)
	}
	if b, _ := json.Marshal(st.BackupData()); strings.Contains(string(b), "bad.example") {
		t.Error("dismissals are in backups")
	}
	if _, _, err := apply(st, cmd(RiskDismiss{Name: "bad.example", Undo: true})); err != nil || st.Dismissed != nil {
		t.Fatalf("undo: %v %v", st.Dismissed, err)
	}
	if _, _, err := apply(st, cmd(RiskDismiss{})); err == nil {
		t.Error("empty name accepted")
	}
}

func TestClusterCertPin(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// A node from before pinning has no pin.
	mustApply(t, s, OpClusterInit, ClusterInit{ID: "c1", CACert: "ca", CAKey: "k", Node: Node{ID: "n1", Name: "one", Addr: "x:1"}})
	mustApply(t, s, OpClusterCert, ClusterCert{ID: "n1", CertFP: "fp1"})
	if fp := s.State().Cluster.Nodes["n1"].CertFP; fp != "fp1" {
		t.Fatalf("pin %q", fp)
	}
	mustApply(t, s, OpClusterCert, ClusterCert{ID: "n1", CertFP: "fp1"}) // same again is fine
	if _, err := s.Apply(NewCommand(OpClusterCert, "t", ClusterCert{ID: "n1", CertFP: "fp2"})); err == nil {
		t.Fatal("a pinned node was re-pinned")
	}
	if _, err := s.Apply(NewCommand(OpClusterCert, "t", ClusterCert{ID: "nope", CertFP: "fp"})); err == nil {
		t.Fatal("pinned a node that isn't there")
	}
	// Renaming or moving a node keeps its pin, whatever the update says.
	mustApply(t, s, OpClusterNode, Node{ID: "n1", Name: "renamed", Addr: "x:2", CertFP: "evil"})
	if fp := s.State().Cluster.Nodes["n1"].CertFP; fp != "fp1" {
		t.Fatalf("node update changed the pin to %q", fp)
	}
}

func TestSettingsUpstreamDNSSEC(t *testing.T) {
	s, _ := Open(t.TempDir())
	on := true
	mustApply(t, s, OpSettingsUpdate, Settings{UpstreamDNSSEC: &on})
	if !s.State().Settings.Overlay(config.Default()).Upstream.DNSSEC {
		t.Fatal("upstream_dnssec not applied")
	}
	if up, _, _, _ := (Settings{UpstreamDNSSEC: &on}).Touches(); !up {
		t.Fatal("upstream_dnssec should count as an upstream change")
	}
	mustApply(t, s, OpSettingsReset, SettingsReset{Fields: []string{"upstream_dnssec"}})
	if s.State().Settings.UpstreamDNSSEC != nil {
		t.Fatal("reset kept upstream_dnssec")
	}
}

func TestDeviceClientIDs(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	save := func(d Device) error {
		_, err := s.Apply(NewCommand(OpDeviceSave, "test", d))
		return err
	}
	if err := save(Device{ID: "a", Name: "iPad", ClientIDs: []string{" Kids-iPad "}}); err != nil {
		t.Fatalf("a device with only an ID: %v", err)
	}
	if got := s.State().Devices["a"].ClientIDs; len(got) != 1 || got[0] != "kids-ipad" {
		t.Fatalf("ids: %v", got)
	}
	for _, bad := range []Device{
		{ID: "b", Name: "Other", ClientIDs: []string{"kids-ipad"}}, // taken
		{ID: "b", Name: "Other", ClientIDs: []string{"bad_id"}},    // not a label
		{ID: "b", Name: "Other", ClientIDs: []string{"x", "x"}},    // twice
		{ID: "b", Name: "Other"},                                   // nothing to match
	} {
		if err := save(bad); err == nil {
			t.Errorf("want an error for %+v", bad)
		}
	}
	if s.State().DeviceByClientID("kids-ipad").ID != "a" || s.State().DeviceByClientID("") != nil {
		t.Fatal("DeviceByClientID")
	}
}
