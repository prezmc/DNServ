// Package store holds the node's managed state: users, API tokens,
// settings changed in the UI, and the audit log.
//
// Every change is a Command applied by a deterministic function. In a
// running node a Proposer (the cluster) sits in front of Apply: commands go
// through the Raft log and come back through ApplyRaft on every node, in
// the same order. Without a Proposer (tests, tools) commands are applied
// locally. Either way the state is saved to disk after each change, with
// the index of the last Raft entry it includes.
package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// MaxAudit is how many audit entries are kept.
const MaxAudit = 10_000

// State is the whole managed state. It is replaced, never mutated in
// place, so readers can hold a snapshot without locks.
type State struct {
	Version uint64 `json:"version"`
	// RaftIndex is the last Raft log entry applied to this state. A node
	// restarting skips entries it already has, so it serves its full
	// last-known state even before it reaches the rest of the cluster.
	RaftIndex uint64             `json:"raft_index,omitempty"`
	Users     map[string]*User   `json:"users"`
	Tokens    map[string]*Token  `json:"tokens"`
	Settings  Settings           `json:"settings"`
	Devices   map[string]*Device `json:"devices"`
	Groups    map[string]*Group  `json:"groups"`
	Audit     []AuditEntry       `json:"audit"`
	Cluster   ClusterState       `json:"cluster"`
	// ConfigVersions is the settings history, oldest first; ConfigSeq
	// numbers them.
	ConfigVersions []ConfigVersion `json:"config_versions,omitempty"`
	ConfigSeq      uint64          `json:"config_seq,omitempty"`
	Backup         BackupConfig    `json:"backup"`
	// BackupS3 is where the leader also uploads each scheduled backup
	// (nil: nowhere). It holds a secret key, so like the VirusTotal key it
	// is kept out of settings, their history and backups, and the API
	// never returns the secret.
	BackupS3 *S3Target `json:"backup_s3,omitempty"`
	// BackupSMB is a network share (Windows, NAS) the leader also writes
	// each scheduled backup to (nil: none). Kept like BackupS3.
	BackupSMB *SMBTarget `json:"backup_smb,omitempty"`
	// SSO is the single sign-on provider (nil: off). Holds a secret, so
	// it is kept like BackupS3.
	SSO *SSOConfig `json:"sso,omitempty"`
	// QueryExport is where every node also sends each query (nil:
	// nowhere). Kept like BackupS3: out of settings and backups.
	QueryExport *QueryExport `json:"query_export,omitempty"`
	// SetupDone is set when the first admin finishes MFA enrollment.
	SetupDone bool `json:"setup_done"`
	// VirusTotalKey is the owner's own VirusTotal API key ("": off). The
	// API never returns it.
	VirusTotalKey string `json:"virustotal_key,omitempty"`
	// AbuseCHKey is the owner's abuse.ch Auth-Key for the URLhaus and
	// ThreatFox feeds ("": none). The API never returns it.
	AbuseCHKey string `json:"abusech_key,omitempty"`
	// Pauses turn filtering off for a while, by node ID, or AllNodes for
	// every node. They are kept apart from Settings: a pause is not a
	// configuration change, so it isn't in settings history or backups.
	Pauses map[string]*Pause `json:"pauses,omitempty"`
	// Dismissed are risky domains someone set aside on the security
	// overview, with when. One shows again if a device reaches it after
	// that. Like pauses, they aren't settings, so they aren't in settings
	// history or backups.
	Dismissed map[string]time.Time `json:"dismissed,omitempty"`
	// HTTPS is how the dashboard does HTTPS (off by default). It holds a
	// private key, so the API never returns it whole and backups leave it
	// out.
	HTTPS HTTPSConfig `json:"https,omitzero"`
	// Updates is how DNServ looks for and installs new versions of
	// itself. Not a setting either: it isn't in settings history.
	Updates UpdatePrefs `json:"updates,omitzero"`
	// Usage is whether the cluster sends DNServ's developers a weekly
	// anonymous usage summary (docs/usage-stats.md). New installs start
	// with it on (Default), installs from before that stay as they were.
	// Not a setting: it isn't in settings history.
	Usage UsagePrefs `json:"usage,omitzero"`
}

// UsagePrefs are the admin's answer about the weekly usage summary and
// what was last sent.
type UsagePrefs struct {
	// Choice is "" (not asked yet), "yes" or "no".
	Choice string    `json:"choice,omitempty"`
	By     string    `json:"by,omitempty"`
	At     time.Time `json:"at,omitzero"`
	// Schema is the report version the admin agreed to. A newer DNServ
	// whose report holds more asks again before sending it.
	Schema int `json:"schema,omitempty"`
	// Default says the "yes" came from a new install's default, not from
	// an admin. It is cleared by any choice an admin makes.
	Default bool `json:"default,omitempty"`
	// SentWeek is the ISO week ("2026-W46") of the last summary sent,
	// SentAt when, and Last the summary itself, shown in Settings.
	SentWeek string          `json:"sent_week,omitempty"`
	SentAt   time.Time       `json:"sent_at,omitzero"`
	Last     json.RawMessage `json:"last,omitempty"`
}

// Sending says whether summaries of the given schema may be sent.
func (u UsagePrefs) Sending(schema int) bool { return u.Choice == "yes" && u.Schema >= schema }

// UsageGrace is how long a new install's default "yes" waits before the
// first summary goes out, so the admin sees the choice in the setup
// wizard and Settings before anything is sent.
const UsageGrace = 24 * time.Hour

// SendingAt is Sending, also holding back a default "yes" for UsageGrace.
func (u UsagePrefs) SendingAt(schema int, now time.Time) bool {
	return u.Sending(schema) && (!u.Default || now.Sub(u.At) >= UsageGrace)
}

// UpdatePrefs say how DNServ looks for new versions. The zero value is
// the default: check every few hours, install only when someone asks.
type UpdatePrefs struct {
	// NoCheck stops the checks for new versions (they ask the image
	// registry, e.g. ghcr.io, what the newest image is).
	NoCheck bool `json:"no_check,omitempty"`
	// Auto installs a new version on every server, one at a time, at
	// AutoHour (0-23, in the cluster's time zone).
	Auto     bool `json:"auto,omitempty"`
	AutoHour int  `json:"auto_hour,omitempty"`
	// Skip is a version someone rolled back from. It isn't offered or
	// installed automatically; a newer version is.
	Skip string `json:"skip,omitempty"`
	// Channel is what counts as a new version: "" or "stable" for
	// numbered releases, "latest" for every change merged to main.
	Channel string `json:"channel,omitempty"`
}

// Device is a named client on the network, recognized by its addresses.
// Groups and policies attach to devices.
type Device struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Addrs []string `json:"addrs"`
	// ClientIDs name the device when it uses encrypted DNS with its own
	// address: https://<server>/dns-query/<id> for DNS over HTTPS, or
	// <id>.<server name> for DNS over TLS and QUIC (with a certificate
	// that covers it). They follow the device whatever IP it has.
	ClientIDs []string `json:"client_ids,omitempty"`
	// MACs are the device's hardware addresses. When devices are
	// identified by hardware address (Settings), they follow the device
	// whatever IP address DHCP gives it, and Addrs are only used while
	// the address's hardware address isn't known.
	MACs      []string  `json:"macs,omitempty"`
	Group     string    `json:"group,omitempty"` // group id; empty = household defaults
	CreatedAt time.Time `json:"created_at"`
}

// Group gives a set of devices their own filtering policy.
type Group struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// SkipBlocklists is the older form of ListMode "choose" with no lists
	// plus HouseholdRules "off": the group skips the household's lists and
	// custom rules (its own rules still apply). See Shared.
	SkipBlocklists bool `json:"skip_blocklists"`
	// ListMode is "" for the household's lists, or "choose" for exactly
	// Lists (URLs of blocklists and allowlists in the filtering settings;
	// none at all is fine).
	ListMode string   `json:"list_mode,omitempty"`
	Lists    []string `json:"lists,omitempty"`
	// HouseholdRules is "" when the household's custom rules, blocked
	// services and bypass protection apply to the group, "off" when not.
	HouseholdRules string `json:"household_rules,omitempty"`
	// Rules are extra rules for this group, in the custom rule syntax.
	Rules []string `json:"rules"`
	// Services are blocked services (catalog ids) for this group, on top
	// of the household's.
	Services []string `json:"services,omitempty"`
	// SafeSearch: "" follows the household setting, "on" or "off" overrides it.
	SafeSearch string     `json:"safe_search,omitempty"`
	Schedules  []Schedule `json:"schedules"`
	CreatedAt  time.Time  `json:"created_at"`
}

// Shared returns the group with the older SkipBlocklists switch turned
// into ListMode and HouseholdRules.
func (g Group) Shared() Group {
	if g.SkipBlocklists {
		g.SkipBlocklists = false
		if g.ListMode == "" {
			g.ListMode, g.Lists = "choose", nil
		}
		g.HouseholdRules = "off"
	}
	return g
}

// Schedule tightens a group's filtering at set times, in the node's time
// zone (TZ). A window whose end is before its start runs past midnight;
// Days are the days it starts on (0 = Sunday).
type Schedule struct {
	Name  string `json:"name"`
	Days  []int  `json:"days"`
	Start string `json:"start"` // "HH:MM"
	End   string `json:"end"`
	// BlockAll pauses the internet for the group (allow rules still
	// work); otherwise Rules are blocked during the window.
	BlockAll bool     `json:"block_all"`
	Rules    []string `json:"rules"`
	// Services are blocked services (catalog ids) during the window.
	Services []string `json:"services,omitempty"`
}

// DeviceByClientID returns the device with encrypted-DNS ID id, if any.
func (st *State) DeviceByClientID(id string) *Device {
	if id == "" {
		return nil
	}
	for _, d := range st.Devices {
		for _, c := range d.ClientIDs {
			if c == id {
				return d
			}
		}
	}
	return nil
}

// ValidClientID reports whether s can be a device's encrypted-DNS ID: 1
// to 63 lower-case letters, digits and hyphens, not starting or ending
// with a hyphen (so it works as a name label and in a URL path).
func ValidClientID(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// DeviceByAddr returns the device that owns addr, an IP address or a
// hardware (MAC) address as neighbors.NormalizeMAC writes it, if any.
func (st *State) DeviceByAddr(addr string) *Device {
	for _, d := range st.Devices {
		if slices.Contains(d.Addrs, addr) || slices.Contains(d.MACs, addr) {
			return d
		}
	}
	return nil
}

// User is a dashboard account.
type User struct {
	ID       string   `json:"id"`
	Username string   `json:"username"`
	Role     string   `json:"role"` // admin, power, viewer
	Perms    []string `json:"perms,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`

	PasswordHash      string    `json:"password_hash"`
	PasswordChangedAt time.Time `json:"password_changed_at"`

	// TOTP. The secret is pending until confirmed with a valid code.
	TOTPSecret     string    `json:"totp_secret,omitempty"`
	TOTPPending    string    `json:"totp_pending,omitempty"`
	TOTPLastStep   int64     `json:"totp_last_step,omitempty"`
	RecoveryHashes []string  `json:"recovery_hashes,omitempty"`
	MFAResetAt     time.Time `json:"mfa_reset_at,omitempty"`
	// SignedOutAt ends every session made before it, on every server
	// (sessions themselves are kept per server).
	SignedOutAt time.Time `json:"signed_out_at,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	CreatedBy   string    `json:"created_by,omitempty"`

	// Dashboard is the user's own order of the dashboard cards; a card
	// listed with a leading "-" is hidden. Empty means the default.
	Dashboard []string `json:"dashboard,omitempty"`

	// Passkeys sign the user in with Face ID, Touch ID, Windows Hello, a
	// phone or a security key. They are added after the authenticator
	// app, which stays as the fallback.
	Passkeys []Passkey `json:"passkeys,omitempty"`

	// SSOSubject ties the user to a single sign-on account
	// (SSOSubject()); set the first time they sign in that way.
	SSOSubject string `json:"sso_subject,omitempty"`
}

// Passkey is one registered WebAuthn credential. Only its public key is
// stored; the private key never leaves the device.
type Passkey struct {
	ID         []byte    `json:"id"` // credential ID
	Name       string    `json:"name"`
	PublicKey  []byte    `json:"public_key"` // COSE key
	RPID       string    `json:"rp_id"`      // the domain it was made for
	AAGUID     []byte    `json:"aaguid,omitempty"`
	SignCount  uint32    `json:"sign_count,omitempty"`
	Transports []string  `json:"transports,omitempty"`
	Attachment string    `json:"attachment,omitempty"`
	AttType    string    `json:"attestation_type,omitempty"`
	AttFormat  string    `json:"attestation_format,omitempty"`
	UV         bool      `json:"uv,omitempty"`
	BE         bool      `json:"backup_eligible,omitempty"`
	BS         bool      `json:"backup_state,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsed   time.Time `json:"last_used,omitzero"`
}

// PasskeyByID returns the user's passkey with the credential ID, or nil.
func (u *User) PasskeyByID(id []byte) *Passkey {
	for i := range u.Passkeys {
		if bytes.Equal(u.Passkeys[i].ID, id) {
			return &u.Passkeys[i]
		}
	}
	return nil
}

// MFAEnrolled reports whether the user has a confirmed second factor.
func (u *User) MFAEnrolled() bool { return u.TOTPSecret != "" }

// Token is an API token. Only a hash of the secret is stored.
type Token struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	UserID    string    `json:"user_id"`
	Perms     []string  `json:"perms"`
	Hash      string    `json:"hash"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	// LastUsed and LastAddr are when and from where the token was last
	// seen. They are recorded at most every few minutes (see TokenUsed).
	LastUsed time.Time `json:"last_used,omitzero"`
	LastAddr string    `json:"last_addr,omitempty"`
}

// AuditEntry records one change.
type AuditEntry struct {
	Time    time.Time       `json:"time"`
	Actor   string          `json:"actor"` // username, "token:<name>" or "system"
	Op      string          `json:"op"`
	Summary string          `json:"summary"`
	Before  json.RawMessage `json:"before,omitempty"`
	After   json.RawMessage `json:"after,omitempty"`
}

// Proposer replicates a command and returns its result once it has been
// applied (through ApplyRaft) on the node that proposed it.
type Proposer interface {
	Propose(c Command) (any, error)
}

// ErrUnavailable means the cluster can't take changes right now (no
// leader, or this node can't reach it).
var ErrUnavailable = errors.New("changes are paused: this node can't reach the cluster leader")

// Store applies commands and persists state.
type Store struct {
	path    string
	mu      sync.Mutex // serializes changes
	cur     *State
	subs    []func(old, new *State)
	now     func() time.Time
	prop    Proposer
	applied chan struct{} // closed and replaced after each change
}

// Open loads state from dir/state.json, or starts empty.
func Open(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "state.json"), now: time.Now, applied: make(chan struct{})}
	st := NewState()
	b, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, st); err != nil {
			return nil, fmt.Errorf("read %s: %w", s.path, err)
		}
		st.fillMaps()
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, err
	}
	s.cur = st
	return s, nil
}

// State returns the current snapshot. Callers must not modify it.
func (s *Store) State() *State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

// Subscribe registers fn to run after each applied change, outside the
// store lock.
func (s *Store) Subscribe(fn func(old, new *State)) {
	s.mu.Lock()
	s.subs = append(s.subs, fn)
	s.mu.Unlock()
}

// SetProposer routes Apply through p (the cluster). Set it before serving.
func (s *Store) SetProposer(p Proposer) {
	s.mu.Lock()
	s.prop = p
	s.mu.Unlock()
}

// Apply validates and applies a command, saves the new state and notifies
// subscribers. It returns the command's result (for example a new ID).
// With a Proposer the command is replicated first; the time is stamped
// here so every node applies the same value.
func (s *Store) Apply(c Command) (any, error) {
	s.mu.Lock()
	if c.Time.IsZero() {
		c.Time = s.now().UTC()
	}
	p := s.prop
	s.mu.Unlock()
	if p != nil {
		return p.Propose(c)
	}
	return s.applyAt(0, c)
}

// ApplyRaft applies the command in Raft log entry index. Entries already
// in the state (replayed after a restart) are skipped.
func (s *Store) ApplyRaft(index uint64, c Command) (any, error) {
	return s.applyAt(index, c)
}

// ErrSkipped is returned by ApplyRaft for an entry the state already has.
var ErrSkipped = errors.New("already applied")

func (s *Store) applyAt(index uint64, c Command) (any, error) {
	s.mu.Lock()
	if index != 0 && index <= s.cur.RaftIndex {
		s.mu.Unlock()
		return nil, ErrSkipped
	}
	if c.Time.IsZero() {
		c.Time = s.now().UTC()
	}
	next := s.cur.clone()
	res, entry, err := apply(next, c)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	next.moveLists() // a restored version or backup may hold old addresses
	summary := ""
	if entry != nil {
		summary = entry.Summary
	}
	recordVersion(s.cur, next, c, summary)
	next.Version++
	if index != 0 {
		next.RaftIndex = index
	}
	if entry != nil {
		entry.Time, entry.Actor, entry.Op = c.Time, c.Actor, c.Op
		next.Audit = append(next.Audit, *entry)
		if over := len(next.Audit) - MaxAudit; over > 0 {
			next.Audit = append([]AuditEntry(nil), next.Audit[over:]...)
		}
	}
	if err := s.publish(next); err != nil {
		return nil, err
	}
	return res, nil
}

// Replace swaps in a whole state: a Raft snapshot from the leader, or an
// empty state when this node joins another cluster.
func (s *Store) Replace(st *State) error {
	st = st.clone()
	s.mu.Lock()
	return s.publish(st)
}

// publish saves next, makes it current and notifies subscribers. It is
// called with s.mu held and releases it.
func (s *Store) publish(next *State) error {
	if err := s.save(next); err != nil {
		s.mu.Unlock()
		return err
	}
	old := s.cur
	s.cur = next
	subs := append([]func(old, new *State){}, s.subs...)
	close(s.applied)
	s.applied = make(chan struct{})
	s.mu.Unlock()
	for _, fn := range subs {
		fn(old, next)
	}
	return nil
}

// WaitIndex waits until the state includes Raft entry index, so a change
// made through the leader is visible here before the API answers.
func (s *Store) WaitIndex(ctx context.Context, index uint64) error {
	for {
		s.mu.Lock()
		done, ch := s.cur.RaftIndex >= index, s.applied
		s.mu.Unlock()
		if done {
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (s *Store) save(st *State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), "state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

// clone deep-copies the state through JSON. State is small (users,
// tokens, settings, a bounded audit log), and a deep copy keeps every
// published snapshot immutable.
func (st *State) clone() *State {
	b, err := json.Marshal(st)
	if err != nil {
		panic(err)
	}
	out := &State{}
	if err := json.Unmarshal(b, out); err != nil {
		panic(err)
	}
	out.fillMaps()
	return out
}

// NewState returns an empty state.
func NewState() *State {
	st := &State{}
	st.fillMaps()
	return st
}

// Clone returns a deep copy.
func (st *State) Clone() *State { return st.clone() }

func (st *State) fillMaps() {
	if st.Users == nil {
		st.Users = map[string]*User{}
	}
	if st.Tokens == nil {
		st.Tokens = map[string]*Token{}
	}
	if st.Devices == nil {
		st.Devices = map[string]*Device{}
	}
	if st.Groups == nil {
		st.Groups = map[string]*Group{}
	}
	if st.Cluster.Nodes == nil {
		st.Cluster.Nodes = map[string]*Node{}
	}
	if st.Cluster.JoinCodes == nil {
		st.Cluster.JoinCodes = map[string]*JoinCode{}
	}
	st.moveLists()
}

// UserByName finds a user by username (case-insensitive).
func (st *State) UserByName(name string) *User {
	for _, u := range st.Users {
		if equalFold(u.Username, name) {
			return u
		}
	}
	return nil
}

// Admins counts enabled admins.
func (st *State) Admins() int {
	n := 0
	for _, u := range st.Users {
		if u.Role == RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}
