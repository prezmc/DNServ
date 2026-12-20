// Command dnserv runs a DNServ node.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	_ "time/tzdata" // schedules need zone data; the image has none

	"github.com/prezmc/dnserv/internal/analytics"
	"github.com/prezmc/dnserv/internal/api"
	"github.com/prezmc/dnserv/internal/auth"
	"github.com/prezmc/dnserv/internal/backup"
	"github.com/prezmc/dnserv/internal/blockpage"
	"github.com/prezmc/dnserv/internal/cache"
	"github.com/prezmc/dnserv/internal/certs"
	"github.com/prezmc/dnserv/internal/cluster"
	"github.com/prezmc/dnserv/internal/config"
	"github.com/prezmc/dnserv/internal/filter"
	"github.com/prezmc/dnserv/internal/geo"
	"github.com/prezmc/dnserv/internal/policy"
	"github.com/prezmc/dnserv/internal/qexport"
	"github.com/prezmc/dnserv/internal/querylog"
	"github.com/prezmc/dnserv/internal/recursive"
	"github.com/prezmc/dnserv/internal/server"
	"github.com/prezmc/dnserv/internal/store"
	"github.com/prezmc/dnserv/internal/threat"
	"github.com/prezmc/dnserv/internal/update"
	"github.com/prezmc/dnserv/internal/upstream"
	"github.com/prezmc/dnserv/internal/usage"
	"github.com/prezmc/dnserv/internal/virustotal"
	"github.com/prezmc/dnserv/internal/web"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "dnserv:", err)
		os.Exit(1)
	}
}

func run() error {
	cfgPath := flag.String("config", envOr("DNSERV_CONFIG", "/data/dnserv.yaml"), "path to the YAML config file")
	logLevel := flag.String("log-level", envOr("DNSERV_LOG_LEVEL", "info"), "debug, info, warn or error")
	checkConfig := flag.Bool("check-config", false, "validate the config and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	healthcheck := flag.String("healthcheck", "", "probe http://ADDR/healthz and exit 0 if healthy (for container health checks)")
	resetMFA := flag.String("reset-mfa", "", "recovery: clear USERNAME's two-factor setup when the node next starts, and exit (stop the node first)")
	resetPassword := flag.Bool("reset-password", false, "with -reset-mfa: also set and print a new temporary password")
	updater := flag.Bool("updater", false, "run as the updater container, which installs new versions of its DNServ container (needs the Docker socket)")
	installUpdater := flag.Bool("install-updater", false, "one-time setup: add the updater next to this server's DNServ container (needs the Docker socket; see docs/updates.md)")
	neighborsHelper := flag.Bool("neighbors", false, "run as the hardware address helper container, which shares the host's neighbor (ARP) table with DNServ (needs the host's network; see docs/devices.md)")
	installTarget := flag.String("target", "", "with -install-updater: the DNServ container's name, when there is more than one")
	flag.Parse()

	if *healthcheck != "" {
		return probe(*healthcheck)
	}

	if *showVersion {
		fmt.Println(version)
		return nil
	}

	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*logLevel)); err != nil {
		return fmt.Errorf("log level: %w", err)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	if *updater {
		return runUpdater(log)
	}
	if *neighborsHelper {
		return runNeighbors(log)
	}
	if *installUpdater {
		return update.InstallUpdater(context.Background(), update.NewDocker(envOr("DOCKER_SOCKET", "/var/run/docker.sock")), *installTarget, os.Stdout, log.With("component", "install-updater"))
	}
	// Base config: built-in defaults, then the optional file, then
	// DNSERV_* environment variables. Settings saved in the dashboard
	// are layered on top, so a node needs no files to get started.
	base, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if err := base.ApplyEnv(os.Getenv); err != nil {
		return err
	}
	if err := base.Validate(); err != nil {
		return err
	}
	// Everything below writes the data folder: fix its owner and stop
	// being root before touching it.
	dropRoot(log, base.DataDir, filepath.Dir(*cfgPath))
	if *checkConfig {
		fmt.Println("config OK")
		return nil
	}
	if *resetMFA != "" {
		return recoverAccount(base.DataDir, *resetMFA, *resetPassword)
	}

	st, err := store.Open(base.DataDir)
	if err != nil {
		return fmt.Errorf("open state: %w", err)
	}
	switch role := strings.ToLower(envOr("DNSERV_ROLE", "node")); role {
	case "node":
	case "witness":
		return runWitness(base, st, log)
	default:
		return fmt.Errorf("DNSERV_ROLE: unknown role %q (node or witness)", role)
	}
	// Clustering. Every node runs Raft, alone or not, so another node can
	// join at any time. Changes go through the cluster from here on.
	cl, err := cluster.Open(cluster.Options{
		DataDir: base.DataDir, Listen: base.Cluster.Listen, Advertise: base.Cluster.Advertise,
		Name: os.Getenv("DNSERV_NODE_NAME"), Version: version, Log: log.With("component", "cluster"),
	}, st)
	if err != nil {
		return fmt.Errorf("start cluster: %w", err)
	}
	defer cl.Close()
	go applyConsoleCommands(cl, st, base.DataDir, log)

	// Everything below starts from this one copy of the state. A restarted
	// node may still be catching up from the leader, so anything applied
	// after this is picked up once the subscription further down is in
	// place.
	boot := st.State()
	cfg := boot.Settings.Overlay(base)
	if err := cfg.Validate(); err != nil {
		log.Error("saved settings are invalid; using the file and environment config until they are fixed", "err", err)
		cfg = base
	}
	log.Info("starting dnserv", "version", version, "config", *cfgPath, "data_dir", cfg.DataDir, "upstream_mode", cfg.Upstream.Mode)
	started := time.Now()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Upstream, by mode.
	first, err := buildResolver(ctx, cfg, log, nil)
	if err != nil {
		return err
	}
	var up atomic.Pointer[resolverSet]
	up.Store(first)
	// DNServ's own downloads fall back to this upstream path when the
	// container's DNS fails (cmd/dnserv/selfdns.go).
	installSelfDNS(func() server.Resolver { return up.Load().resolver }, log)
	defer func() { stop(); up.Load().close(nil) }() // stop Unbound on any exit path

	// Cache, warmed from disk.
	var c *cache.Cache
	cachePath := filepath.Join(cfg.DataDir, "cache.gob")
	if cfg.Cache.Enabled {
		c = cache.New(cache.Options{
			MaxEntries: cfg.Cache.MaxEntries, MinTTL: cfg.Cache.MinTTL, MaxTTL: cfg.Cache.MaxTTL,
			NegativeTTL: cfg.Cache.NegativeTTL, ServeStale: cfg.Cache.ServeStale, Prefetch: cfg.Cache.Prefetch,
		})
		if cfg.Cache.Persist {
			if n, err := c.Load(cachePath); err != nil {
				log.Warn("cache reload failed", "err", err)
			} else if n > 0 {
				log.Info("cache warmed from disk", "entries", n)
			}
		}
	}
	// saveCache writes the cache to disk: at shutdown, and every 10
	// minutes so a crash or a forced stop loses little.
	var saveMu sync.Mutex
	saveCache := func(why string) {
		if c == nil || !cfg.Cache.Persist {
			return
		}
		saveMu.Lock()
		defer saveMu.Unlock()
		start := time.Now()
		if n, err := c.Save(cachePath); err != nil {
			log.Warn("cache save failed", "err", err, "when", why)
		} else if why == "shutdown" {
			log.Info("cache saved", "entries", n, "took", time.Since(start).Round(time.Millisecond))
		} else {
			log.Debug("cache saved", "entries", n, "when", why)
		}
	}
	if c != nil && cfg.Cache.Persist {
		go func() {
			t := time.NewTicker(10 * time.Minute)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					saveCache("periodic")
				}
			}
		}()
	}

	// Filtering. DNS starts answering right away; the index is built in the
	// background and /readyz reports ready once it is in place.
	engine := filter.NewEngine(cfg.Filtering, cfg.DataDir, nil, log)
	engine.SetGroupLists(groupLists(boot))
	syncLists(ctx, cl, engine, log)
	var filterReady atomic.Bool
	go func() {
		if err := engine.Rebuild(ctx, false); err != nil {
			log.Error("initial filter build failed", "err", err)
		}
		filterReady.Store(true)
		engine.Run(ctx)
	}()

	srv, err := server.New(cfg, c, engine, first.resolver, log)
	if err != nil {
		return err
	}
	qlog := querylog.New(20000)
	srv.SetQueryLog(qlog)
	// Long-term query history, this node's own. The dashboard on any node
	// asks the others and merges what they say.
	hist, err := analytics.Open(filepath.Join(cfg.DataDir, "history.db"), cl.Name, cfg.History.Days, cfg.History.StatsDays, log.With("component", "analytics"))
	if err != nil {
		log.Error("query history is unavailable", "err", err)
	} else {
		srv.SetHistory(hist)
		defer hist.Close()
		// Upstream response times and failures, for the Performance page.
		obs := upstream.Observer(hist.ObserveUpstream)
		upstreamObserver.Store(&obs)
		for _, g := range first.groups {
			g.SetObserver(obs)
		}
	}
	// Hardware addresses, from the optional helper container.
	mac := newMACs(log)
	go mac.Run(ctx)
	srv.SetPolicy(policy.BuildWith(boot, cfg.Filtering.Rules).WithMACs(mac.lookup(cfg.Devices.ByMAC)))
	if hist != nil {
		hist.SetMACs(mac.lookup(cfg.Devices.ByMAC))
	}
	mac.Set(cfg.Devices.ByMAC)
	selfID := cl.ID() // fixed for the life of the node
	setPause(srv, boot, selfID)
	if loc, err := cfg.Location(); err == nil {
		srv.SetTimeZone(loc)
	}
	if err := setLocalDNS(srv, cfg, log); err != nil {
		log.Error("local dns", "err", err)
	}
	srv.SetRecords(server.NewRecords(cfg.DNS.Records))
	if err := setForwardZones(srv, cfg, log); err != nil {
		log.Error("forwarded domains", "err", err)
	}
	if err := srv.Start(); err != nil {
		return err
	}
	blocks := blockpage.New(srv.Explain, log.With("component", "blockpage"))
	blocks.Allowed = srv.ClientAllowed
	syncBlockPage(blocks, cfg, log)
	defer blocks.Stop()
	// Dashboard HTTPS: off until turned on in Settings.
	httpsMgr := &certs.Manager{
		DataDir:  cfg.DataDir,
		Names:    func() []string { return httpsNames(&cfg) },
		IsLeader: func() bool { return cl.LocalStatus().State == "Leader" },
		Propose: func(c store.HTTPSCert) error {
			_, err := st.Apply(store.NewCommand(store.OpHTTPSCert, "system", c))
			return err
		},
		ProposeWait: func(w store.HTTPSWait) error {
			_, err := st.Apply(store.NewCommand(store.OpHTTPSWait, "system", w))
			return err
		},
		Log: log.With("component", "https"),
		Off: strings.EqualFold(os.Getenv("DNSERV_HTTPS"), "off"),
	}
	httpsMgr.Apply(boot.HTTPS)
	if tc := cfg.DNS.TLS; len(tc.DoTListen)+len(tc.DoQListen)+len(tc.DoHListen) > 0 {
		cert, fp, selfSigned, err := server.LoadOrCreateCert(tc, cfg.DataDir)
		if err != nil {
			return err
		}
		var pick func(*tls.ClientHelloInfo) (*tls.Certificate, error)
		if selfSigned {
			log.Warn("using a self-signed certificate for DNS over TLS/HTTPS unless dashboard HTTPS has a trusted one; most devices need a trusted one (set dns.tls.cert_file)", "sha256", fp)
			// A trusted dashboard certificate serves DNS over TLS too.
			pick = httpsMgr.DNSCertificate(&cert)
		} else {
			log.Info("tls certificate loaded", "sha256", fp)
		}
		if err := srv.StartEncrypted(cert, pick); err != nil {
			return err
		}
	}

	// Admin API: setup, sign-in, users, settings.
	sessions, err := auth.OpenSessions(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("open sessions: %w", err)
	}
	adm := api.New(st, sessions, base, log.With("component", "api"))
	adm.AllowedOrigins = splitList(os.Getenv("DNSERV_ALLOWED_ORIGINS"))
	adm.Cluster = cl
	adm.Neighbors = mac.table
	wireMACStatus(cl, mac, adm)
	// Scheduled backups: each node keeps its own in /data/backups; the
	// leader also writes to the off-box folder when one is set.
	adm.Backups = &backup.Manager{
		Store: st, Dir: filepath.Join(cfg.DataDir, "backups"), Version: version,
		Node:     cl.Name,
		Cluster:  func() string { return st.State().Cluster.ID },
		IsLeader: func() bool { return cl.LocalStatus().State == "Leader" },
		// The same time zone as group schedules.
		Loc: func() *time.Location {
			if l, err := adm.Effective().Location(); err == nil {
				return l
			}
			return time.UTC
		},
		Log: log.With("component", "backup"),
	}
	go adm.Backups.Run(ctx)
	adm.Updates = newUpdates(cl, st, cfg.DataDir, filterReady.Load, adm.Backups.Loc, log)
	adm.Updates.Backup = adm.Backups.SaveNow // a safety copy before every update or rollback
	go adm.Updates.Run(ctx)
	// The weekly anonymous usage summary: only when an admin said yes,
	// only from the leader, never with DNSERV_USAGE_REPORT=off.
	adm.Usage = &usage.Sender{
		URL:      os.Getenv("DNSERV_USAGE_URL"),
		Off:      strings.EqualFold(os.Getenv("DNSERV_USAGE_REPORT"), "off"),
		Version:  version,
		Channel:  func() string { return st.State().Updates.Channel },
		IsLeader: func() bool { return cl.LocalStatus().State == "Leader" },
		Allowed:  func() bool { return st.State().Usage.SendingAt(usage.Schema, time.Now()) },
		SentWeek: func() string { return st.State().Usage.SentWeek },
		Stats:    adm.UsageStats,
		Sent: func(week string, report []byte) error {
			_, err := st.Apply(store.NewCommand(store.OpUsageSent, "system", store.UsageSent{Week: week, Report: report}))
			return err
		},
		Log: log.With("component", "usage"),
	}
	go adm.Usage.Run(ctx)
	adm.QueryLog = qlog
	if hist != nil {
		adm.Analytics = hist
	}
	// Risk scores and domain types for analytics (never used to block).
	intel := threat.New(filepath.Join(cfg.DataDir, "threat"), nil, log.With("component", "threat"))
	intel.SetEnabled(cfg.Analytics.ThreatFeeds)
	intel.SetTrusted(cfg.Analytics.TrustedDomains)
	intel.SetScoring(cfg.Analytics.Scoring)
	intel.SetAbuseCHKey(boot.AbuseCHKey)
	go intel.Run(ctx)
	adm.Intel = intel
	// Optional location data: which country answers point to (analytics
	// only, never on the query path).
	geoDB := geo.New(filepath.Join(cfg.DataDir, "geo"), nil, log.With("component", "geo"))
	geoDB.SetEnabled(cfg.Analytics.GeoData)
	intel.SetCountries(cfg.Analytics.FlagCountries, geoDB.Country)
	adm.Geo = geoDB
	if hist != nil {
		hist.SetChecker(intel.CheckAnswer) // runs on the history writer, not the query path
		hist.SetCountry(geoDB.Country)
		geoDB.SetOnLoad(hist.BackfillCountries)
	}
	go geoDB.Run(ctx)
	cl.Handle(api.PeerAnalytics, adm.PeerHandler)
	// Weekly and monthly device reports (when an admin turned them on),
	// made in the background from history.
	if hist != nil {
		adm.ReportsDir = filepath.Join(cfg.DataDir, "reports")
		cl.Handle(api.PeerReports, adm.ReportsPeerHandler)
		go adm.RunReports(ctx)
	}
	adm.CheckDomain = engine.Lookup
	adm.AlsoOn = engine.AlsoOn
	// Query export (syslog, HTTP): every node sends its own queries.
	exporter := qexport.New(cl.Name, log.With("component", "export"))
	defer exporter.Close()
	exporter.Set(boot.QueryExport)
	srv.SetExport(exporter)
	adm.Export = exporter
	adm.VirusTotal = virustotal.New(func() string { return st.State().VirusTotalKey })
	adm.LookupName = srv.LookupName
	clearLocal := func() int {
		if c == nil {
			return 0
		}
		n := c.Len()
		c.Flush()
		return n
	}
	cl.Handle(peerCacheClear, func(context.Context, json.RawMessage) (any, error) { return clearLocal(), nil })
	cl.Handle(peerCacheFill, func(context.Context, json.RawMessage) (any, error) {
		if c == nil {
			return nil, errors.New("the cache is off")
		}
		return c.Fill(), nil
	})
	adm.CacheFill = func(ctx context.Context) []api.CacheFill {
		self := api.CacheFill{Server: cl.Name()}
		if c != nil {
			f := c.Fill()
			self.Fill = &f
		} else {
			self.Error = "the cache is off"
		}
		out := []api.CacheFill{self}
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		for _, r := range cl.AskPeers(pctx, peerCacheFill, nil) {
			res := api.CacheFill{Server: r.Name}
			var f cache.Fill
			if r.Err != nil {
				res.Error = r.Err.Error()
			} else if err := json.Unmarshal(r.Body, &f); err != nil {
				res.Error = err.Error()
			} else {
				res.Fill = &f
			}
			out = append(out, res)
		}
		return out
	}
	adm.ClearCache = func(ctx context.Context) []api.CacheCleared {
		out := []api.CacheCleared{{Server: cl.Name(), Entries: clearLocal()}}
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		for _, r := range cl.AskPeers(pctx, peerCacheClear, nil) {
			res := api.CacheCleared{Server: r.Name}
			if r.Err != nil {
				res.Error = r.Err.Error()
			} else {
				json.Unmarshal(r.Body, &res.Entries)
			}
			out = append(out, res)
		}
		return out
	}
	if hist != nil {
		clearHist := func(ctx context.Context, what string) error {
			cctx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			if what == "history" {
				// Reports are made from history: they go with it.
				if err := adm.ClearReports(); err != nil {
					return err
				}
			}
			return hist.Clear(cctx, what)
		}
		cl.Handle(peerHistoryClear, func(ctx context.Context, body json.RawMessage) (any, error) {
			var what string
			if err := json.Unmarshal(body, &what); err != nil {
				return nil, err
			}
			return nil, clearHist(ctx, what)
		})
		adm.ClearHistory = func(ctx context.Context, what string) []api.HistoryCleared {
			res := api.HistoryCleared{Server: cl.Name()}
			if err := clearHist(ctx, what); err != nil {
				res.Error = err.Error()
			}
			out := []api.HistoryCleared{res}
			pctx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			for _, r := range cl.AskPeers(pctx, peerHistoryClear, what) {
				res := api.HistoryCleared{Server: r.Name}
				if r.Err != nil {
					res.Error = r.Err.Error()
				}
				out = append(out, res)
			}
			return out
		}
	}
	cl.Handle(peerHTTPSStatus, func(context.Context, json.RawMessage) (any, error) {
		return httpsMgr.Status(), nil
	})
	adm.HTTPSStatus = func(ctx context.Context) []api.NodeHTTPS {
		out := []api.NodeHTTPS{{Server: cl.Name(), Status: httpsMgr.Status()}}
		for _, r := range cl.AskPeers(ctx, peerHTTPSStatus, nil) {
			n := api.NodeHTTPS{Server: r.Name}
			if r.Err != nil {
				n.Unreachable = r.Err.Error()
			} else if err := json.Unmarshal(r.Body, &n.Status); err != nil {
				n.Unreachable = err.Error()
			}
			out = append(out, n)
		}
		return out
	}
	var updating atomic.Bool
	cl.Handle(peerListsUpdate, func(context.Context, json.RawMessage) (any, error) {
		adm.UpdateLists()
		return nil, nil
	})
	adm.UpdateLists = func() {
		// In a cluster the leader downloads, and the others copy its lists.
		actx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := cl.AskLeader(actx, peerListsUpdate, nil)
		cancel()
		if err == nil {
			return
		}
		if !errors.Is(err, cluster.ErrNoFullLeader) {
			log.Warn("couldn't ask the leader to update lists; updating here", "err", err)
		}
		if !updating.CompareAndSwap(false, true) {
			return // one at a time
		}
		go func() {
			defer updating.Store(false)
			if err := engine.Rebuild(ctx, true); err != nil {
				log.Warn("list update failed", "err", err)
			}
		}()
	}
	adm.Status = func() any {
		set := up.Load()
		eff := adm.Effective()
		out := map[string]any{
			"version":        version,
			"uptime_seconds": int64(time.Since(started).Seconds()),
			"upstream_mode":  set.mode,
			"queries":        srv.Metrics.Counts(),
			"filter": map[string]any{
				"enabled": engine.Enabled(), "ready": filterReady.Load(),
				"rules": engine.Rules(), "lists": engine.Status(),
			},
		}
		var ups []upstream.Stat
		for _, g := range set.groups {
			ups = append(ups, g.Stats()...)
		}
		out["upstreams"] = ups
		if set.unbound != nil {
			out["unbound"] = map[string]any{"ready": set.unbound.ub.Ready(), "restarts": set.unbound.ub.Restarts()}
		}
		// Lets the UI offer tunnel mode only where a VPN interface exists.
		if ifc := eff.Upstream.Tunnel.Interface; ifc != "" {
			_, err := net.InterfaceByName(ifc)
			out["tunnel_interface_present"] = err == nil
		}
		// Where the block page is served ("" when it isn't), so the
		// dashboard can say when it couldn't start.
		out["block_page"] = blocks.Running()
		out["started_at"] = started.UTC()
		if set.tunnel != nil {
			ok, why := set.tunnel.Up()
			out["tunnel"] = map[string]any{"up": ok, "detail": why, "interface": eff.Upstream.Tunnel.Interface}
		}
		if c != nil {
			out["cache"] = c.Stats()
		}
		if hist != nil {
			out["history"] = hist.Stats()
		}
		ls := cl.LocalStatus()
		out["cluster"] = map[string]any{
			"healthy": ls.LeaderID != "", "leader": st.State().Cluster.NodeName(ls.LeaderID),
			"nodes": len(st.State().Cluster.Nodes), "name": cl.Name(),
		}
		return out
	}

	// Apply saved settings live. Changes are queued and applied one at a
	// time off the request path (starting Unbound can take seconds).
	reload := make(chan struct{}, 1)
	// While a node that was in a cluster joins another one, its state is
	// briefly empty until the new cluster's copy arrives. Devices keep
	// getting answers from the settings in force until then, so changes
	// are compared with what DNS last used, not with the state before.
	var (
		subMu   sync.Mutex
		shown   = boot
		holding atomic.Bool
	)
	// followState applies whatever changed since shown. It always reads the
	// latest state, so a late or repeated call never goes backwards.
	followState := func() {
		subMu.Lock()
		defer subMu.Unlock()
		new := st.State()
		if new == shown {
			return
		}
		if new.Cluster.ID == "" && shown.Cluster.ID != "" {
			holding.Store(true)
			return
		}
		holding.Store(false)
		old := shown
		shown = new
		// Groups are cheap to compile, so apply them right here.
		macsChanged := !reflect.DeepEqual(old.Settings.DeviceMACs, new.Settings.DeviceMACs)
		if !reflect.DeepEqual(old.Groups, new.Groups) || !reflect.DeepEqual(old.Devices, new.Devices) ||
			!reflect.DeepEqual(old.Settings.Rules, new.Settings.Rules) || macsChanged {
			eff := new.Settings.Overlay(base)
			srv.SetPolicy(policy.BuildWith(new, eff.Filtering.Rules).WithMACs(mac.lookup(eff.Devices.ByMAC)))
		}
		if macsChanged {
			on := new.Settings.Overlay(base).Devices.ByMAC
			if hist != nil {
				hist.SetMACs(mac.lookup(on))
			}
			mac.Set(on)
		}
		// A group that picks a list switched off for the household needs
		// it loaded.
		if !reflect.DeepEqual(old.Groups, new.Groups) && engine.SetGroupLists(groupLists(new)) {
			go func() {
				if err := engine.Rebuild(ctx, false); err != nil {
					log.Error("filter rebuild failed", "err", err)
				}
			}()
		}
		if !reflect.DeepEqual(old.Pauses, new.Pauses) || old.Cluster.ID != new.Cluster.ID {
			setPause(srv, new, selfID)
		}
		if c != nil && !reflect.DeepEqual(old.Settings.CacheSize, new.Settings.CacheSize) {
			c.Resize(new.Settings.Overlay(base).Cache.MaxEntries)
		}
		if hist != nil && (!reflect.DeepEqual(old.Settings.HistoryDays, new.Settings.HistoryDays) || !reflect.DeepEqual(old.Settings.StatsDays, new.Settings.StatsDays)) {
			h := new.Settings.Overlay(base).History
			hist.SetRetention(h.Days, h.StatsDays)
		}
		if !reflect.DeepEqual(old.Settings.ThreatFeeds, new.Settings.ThreatFeeds) || !reflect.DeepEqual(old.Settings.TrustedDomains, new.Settings.TrustedDomains) ||
			!reflect.DeepEqual(old.Settings.RiskScoring, new.Settings.RiskScoring) {
			ac := new.Settings.Overlay(base).Analytics
			intel.SetTrusted(ac.TrustedDomains)
			intel.SetScoring(ac.Scoring)
			intel.SetEnabled(ac.ThreatFeeds)
		}
		if !reflect.DeepEqual(old.Settings.GeoData, new.Settings.GeoData) || !reflect.DeepEqual(old.Settings.FlagCountries, new.Settings.FlagCountries) {
			ac := new.Settings.Overlay(base).Analytics
			geoDB.SetEnabled(ac.GeoData)
			intel.SetCountries(ac.FlagCountries, geoDB.Country)
			if !ac.GeoData && hist != nil {
				if err := hist.ClearCountries(); err != nil {
					log.Warn("clearing countries failed", "err", err)
				}
			}
		}
		if !reflect.DeepEqual(old.QueryExport, new.QueryExport) {
			exporter.Set(new.QueryExport)
		}
		if old.AbuseCHKey != new.AbuseCHKey {
			intel.SetAbuseCHKey(new.AbuseCHKey)
		}
		if !reflect.DeepEqual(old.Cluster.Nodes, new.Cluster.Nodes) {
			go followNodeAddrs(old.Cluster.Nodes, new.Cluster.Nodes, cl, st, adm, log)
		}
		if !reflect.DeepEqual(old.HTTPS, new.HTTPS) {
			httpsMgr.Apply(new.HTTPS)
		}
		if !reflect.DeepEqual(old.Settings, new.Settings) {
			select {
			case reload <- struct{}{}:
			default:
			}
		}
	}
	st.Subscribe(func(_, _ *store.State) { followState() })
	// Catch up on changes applied between reading boot and subscribing.
	followState()
	go func() {
		applied := cfg
		for {
			select {
			case <-ctx.Done():
				return
			case <-reload:
			}
			if holding.Load() {
				continue
			}
			next := adm.Effective()
			if err := next.Validate(); err != nil {
				log.Error("not applying settings", "err", err)
				continue
			}
			applied = applySettings(ctx, applied, next, srv, engine, &up, log)
			syncBlockPage(blocks, applied, log)
		}
	}()

	// One port serves both HTTP and, when it is on, HTTPS.
	httpLn, err := net.Listen("tcp", cfg.HTTP.Listen)
	if err != nil {
		return fmt.Errorf("listen http %s: %w", cfg.HTTP.Listen, err)
	}
	webLn := certs.NewListener(httpLn, &tls.Config{
		GetCertificate: httpsMgr.Holder.GetCertificate,
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"http/1.1"},
	})
	httpsMgr.Attach(webLn)
	go httpsMgr.Run(ctx)
	webHandler := httpHandler(srv, c, engine, &up, &filterReady, adm.Handler())
	srv.SetWebHandler(webHandler) // the dashboard on the DNS over HTTPS port (443) too
	httpSrv := &http.Server{
		Handler:           httpsMgr.RedirectHTTPS(webHandler),
		ReadHeaderTimeout: 5 * time.Second,
		// Room for a 64 MB backup upload on a slow link, but a client
		// can't hold a connection open by sending its body slowly.
		ReadTimeout: 2 * time.Minute,
		IdleTimeout: 2 * time.Minute,
		ErrorLog:    slog.NewLogLogger(log.Handler(), slog.LevelDebug), // TLS handshake noise
	}
	go func() {
		log.Info("http listening", "addr", httpLn.Addr())
		if err := httpSrv.Serve(webLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server failed", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Info("shutting down")
	// The cache first: it is quick, and Docker kills the container 10
	// seconds after asking it to stop, which closing open dashboard
	// connections can use up.
	saveCache("shutdown")
	shutCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	_ = srv.Shutdown(shutCtx)
	_ = sessions.Save()
	return nil
}

// runWitness runs a witness: a cluster member that votes and keeps the
// log, so two full nodes keep a majority when either is down. It answers
// no DNS and has no dashboard. It joins with the code in DNSERV_JOIN.
func runWitness(base config.Config, st *store.Store, log *slog.Logger) error {
	cl, err := cluster.Open(cluster.Options{
		DataDir: base.DataDir, Listen: base.Cluster.Listen, Advertise: base.Cluster.Advertise,
		Name: os.Getenv("DNSERV_NODE_NAME"), Version: version, Log: log.With("component", "cluster"), Witness: true,
	}, st)
	if err != nil {
		return fmt.Errorf("start cluster: %w", err)
	}
	defer cl.Close()
	log.Info("starting dnserv witness", "version", version, "name", cl.Name())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// A witness can be updated from a node's dashboard too.
	upd := newUpdates(cl, st, base.DataDir, func() bool { return cl.LocalStatus().LeaderID != "" }, func() *time.Location { return time.UTC }, log)
	upd.Prefs = func() update.Prefs { return update.Prefs{} } // the nodes check and decide
	go upd.Run(ctx)

	go func() {
		if cl.Joined() {
			return
		}
		code := strings.TrimSpace(os.Getenv("DNSERV_JOIN"))
		if code == "" {
			log.Warn("this witness isn't in a cluster yet: on a DNServ node open Cluster, make a join code, and start this container with DNSERV_JOIN=<code>")
			return
		}
		for {
			jctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			name, err := cl.Join(jctx, code, "")
			cancel()
			if err == nil {
				log.Info("witness joined the cluster", "name", name)
				return
			}
			if errors.Is(err, store.ErrBadJoinCode) {
				log.Error("join code refused; make a new one under Cluster and restart this container with it", "err", err)
				return
			}
			log.Warn("joining failed; retrying in 15s", "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(15 * time.Second):
			}
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if cl.LocalStatus().LeaderID == "" {
			http.Error(w, "no cluster leader\n", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ready\n"))
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		ls := cl.LocalStatus()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		leader := "none (changes paused)"
		if ls.LeaderID != "" {
			leader = st.State().Cluster.NodeName(ls.LeaderID)
		}
		fmt.Fprintf(w, "DNServ witness %q\nIn a cluster: %v\nLeader: %s\n\nThis container only votes in the cluster. Manage it from a DNServ node's dashboard under Cluster.\n", cl.Name(), cl.Joined(), leader)
	})
	httpSrv := &http.Server{Addr: base.HTTP.Listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute}
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server failed", "err", err)
			stop()
		}
	}()
	<-ctx.Done()
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return httpSrv.Shutdown(sctx)
}

// applySettings moves the running node from cfg to next and returns what
// is now in force.
func applySettings(ctx context.Context, cfg, next config.Config, srv *server.Server, engine *filter.Engine, up *atomic.Pointer[resolverSet], log *slog.Logger) config.Config {
	var newSet *resolverSet
	if !reflect.DeepEqual(cfg.Upstream, next.Upstream) {
		old := up.Load()
		set, err := buildResolver(ctx, next, log, old.unbound)
		if err != nil {
			log.Error("upstream change failed; keeping the current upstream", "err", err)
			next.Upstream = cfg.Upstream
		} else {
			newSet = set
		}
	}
	var r server.Resolver
	if newSet != nil {
		r = newSet.resolver
	}
	if err := srv.Apply(r, next.DNS.AllowedNets, next.Filtering, newSet != nil); err != nil {
		log.Error("settings change failed", "err", err)
		if newSet != nil {
			newSet.close(up.Load().unbound)
		}
		return cfg
	}
	if newSet != nil {
		old := up.Swap(newSet)
		old.close(newSet.unbound)
		log.Info("upstream changed", "mode", next.Upstream.Mode)
	}
	if loc, err := next.Location(); err == nil {
		srv.SetTimeZone(loc)
	}
	if !reflect.DeepEqual(cfg.DNS.Records, next.DNS.Records) {
		srv.SetRecords(server.NewRecords(next.DNS.Records))
		log.Info("local records changed", "records", len(next.DNS.Records))
	}
	if !reflect.DeepEqual(cfg.DNS.ForwardZones, next.DNS.ForwardZones) || !slices.Equal(cfg.Upstream.Bootstrap, next.Upstream.Bootstrap) {
		if err := setForwardZones(srv, next, log); err != nil {
			log.Error("forwarded domains change failed", "err", err)
		}
	}
	if cfg.DNS.LocalDNS != next.DNS.LocalDNS {
		if err := setLocalDNS(srv, next, log); err != nil {
			log.Error("local dns change failed", "err", err)
		}
	}
	engine.SetConfig(next.Filtering)
	f, n := cfg.Filtering, next.Filtering
	if !slices.Equal(f.Rules, n.Rules) || !reflect.DeepEqual(f.Lists, n.Lists) ||
		!reflect.DeepEqual(f.Allowlists, n.Allowlists) || f.BlockBypass != n.BlockBypass ||
		!slices.Equal(f.BlockedServices, n.BlockedServices) {
		if err := engine.Rebuild(ctx, false); err != nil {
			log.Error("filter rebuild failed", "err", err)
		}
	}
	return next
}

// groupLists are the lists (by URL) device groups choose for themselves.
func groupLists(st *store.State) []string {
	var out []string
	for _, g := range st.Groups {
		if g := g.Shared(); g.ListMode == "choose" {
			out = append(out, g.Lists...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// recoverAccount is the locked-out-admin escape hatch. It needs shell
// access to the data volume, which already implies full control. Changes
// must go through the cluster, so they are queued in the data volume and
// applied when the node next starts and has a leader.
func recoverAccount(dataDir, username string, newPassword bool) error {
	st, err := store.Open(dataDir)
	if err != nil {
		return err
	}
	u := st.State().UserByName(username)
	if u == nil {
		return fmt.Errorf("no user %q", username)
	}
	cmds := []store.Command{store.NewCommand(store.OpMFAReset, "console", store.IDOnly{ID: u.ID})}
	var pw string
	if newPassword {
		pw = auth.RandomID(12)
		hash, err := auth.HashPassword(pw)
		if err != nil {
			return err
		}
		cmds = append(cmds, store.NewCommand(store.OpUserPassword, "console", store.UserPassword{ID: u.ID, PasswordHash: hash}))
	}
	if err := queueConsoleCommands(dataDir, cmds); err != nil {
		return err
	}
	fmt.Printf("two-factor sign-in will be cleared for %q when the node starts; set it up again at the next sign-in\n", username)
	if pw != "" {
		fmt.Printf("temporary password (works once the node has started): %s\n", pw)
	}
	fmt.Println("in a cluster, the node needs to reach the leader for this to apply")
	sessions, err := auth.OpenSessions(dataDir)
	if err == nil {
		sessions.RevokeUser(u.ID, "")
		_ = sessions.Save()
	}
	return nil
}

func consolePath(dataDir string) string { return filepath.Join(dataDir, "console-commands.json") }

func queueConsoleCommands(dataDir string, cmds []store.Command) error {
	var all []store.Command
	if b, err := os.ReadFile(consolePath(dataDir)); err == nil {
		_ = json.Unmarshal(b, &all)
	}
	all = append(all, cmds...)
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return os.WriteFile(consolePath(dataDir), b, 0o600)
}

// applyConsoleCommands applies commands queued by -reset-mfa once the
// cluster can take changes.
func applyConsoleCommands(cl *cluster.Cluster, st *store.Store, dataDir string, log *slog.Logger) {
	b, err := os.ReadFile(consolePath(dataDir))
	if err != nil {
		return
	}
	var cmds []store.Command
	if err := json.Unmarshal(b, &cmds); err != nil {
		log.Error("unreadable console commands; removing", "err", err)
		os.Remove(consolePath(dataDir))
		return
	}
	for len(cmds) > 0 {
		if _, err := st.Apply(cmds[0]); err != nil && errors.Is(err, store.ErrUnavailable) {
			time.Sleep(5 * time.Second)
			continue
		} else if err != nil {
			log.Error("console command failed", "op", cmds[0].Op, "err", err)
		} else {
			log.Warn("applied console command", "op", cmds[0].Op)
		}
		cmds = cmds[1:]
	}
	os.Remove(consolePath(dataDir))
}

// setLocalDNS points LAN names at the router, or clears it.
func setLocalDNS(srv *server.Server, cfg config.Config, log *slog.Logger) error {
	if cfg.DNS.LocalDNS == "" {
		srv.SetLocalDNS(nil)
		return nil
	}
	addr, err := config.LocalDNSAddr(cfg.DNS.LocalDNS)
	if err != nil {
		return err
	}
	g, err := upstream.NewGroup([]string{"udp://" + addr}, nil, 2*time.Second, log)
	if err != nil {
		return err
	}
	srv.SetLocalDNS(g)
	log.Info("local names go to the router", "addr", addr)
	return nil
}

// setForwardZones sends each forwarded domain to its own servers, tried
// in the order listed.
func setForwardZones(srv *server.Server, cfg config.Config, log *slog.Logger) error {
	zones, err := config.NormalizeForwardZones(cfg.DNS.ForwardZones)
	if err != nil {
		srv.SetForwardZones(nil)
		return err
	}
	m := make(map[string]server.Resolver, len(zones))
	for _, z := range zones {
		g, err := upstream.NewGroup(z.Servers, cfg.Upstream.Bootstrap, cfg.Upstream.Timeout, log)
		if err != nil {
			log.Error("forwarded domain skipped", "domain", z.Domain, "err", err)
			continue
		}
		g.SetStrategy(upstream.InOrder)
		m[z.Domain] = g
	}
	srv.SetForwardZones(server.NewZones(m))
	if len(m) > 0 {
		log.Info("forwarded domains", "domains", len(m))
	}
	return nil
}

// followNodeAddrs moves local names made for a cluster node (Record.Node)
// to the node's new address when it changes. Only the leader does it, so
// the change is made once.
func followNodeAddrs(old, new map[string]*store.Node, cl *cluster.Cluster, st *store.Store, adm *api.API, log *slog.Logger) {
	if cl.LocalStatus().State != "Leader" {
		return
	}
	host := func(n *store.Node) string {
		if n == nil {
			return ""
		}
		h, _, err := net.SplitHostPort(n.Addr)
		if err != nil {
			return ""
		}
		if ip, err := netip.ParseAddr(h); err != nil || ip.IsLoopback() || ip.IsUnspecified() {
			return "" // only follow real addresses
		}
		return h
	}
	recs := append([]config.Record(nil), adm.Effective().DNS.Records...)
	changed := false
	for id, n := range new {
		from, to := host(old[id]), host(n)
		if from == "" || to == "" || from == to {
			continue
		}
		if config.FollowNode(recs, id, from, to) {
			changed = true
			log.Info("local names follow their server", "node", n.Name, "from", from, "to", to)
		}
	}
	if !changed {
		return
	}
	if _, err := st.Apply(store.NewCommand(store.OpSettingsUpdate, "system", store.Settings{Records: &recs})); err != nil {
		log.Warn("updating local names for a moved server", "err", err)
	}
}

// httpsNames are the names a self-signed dashboard certificate is made
// for: this machine's, the cluster address, and DNSERV_HTTPS_NAMES.
func httpsNames(cfg *config.Config) []string {
	extra := splitList(os.Getenv("DNSERV_HTTPS_NAMES"))
	if h, _, err := net.SplitHostPort(cfg.Cluster.Advertise); err == nil && h != "" {
		extra = append(extra, h)
	}
	return certs.LocalNames(extra...)
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		out = append(out, f)
	}
	return out
}

func httpHandler(srv *server.Server, c *cache.Cache, engine *filter.Engine, ups *atomic.Pointer[resolverSet], ready *atomic.Bool, apiHandler http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/", apiHandler)
	mux.Handle("/", web.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		up := ups.Load()
		if !ready.Load() {
			http.Error(w, "filter lists loading\n", http.StatusServiceUnavailable)
			return
		}
		if up.unbound != nil && !up.unbound.ub.Ready() {
			http.Error(w, "unbound not ready\n", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ready\n"))
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		up := ups.Load()
		srv.Metrics.WritePrometheus(w)
		if c != nil {
			st := c.Stats()
			fmt.Fprintf(w, "# TYPE dnserv_cache_entries gauge\ndnserv_cache_entries %d\n", st.Entries)
			fmt.Fprintf(w, "# TYPE dnserv_cache_prefetches_total counter\ndnserv_cache_prefetches_total %d\n", st.Prefetches)
		}
		fmt.Fprintf(w, "# TYPE dnserv_filter_rules gauge\ndnserv_filter_rules %d\n", engine.Rules())
		fmt.Fprintln(w, "# TYPE dnserv_upstream_latency_ms gauge")
		for _, g := range up.groups {
			for _, s := range g.Stats() {
				fmt.Fprintf(w, "dnserv_upstream_latency_ms{server=%q} %g\n", metricsServer(s.Server), s.LatencyMS)
			}
		}
		if up.unbound != nil {
			fmt.Fprintf(w, "# TYPE dnserv_unbound_up gauge\ndnserv_unbound_up %d\n", b2i(up.unbound.ub.Ready()))
			fmt.Fprintf(w, "# TYPE dnserv_unbound_restarts_total counter\ndnserv_unbound_restarts_total %d\n", up.unbound.ub.Restarts())
		}
		if up.tunnel != nil {
			ok, _ := up.tunnel.Up()
			fmt.Fprintf(w, "# TYPE dnserv_tunnel_up gauge\ndnserv_tunnel_up %d\n", b2i(ok))
		}
	})
	return mux
}

// metricsServer names an upstream for /metrics, which needs no sign-in:
// scheme and host only, so a DoH path that holds a NextDNS or ControlD
// profile ID (or a user:password) isn't shown.
func metricsServer(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		if strings.Contains(s, "://") {
			return "upstream"
		}
		if i := strings.IndexAny(s, "/?#@"); i >= 0 {
			return s[:i]
		}
		return s
	}
	return u.Scheme + "://" + u.Host
}

// probe checks a running node's health endpoint. Distroless images have no
// shell or curl, so the binary checks itself.
func probe(addr string) error {
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: HTTP %d", resp.StatusCode)
	}
	return nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// upstreamObserver, once history is open, is given every upstream group
// built, so upstream timings reach the history.
var upstreamObserver atomic.Pointer[upstream.Observer]

func observe(g *upstream.Group) {
	if o := upstreamObserver.Load(); o != nil {
		g.SetObserver(*o)
	}
}

// resolverSet is the upstream path for the configured mode plus the parts
// health and metrics report on.
type resolverSet struct {
	mode     string
	resolver server.Resolver
	groups   []*upstream.Group
	unbound  *unboundProc // shared between sets while the mode needs it
	tunnel   *recursive.Tunnel
	cancel   context.CancelFunc // stops this set's background checks
}

// unboundProc is a running bundled Unbound.
type unboundProc struct {
	ub *recursive.Unbound
	// kind is "recursive" (to the root servers, for recursive and tunnel
	// modes) or "validate" (forward mode with DNSSEC checks, sending
	// queries to bridge).
	kind   string
	bridge *recursive.Bridge
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func (p *unboundProc) stop() {
	p.once.Do(func() {
		p.cancel()
		<-p.done
		if p.bridge != nil {
			p.bridge.Stop()
		}
	})
}

// close stops the set's background work, and its Unbound unless keep is
// the same process (it moved to the next set).
func (r *resolverSet) close(keep *unboundProc) {
	r.cancel()
	if r.unbound != nil && r.unbound != keep {
		r.unbound.stop()
	}
}

// syncBlockPage serves the block page while block_mode is "page".
func syncBlockPage(p *blockpage.Page, cfg config.Config, log *slog.Logger) {
	p.SetNote(cfg.Filtering.BlockPage.Note)
	if cfg.Filtering.BlockMode != "page" || cfg.HTTP.BlockPageListen == "" {
		p.Stop()
		return
	}
	if err := p.Start(cfg.HTTP.BlockPageListen); err != nil {
		log.Error("block page: can't listen; blocked sites will fail to open instead", "addr", cfg.HTTP.BlockPageListen, "err", err)
	}
}

// buildResolver builds the upstream path for cfg. A running Unbound is
// reused when the new mode needs the same kind, since its config doesn't
// depend on the upstream servers (a validating one just gets its bridge
// pointed at the new servers).
func buildResolver(ctx context.Context, cfg config.Config, log *slog.Logger, reuse *unboundProc) (*resolverSet, error) {
	u := cfg.Upstream
	sctx, cancel := context.WithCancel(ctx)
	set := &resolverSet{mode: u.Mode, cancel: cancel}
	fail := func(err error) (*resolverSet, error) {
		set.close(reuse)
		return nil, err
	}
	forward := func() (*upstream.Group, error) {
		g, err := upstream.NewGroup(u.Servers, u.Bootstrap, u.Timeout, log)
		if err == nil {
			g.SetStrategy(upstream.Strategy(u.Strategy))
			observe(g)
			set.groups = append(set.groups, g)
		}
		return g, err
	}
	// startUnbound runs the bundled Unbound, or reuses the running one
	// when it is the same kind.
	startUnbound := func(kind string, opts recursive.Options, bridge *recursive.Bridge) error {
		if reuse != nil && reuse.kind == kind {
			set.unbound = reuse
			return nil
		}
		r := u.Recursive
		opts.Binary, opts.Threads, opts.CacheMB, opts.ServeExpired = r.Binary, r.Threads, r.CacheMB, cfg.Cache.ServeStale
		ub := recursive.New(opts, log.With("component", "unbound", "kind", kind))
		confPath, err := ub.Prepare()
		if err != nil {
			return err
		}
		uctx, ucancel := context.WithCancel(ctx)
		p := &unboundProc{ub: ub, kind: kind, bridge: bridge, cancel: ucancel, done: make(chan struct{})}
		set.unbound = p
		go func() {
			defer close(p.done)
			ub.Run(uctx, confPath)
		}()
		wctx, wcancel := context.WithTimeout(ctx, 15*time.Second)
		err = ub.WaitReady(wctx)
		wcancel()
		if err != nil {
			log.Error("unbound is not answering yet; DNS will SERVFAIL until it is", "err", err)
		}
		return nil
	}
	if u.Mode == "forward" {
		g, err := forward()
		if err != nil {
			return fail(err)
		}
		if !u.DNSSEC {
			set.resolver = g
			return set, nil
		}
		// DNSSEC checks: the upstream servers' answers go through a
		// validating Unbound. Its ports sit next to the recursive one's,
		// so switching modes can run both for a moment.
		if reuse != nil && reuse.kind == "validate" {
			reuse.bridge.SetTarget(g)
			set.unbound = reuse
		} else {
			br := recursive.NewBridge(g, u.Timeout, log.With("component", "dnssec-bridge"))
			if err := br.Start(u.Recursive.Port + 2); err != nil {
				return fail(fmt.Errorf("dnssec bridge: %w", err))
			}
			opts := recursive.Options{Dir: filepath.Join(cfg.DataDir, "unbound-validate"), Port: u.Recursive.Port + 1, ForwardTo: br.Addr()}
			if err := startUnbound("validate", opts, br); err != nil {
				br.Stop()
				return fail(err)
			}
		}
		local, err := upstream.NewGroup([]string{"udp://" + set.unbound.ub.Addr()}, nil, u.Timeout, log)
		if err != nil {
			return fail(err)
		}
		local.SetLabel("DNSSEC check (Unbound)")
		set.resolver = local
		return set, nil
	}

	// recursive and tunnel: run the bundled Unbound.
	if err := startUnbound("recursive", recursive.Options{Dir: filepath.Join(cfg.DataDir, "unbound"), Port: u.Recursive.Port}, nil); err != nil {
		return fail(err)
	}
	local, err := upstream.NewGroup([]string{"udp://" + set.unbound.ub.Addr()}, nil, u.Timeout, log)
	if err != nil {
		return fail(err)
	}
	observe(local)
	local.SetLabel("Recursive (Unbound)")
	set.groups = append(set.groups, local)
	if u.Mode == "recursive" {
		set.resolver = local
		return set, nil
	}

	expected, err := recursive.ParsePrefixes(u.Tunnel.ExpectedEgress)
	if err != nil {
		return fail(err)
	}
	t := &recursive.Tunnel{Primary: local, Interface: u.Tunnel.Interface, Expected: expected, Log: log.With("component", "tunnel")}
	if u.Tunnel.OnDown == "forward" {
		g, err := forward()
		if err != nil {
			return fail(err)
		}
		t.Fallback = g
	}
	t.Check(sctx)
	go t.Run(sctx, u.Tunnel.CheckInterval)
	set.tunnel = t
	set.resolver = t
	return set, nil
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// Peer RPCs for keeping blocklists the same on every node.
const (
	peerListVersions = "lists.versions" // the leader's list versions, by URL
	peerListsChanged = "lists.changed"  // the leader has new list contents
	peerListsUpdate  = "lists.update"   // download lists now (sent to the leader)
	peerCacheClear   = "cache.clear"    // empty the answer cache
	peerCacheFill    = "cache.fill"     // how full the answer cache is
	peerHistoryClear = "history.clear"  // delete performance stats or all query history
	peerHTTPSStatus  = "https.status"   // this node's dashboard HTTPS status
)

// syncLists makes every node in a cluster filter with exactly the same
// list contents: the leader downloads lists, and the others copy its copy
// of each one (by SHA-256) over the cluster link instead of downloading
// their own, which could differ. A node that can't reach the leader
// downloads lists itself, so filtering never depends on the cluster.
func syncLists(ctx context.Context, cl *cluster.Cluster, engine *filter.Engine, log *slog.Logger) {
	cl.ServeFiles(engine.FileBySHA)
	cl.Handle(peerListVersions, func(context.Context, json.RawMessage) (any, error) { return engine.Versions(), nil })
	var pending atomic.Bool
	cl.Handle(peerListsChanged, func(context.Context, json.RawMessage) (any, error) {
		if pending.CompareAndSwap(false, true) {
			go func() {
				defer pending.Store(false)
				if err := engine.Rebuild(ctx, false); err != nil {
					log.Warn("filter rebuild failed", "err", err)
				}
			}()
		}
		return nil, nil
	})
	engine.SetPeer(listPeer{cl})
	engine.SetOnRebuild(func(changed bool) {
		if !changed || cl.LocalStatus().LeaderID != cl.ID() {
			return
		}
		nctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		for _, r := range cl.AskPeers(nctx, peerListsChanged, nil) {
			if r.Err != nil {
				log.Debug("couldn't tell a node about new lists; it catches up on its next refresh", "node", r.Name, "err", r.Err)
			}
		}
	})
}

// listPeer gets list versions and contents from the cluster leader.
type listPeer struct{ cl *cluster.Cluster }

func (p listPeer) Versions(ctx context.Context) (map[string]string, error) {
	raw, err := p.cl.AskLeader(ctx, peerListVersions, nil)
	if err != nil {
		return nil, err
	}
	var v map[string]string
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return v, nil
}

func (p listPeer) Fetch(ctx context.Context, sha string, w io.Writer) error {
	return p.cl.FetchFromLeader(ctx, sha, w)
}

// setPause passes the pause on filtering in force on this node (its own,
// or the one for every node) to the DNS server.
func setPause(srv *server.Server, st *store.State, self string) {
	p, ok := st.PauseFor(self, time.Now())
	srv.SetPause(ok, p.Until, p.Schedules)
}
