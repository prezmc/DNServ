package analytics

import (
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
)

// Finding is one thing checked when looking for why lookups were slow.
type Finding struct {
	// Kind is upstream, network, host, volume or node.
	Kind string `json:"kind"`
	// Level is likely, possible, fine or unknown.
	Level  string `json:"level"`
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
}

var levelOrder = map[string]int{"likely": 0, "possible": 1, "fine": 2, "unknown": 3}

func avgMs(n int64, ms float64) float64 {
	if n == 0 {
		return 0
	}
	return ms / float64(n)
}

// UpLabel names an upstream server the way people know it.
func UpLabel(server string) string {
	if server == "udp://127.0.0.1:5335" {
		return "Unbound (built in)"
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" {
		return server
	}
	switch u.Scheme {
	case "https":
		return u.Hostname() + " (HTTPS)"
	case "tls":
		return u.Hostname() + " (TLS)"
	case "quic":
		return u.Hostname() + " (QUIC)"
	}
	return u.Host + " (plain DNS)"
}

// provider is the host an upstream server runs on, so the HTTPS and TLS
// addresses of one service count as one provider.
func provider(server string) string {
	u, err := url.Parse(server)
	if err != nil || u.Host == "" {
		return server
	}
	h := u.Hostname()
	if parts := strings.Split(h, "."); len(parts) > 2 && !strings.ContainsAny(h, ":") && !net4(h) {
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return h
}

func net4(h string) bool {
	for _, c := range h {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

func slowerThan(now, usual float64, times, plus float64) bool {
	return usual > 0 && now >= math.Max(times*usual, usual+plus)
}

func listAnd(xs []string) string {
	switch len(xs) {
	case 0:
		return ""
	case 1:
		return xs[0]
	}
	return strings.Join(xs[:len(xs)-1], ", ") + " and " + xs[len(xs)-1]
}

// Diagnose weighs each node's figures for a slow spell and says what
// most likely made lookups slow. node and server narrow it to the node
// and upstream server a warning was about.
func Diagnose(causes []SlowCause, node, server string) []Finding {
	var out []Finding
	add := func(kind, level, title, detail string) {
		out = append(out, Finding{Kind: kind, Level: level, Title: title, Detail: detail})
	}
	slices.SortFunc(causes, func(a, b SlowCause) int { return strings.Compare(a.Node, b.Node) })
	multi := len(causes) > 1
	var focus, others []SlowCause
	for _, c := range causes {
		if node == "" || c.Node == node {
			focus = append(focus, c)
		} else {
			others = append(others, c)
		}
	}
	on := func(c SlowCause) string {
		if multi {
			return " on " + c.Node
		}
		return ""
	}
	if len(focus) == 0 {
		return []Finding{{Kind: "node", Level: "unknown", Title: "That server didn't answer, so there is nothing to compare."}}
	}
	cachedSlow := false
	for _, c := range focus {
		if c.UsualSecs == 0 {
			add("host", "unknown", "Not enough history"+on(c)+" to say what is usual.", "")
			continue
		}
		// Upstream servers.
		var slowUps, fineUps, failing []string
		provs := map[string]bool{}
		asked := 0
		for _, u := range c.Upstreams {
			if u.Now.Tries == 0 && u.Now.N == 0 {
				continue
			}
			asked++
			now, usual := avgMs(u.Now.N, u.Now.Ms), avgMs(u.Usual.N, u.Usual.Ms)
			label := UpLabel(u.Server)
			if u.Now.N >= 5 && slowerThan(now, usual, 2, 20) {
				slowUps = append(slowUps, fmt.Sprintf("%s %s (usually %s)", label, fmtMs(now), fmtMs(usual)))
				provs[provider(u.Server)] = true
			} else if u.Now.N > 0 {
				fineUps = append(fineUps, fmt.Sprintf("%s %s", label, fmtMs(now)))
			}
			if f := u.Now.Errors + u.Now.Timeouts; f >= 3 && ratio(f, u.Now.Tries) >= 0.05 {
				failing = append(failing, fmt.Sprintf("%s: %s and %s in %s", label, plural(u.Now.Timeouts, "timeout"), plural(u.Now.Errors, "error"), plural(u.Now.Tries, "try")))
			}
		}
		switch {
		case len(slowUps) > 0 && len(slowUps) == asked && len(provs) > 1:
			add("network", "likely", "Every upstream server was slow"+on(c)+", from different providers",
				listAnd(slowUps)+". When unrelated providers slow down together, the cause is usually this server's internet connection or local network, not the providers.")
		case len(slowUps) > 0 && len(slowUps) == asked:
			p := ""
			for k := range provs {
				p = k
			}
			t := "The upstream server was slow" + on(c)
			if asked > 1 {
				t = "Every way of reaching " + p + " was slow" + on(c)
			}
			add("upstream", "likely", t, listAnd(slowUps)+". That points at "+p+" itself or the route to it. With a second provider in the upstream list, DNServ can answer from whichever is faster.")
		case len(slowUps) > 0:
			add("upstream", "likely", "Some upstream servers were slow"+on(c), listAnd(slowUps)+". Others were normal: "+listAnd(fineUps)+".")
		case asked > 0:
			add("upstream", "fine", "Upstream servers answered at their usual speed"+on(c), listAnd(fineUps)+".")
		}
		if len(failing) > 0 {
			add("upstream", "likely", "Upstream servers failed or timed out"+on(c),
				strings.Join(failing, "; ")+". Each timeout makes the lookup wait before DNServ tries another server.")
		}
		// DNServ's own speed, from answers it had in the cache.
		now, usual := avgMs(c.Cached.N, c.Cached.Ms), avgMs(c.UsualCached.N, c.UsualCached.Ms)
		if c.Cached.N >= 20 && slowerThan(now, usual, 3, 1) {
			cachedSlow = true
			add("host", "likely", "DNServ was slow even answering from its cache"+on(c),
				fmt.Sprintf("Cached answers took %s on average (usually %s). That happens when the machine is overloaded, so lookups were slowed by the machine, not only by upstream.", fmtMs(now), fmtMs(usual)))
		} else if c.Cached.N > 0 {
			add("host", "fine", "DNServ itself kept up"+on(c),
				fmt.Sprintf("Answers from the cache took %s on average (usually %s).", fmtMs(now), fmtMs(usual)))
		}
		// The machine.
		h, uh := c.Host, c.UsualHost
		switch {
		case h.Samples == 0:
			add("host", "unknown", "No machine load recorded"+on(c)+" for this period", "DNServ records CPU and memory once a minute from this version on.")
		default:
			usualCPU := ""
			if uh.Samples > 0 && uh.CPU >= 0 {
				usualCPU = " (usually " + pct(uh.CPU) + ")"
			}
			var busy []string
			if h.CPU >= 0 && (h.CPU >= math.Max(0.75, uh.CPU+0.3) || h.CPUMax >= 0.95) {
				busy = append(busy, fmt.Sprintf("CPU averaged %s, peaking at %s%s", pct(h.CPU), pct(h.CPUMax), usualCPU))
			}
			if h.Load >= 0 && h.Cpus > 0 && h.Load/float64(h.Cpus) >= 1.5 {
				busy = append(busy, fmt.Sprintf("load averaged %.1f on %d CPUs", h.Load, h.Cpus))
			}
			if h.GCMax >= 200 {
				busy = append(busy, fmt.Sprintf("DNServ paused up to %s a minute for memory clean-up", fmtMs(h.GCMax)))
			}
			share := ""
			if h.ProcMax > 0 {
				share = fmt.Sprintf(" DNServ itself used %s of the CPU on average.", pct(h.Proc))
			}
			if len(busy) > 0 {
				level := "possible"
				if cachedSlow {
					level = "likely"
				}
				add("host", level, "The machine was busy"+on(c), strings.Join(busy, "; ")+"."+share+" Something else on the machine may have been using it.")
			} else {
				cpu := "CPU unknown"
				if h.CPU >= 0 {
					cpu = fmt.Sprintf("CPU averaged %s%s", pct(h.CPU), usualCPU)
				}
				add("host", "fine", "The machine wasn't busy"+on(c), cpu+"."+share)
			}
		}
		// Query volume.
		if c.Secs > 0 && c.UsualSecs > 0 {
			rate := float64(c.Queries) * 3600 / float64(c.Secs)
			usual := float64(c.UsualQueries) * 3600 / float64(c.UsualSecs)
			if rate >= 500 && usual > 0 && rate >= 3*usual {
				add("volume", "possible", "Far more queries than usual"+on(c),
					fmt.Sprintf("About %.0f an hour (usually %.0f). A device stuck retrying, or a burst of new names, means more lookups go upstream at once.", rate, usual))
			}
		}
	}
	// The other servers in the cluster.
	if node != "" && len(others) > 0 {
		var slow, fine []string
		for _, c := range others {
			now, usual := avgMs(c.Lookups.N, c.Lookups.Ms), avgMs(c.UsualLookups.N, c.UsualLookups.Ms)
			if c.Lookups.N == 0 {
				continue
			}
			if c.Lookups.N >= 5 && slowerThan(now, usual, 2, 20) {
				slow = append(slow, fmt.Sprintf("%s %s (usually %s)", c.Node, fmtMs(now), fmtMs(usual)))
			} else {
				fine = append(fine, fmt.Sprintf("%s %s (usually %s)", c.Node, fmtMs(now), fmtMs(usual)))
			}
		}
		switch {
		case len(slow) > 0:
			add("node", "likely", "Other servers were slow at the same time", "Lookups on "+listAnd(slow)+". A shared cause is likely: the upstream servers or the internet connection they share.")
		case len(fine) > 0:
			add("node", "possible", "Only "+node+" was slow", "Lookups on "+listAnd(fine)+" were normal, which points at "+node+"'s machine or its network path.")
		}
	}
	if node == "" && multi {
		var slow, fine []string
		for _, c := range causes {
			now, usual := avgMs(c.Lookups.N, c.Lookups.Ms), avgMs(c.UsualLookups.N, c.UsualLookups.Ms)
			if c.Lookups.N >= 5 && slowerThan(now, usual, 2, 20) {
				slow = append(slow, c.Node)
			} else if c.Lookups.N > 0 {
				fine = append(fine, c.Node)
			}
		}
		if len(slow) > 0 && len(fine) > 0 {
			add("node", "possible", "Only "+listAnd(slow)+" had slow lookups", listAnd(fine)+" was normal, which points at that machine or its network path.")
		} else if len(slow) > 1 {
			add("node", "possible", "Every server had slow lookups", "A shared cause is likely: the upstream servers or the internet connection.")
		}
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return levelOrder[a.Level] - levelOrder[b.Level] })
	return out
}
