package analytics

import (
	"bytes"
	"context"
	"os"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"time"
)

// Host load is sampled once a minute by the history writer, never on the
// answer path, so a slow spell can be checked against how busy the
// machine and DNServ itself were.

var hostSchema = `
CREATE TABLE IF NOT EXISTS host (
	t    INTEGER PRIMARY KEY, -- unix seconds
	cpu  REAL    NOT NULL,    -- the machine's busy share of all CPUs, 0-1; -1 unknown
	proc REAL    NOT NULL,    -- DNServ's busy share of all CPUs, 0-1
	load REAL    NOT NULL,    -- 1-minute load average; -1 unknown
	cpus INTEGER NOT NULL,
	heap REAL    NOT NULL,    -- DNServ's memory in use, MB
	gc   REAL    NOT NULL     -- milliseconds paused for garbage collection in the minute
) WITHOUT ROWID;
`

// hostEvery is how often host load is sampled.
const hostEvery = time.Minute

// hostSampler keeps the counters from the last sample (writer only).
type hostSampler struct {
	at              time.Time
	busy, total     uint64  // /proc/stat jiffies
	procCPU, gcCPU  float64 // runtime CPU seconds
	haveProc, ready bool
}

var hostMetrics = []string{"/cpu/classes/total:cpu-seconds", "/cpu/classes/idle:cpu-seconds", "/cpu/classes/gc/pause:cpu-seconds", "/memory/classes/heap/objects:bytes"}

func readRuntime() (cpu, gcPause, heap float64) {
	s := make([]metrics.Sample, len(hostMetrics))
	for i, n := range hostMetrics {
		s[i].Name = n
	}
	metrics.Read(s)
	f := func(i int) float64 {
		switch s[i].Value.Kind() {
		case metrics.KindFloat64:
			return s[i].Value.Float64()
		case metrics.KindUint64:
			return float64(s[i].Value.Uint64())
		}
		return 0
	}
	return f(0) - f(1), f(2), f(3)
}

// readProcStat returns the machine's busy and total CPU time, from the
// first line of /proc/stat (Linux only).
func readProcStat() (busy, total uint64, ok bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	line, _, _ := bytes.Cut(b, []byte("\n"))
	f := strings.Fields(string(line))
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, false
	}
	for i, x := range f[1:] {
		n, err := strconv.ParseUint(x, 10, 64)
		if err != nil {
			return 0, 0, false
		}
		total += n
		if i != 3 && i != 4 { // idle, iowait
			busy += n
		}
	}
	return busy, total, true
}

func readLoad() float64 {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return -1
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return -1
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return -1
	}
	return v
}

// sampleHost records one sample (from the second call on).
func (s *Store) sampleHost(h *hostSampler, now time.Time) {
	cpu, gcCPU, heap := readRuntime()
	busy, total, ok := readProcStat()
	defer func() {
		h.at, h.procCPU, h.gcCPU, h.busy, h.total, h.haveProc, h.ready = now, cpu, gcCPU, busy, total, ok, true
	}()
	if !h.ready || s.perfDays() == 0 {
		return
	}
	secs := now.Sub(h.at).Seconds()
	if secs <= 0 {
		return
	}
	n := runtime.NumCPU()
	hostCPU := -1.0
	if ok && h.haveProc && total > h.total {
		hostCPU = float64(busy-h.busy) / float64(total-h.total)
	}
	proc := max(0, (cpu-h.procCPU)/secs/float64(n))
	gc := max(0, (gcCPU-h.gcCPU)/float64(runtime.GOMAXPROCS(0))*1000)
	if _, err := s.db.Exec(`INSERT OR REPLACE INTO host (t, cpu, proc, load, cpus, heap, gc) VALUES (?,?,?,?,?,?,?)`,
		now.Unix(), hostCPU, min(proc, 1), readLoad(), n, heap/(1<<20), gc); err != nil {
		s.log.Debug("host sample failed", "err", err)
	}
}

// HostStat sums host samples over a period.
type HostStat struct {
	Samples int64   `json:"samples"`
	CPU     float64 `json:"cpu"`     // average; -1 unknown
	CPUMax  float64 `json:"cpu_max"` // -1 unknown
	Proc    float64 `json:"proc"`    // average
	ProcMax float64 `json:"proc_max"`
	Load    float64 `json:"load"` // average; -1 unknown
	Cpus    int64   `json:"cpus"`
	Heap    float64 `json:"heap"`   // largest, MB
	GC      float64 `json:"gc"`     // milliseconds per minute, average
	GCMax   float64 `json:"gc_max"` // the worst minute
}

func (s *Store) hostStat(ctx context.Context, from, to int64) (HostStat, error) {
	var h HostStat
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*),
		COALESCE(AVG(CASE WHEN cpu >= 0 THEN cpu END), -1), COALESCE(MAX(cpu), -1),
		COALESCE(AVG(proc), 0), COALESCE(MAX(proc), 0),
		COALESCE(AVG(CASE WHEN load >= 0 THEN load END), -1), COALESCE(MAX(cpus), 0),
		COALESCE(MAX(heap), 0), COALESCE(AVG(gc), 0), COALESCE(MAX(gc), 0)
		FROM host WHERE t >= ? AND t < ?`, from, to).Scan(&h.Samples, &h.CPU, &h.CPUMax, &h.Proc, &h.ProcMax, &h.Load, &h.Cpus, &h.Heap, &h.GC, &h.GCMax)
	return h, err
}
