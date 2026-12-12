// Package diagnose runs named checks over a window of snapshots. Checks are pure
// functions, so they behave the same live, in replay and on a pcap.
package diagnose

import (
	"fmt"
	"sort"

	"github.com/justinmaks/eriw/internal/model"
)

type Status int

const (
	Skip Status = iota // could not run; Summary says why
	OK
	Info
	Warn
	Crit
)

func (s Status) String() string {
	return [...]string{"skipped", "ok", "info", "warning", "critical"}[s]
}

type Result struct {
	ID, Name string
	Status   Status
	Summary  string
	Evidence []string
	Why      string   // what this means for the person reading it
	Next     []string // what to do; commands start with "$ "
}

// Window is what a check sees: the current snapshot and up to a minute before it.
type Window struct {
	Cur  *model.Snapshot
	Past []*model.Snapshot // oldest first, includes Cur
}

type check struct {
	id, name string
	run      func(Window) Result
}

// avg is the time-weighted mean of a per-second value over the window.
func (w Window) avg(f func(*model.Snapshot) float64) float64 {
	var sum, secs float64
	for _, s := range w.Past {
		sum += f(s) * s.Elapsed
		secs += s.Elapsed
	}
	if secs == 0 {
		return 0
	}
	return sum / secs
}

// count is how many events happened in the window, by workload. The machine's
// own namespace has the name "".
func (w Window) count(name string) map[string]float64 {
	n := map[string]float64{}
	for _, s := range w.Past {
		n[""] += s.Kernel.Rates[name] * s.Elapsed
		for i := range s.Workloads {
			if r := s.Workloads[i].Rates[name]; r > 0 {
				n[s.Workloads[i].Name] += r * s.Elapsed
			}
		}
	}
	return n
}

// total is how many events happened in the window, in all namespaces.
func (w Window) total(name string) (t float64) {
	for _, n := range w.count(name) {
		t += n
	}
	return
}

// blame lists the workloads where events happened, most first.
func (w Window) blame(what string, counts ...map[string]float64) []string {
	by := map[string]int{}
	for _, c := range counts {
		for k, n := range c {
			if k != "" && n >= 1 {
				by[k] = max(by[k], int(n))
			}
		}
	}
	return top(by, 5, "%5d "+what+" in %s")
}

// worst finds the namespace with the highest share of bad events, counting only
// those with at least ten, as a few on an idle one are a large share of nothing.
// Adding namespaces up would let busy healthy ones hide a small broken one.
func (w Window) worst(bads map[string]float64, all ...string) (who string, b, a float64) {
	n, found := map[string]float64{}, false
	for _, name := range all {
		for k, v := range w.count(name) {
			n[k] += v
		}
	}
	b, a = bads[""], n[""]
	found = b >= 10
	for k, v := range bads {
		if k != "" && v >= 10 && (!found || pct(v, n[k]) > pct(b, a)) {
			who, b, a, found = k, v, n[k], true
		}
	}
	return
}

// resent counts retransmissions, leaving out repeated SYNs. Those mean that
// nobody answers, which is another check's subject, and as the kernel does not
// count them as sent they would give shares far above 100%.
func (w Window) resent() map[string]float64 {
	n := w.count("TcpRetransSegs")
	for k, v := range w.count("TcpExtTCPSynRetrans") {
		n[k] = max(0, n[k]-v)
	}
	return n
}

// peer names the other end. A client's port is different every time, so it
// would only split one peer into many.
func (w Window) peer(c *model.Conn) string {
	s := c.Remote.Addr().String()
	if n := w.Cur.Capture.Names[s]; n != "" {
		s = n + " (" + s + ")"
	}
	if !c.Inbound {
		s += fmt.Sprintf(" port %d", c.Remote.Port())
	}
	return s
}

func in(who string) string {
	if who == "" {
		return ""
	}
	return " in " + who
}

func (w Window) secs() (t float64) {
	for _, s := range w.Past {
		t += s.Elapsed
	}
	return
}

func (w Window) has(name string) bool { _, ok := w.Cur.Kernel.Counters[name]; return ok }

func (w Window) live() bool { return w.Cur.Host.Source != "pcap" }

// Run evaluates every check, worst first.
func Run(past []*model.Snapshot) []Result {
	if len(past) == 0 {
		return nil
	}
	w := Window{Cur: past[len(past)-1], Past: past}
	out := make([]Result, 0, len(checks))
	for _, c := range checks {
		r := c.run(w)
		r.ID, r.Name = c.id, c.name
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Status > out[j].Status })
	return out
}

func ok(summary string) Result   { return Result{Status: OK, Summary: summary} }
func skip(summary string) Result { return Result{Status: Skip, Summary: summary} }
