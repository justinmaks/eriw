package ui

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/justinmaks/eriw/internal/diagnose"
	"github.com/justinmaks/eriw/internal/model"
)

func totals(s *model.Snapshot) (rx, tx float64) {
	for _, f := range s.Ifaces {
		if f.Uplink {
			rx += f.RxRate
			tx += f.TxRate
		}
	}
	return
}

// throughput is the mirrored chart: in above the line, out below, one scale.
func (a *App) throughput(get func(*model.Snapshot) (rx, tx float64), w, h int) []string {
	th := a.th
	const gutter = 11
	cw := w - gutter
	rx := a.series(cw*2, func(s *model.Snapshot) float64 { r, _ := get(s); return r })
	tx := a.series(cw*2, func(s *model.Snapshot) float64 { _, t := get(s); return t })
	peak := 0.0
	for i := range rx {
		peak = max(peak, rx[i], tx[i])
	}
	up := (h - 1) / 2
	down := h - 1 - up
	top, bottom := area(rx, peak, cw, up, false), area(tx, peak, cw, down, true)
	label := func(s string) string { return th.dim.on(fitRight(s, gutter-1)) + " " }
	var out []string
	for i, l := range top {
		lab := label("")
		if i == 0 {
			lab = label(a.bps(peak))
		}
		out = append(out, lab+th.rx.on(l))
	}
	crx, ctx := get(a.snap())
	mid := fmt.Sprintf("%s %s   %s %s ", th.rx.on("↓ in"), bold(th.text.on(a.bps(crx))), th.tx.on("↑ out"), bold(th.text.on(a.bps(ctx))))
	out = append(out, label("0")+mid+th.line.on(strings.Repeat("─", max(0, cw-ansi.StringWidth(mid)))))
	for i, l := range bottom {
		lab := label("")
		if i == len(bottom)-1 {
			lab = label(a.bps(peak))
		}
		out = append(out, lab+th.tx.on(l))
	}
	return out
}

func (a *App) mark(s diagnose.Status) string {
	switch s {
	case diagnose.Crit:
		return a.th.bad.on("✘")
	case diagnose.Warn:
		return a.th.warn.on("!")
	case diagnose.Info:
		return a.th.rx.on("i")
	case diagnose.OK:
		return a.th.good.on("✔")
	}
	return a.th.faint.on("–")
}

func (a *App) health(w, h int) []string {
	th := a.th
	var out []string
	count := map[diagnose.Status]int{}
	for _, f := range a.findings {
		count[f.Status]++
		if f.Status >= diagnose.Info && len(out)+2 < h {
			out = append(out, a.mark(f.Status)+" "+bold(th.text.on(f.Name)))
			for i, l := range wrap(f.Summary, w-2) {
				if i < 2 && len(out)+2 < h {
					out = append(out, "  "+th.dim.on(l))
				}
			}
		}
	}
	if len(out) == 0 {
		out = []string{bold(th.text.on("No problems found"))}
	}
	out = append(out, "")
	for _, f := range a.findings {
		if f.Status == diagnose.OK && len(out)+2 < h {
			out = append(out, a.mark(f.Status)+" "+th.dim.on(f.Name+": "+f.Summary))
		}
	}
	for len(out) < h-1 {
		out = append(out, "")
	}
	out = out[:h-1]
	return append(out, th.dim.on(fmt.Sprintf("%d ok · %d could not run · press 2", count[diagnose.OK], count[diagnose.Skip])))
}

type ranked struct {
	name   string
	rx, tx float64
	n      int
}

func (a *App) rank(key func(*model.Conn) string) []ranked {
	by := map[string]*ranked{}
	s := a.snap()
	for i := range s.Conns {
		c := &s.Conns[i]
		if c.State == "LISTEN" || c.State == "BOUND" && c.RxRate+c.TxRate == 0 || c.Remote.Addr().IsLoopback() {
			continue
		}
		k := key(c)
		if by[k] == nil {
			by[k] = &ranked{name: k}
		}
		by[k].rx += c.RxRate
		by[k].tx += c.TxRate
		by[k].n++
	}
	out := make([]ranked, 0, len(by))
	for _, r := range by {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.rx+x.tx != y.rx+y.tx {
			return x.rx+x.tx > y.rx+y.tx
		}
		if x.n != y.n {
			return x.n > y.n
		}
		return x.name < y.name
	})
	return out
}

// talkers draws ranked bars: blue for in, orange for out, on one shared scale.
func (a *App) talkers(rs []ranked, w, h int) []string {
	th := a.th
	if len(rs) == 0 {
		return []string{th.dim.on("Nothing is talking to the outside right now.")}
	}
	nameW := min(max(w*2/5, 14), 38)
	barW := max(0, w-nameW-22)
	peak := rs[0].rx + rs[0].tx
	out := []string{th.dim.on(fit("", nameW) + " " + fitRight("in", 10) + fitRight("out", 11))}
	for i, r := range rs {
		if i >= h-1 {
			break
		}
		bar := ""
		if peak > 0 && barW > 4 {
			total := (r.rx + r.tx) / peak * float64(barW-1)
			in := int(math.Round(total * r.rx / max(r.rx+r.tx, 1e-9)))
			bar = " " + th.rx.on(strings.Repeat("▆", in)) + th.tx.on(strings.Repeat("▆", max(0, int(math.Round(total))-in)))
		}
		out = append(out, th.text.on(fit(r.name, nameW))+" "+th.text.on(fitRight(a.bps(r.rx), 10))+th.text.on(fitRight(a.bps(r.tx), 11))+bar)
	}
	return out
}

func (a *App) tiles(w int) []string {
	th, s := a.th, a.snap()
	// The panel border and padding take four columns.
	sparkW := max(8, w/max(1, min(5, w/26))-4)
	retr := a.series(60, func(s *model.Snapshot) float64 { return s.Rate("TcpRetransSegs") })
	type tile struct{ name, value, note string }
	t := []tile{
		{"Connections", fmt.Sprint(s.States["ESTABLISHED"]), fmt.Sprintf("%d listening · %d closing", s.States["LISTEN"], s.States["TIME_WAIT"]+s.States["FIN_WAIT1"]+s.States["FIN_WAIT2"]+s.States["CLOSE_WAIT"])},
		{"New per second", num(s.Rate("TcpActiveOpens") + s.Rate("TcpPassiveOpens")), fmt.Sprintf("%s out · %s in", num(s.Rate("TcpActiveOpens")), num(s.Rate("TcpPassiveOpens")))},
		{"Resent per second", num(s.Rate("TcpRetransSegs")), spark(retr, sparkW)},
	}
	var rtts []float64
	for i := range s.Conns {
		if c := &s.Conns[i]; c.State == "ESTABLISHED" && c.RTT > 0 && !c.Remote.Addr().IsLoopback() {
			rtts = append(rtts, c.RTT)
		}
	}
	sort.Float64s(rtts)
	if len(rtts) > 0 {
		t = append(t, tile{"Median round trip", msText(rtts[len(rtts)/2]), "slowest " + msText(rtts[len(rtts)-1])})
	}
	if s.Kernel.ConntrackMax > 0 {
		f := float64(s.Kernel.ConntrackCount) / float64(s.Kernel.ConntrackMax)
		t = append(t, tile{"Tracked connections", fmt.Sprintf("%.0f%%", f*100), fmt.Sprintf("%s of %s", num(float64(s.Kernel.ConntrackCount)), num(float64(s.Kernel.ConntrackMax)))})
	}
	n := min(len(t), w/26)
	var blocks [][]string
	for i := range n {
		cw := w / n
		if i == n-1 {
			cw = w - cw*(n-1)
		}
		blocks = append(blocks, th.panel(t[i].name, "", []string{bold(th.text.on(t[i].value)), th.dim.on(t[i].note)}, cw, 4))
	}
	return beside(blocks...)
}

func (a *App) overview(w, h int) []string {
	th := a.th
	var out []string
	chartH := max(7, h*2/5)
	tiles := 4
	if h < 24 {
		tiles = 0
	}
	rest := h - chartH - tiles
	side := 0
	if w >= 100 {
		side = min(w/3, 52)
	}
	in := w - side - 4
	note := fmt.Sprintf("last %s", a.covered((in-11)*2))
	chart := th.panel("Traffic", note, a.throughput(totals, in, chartH-2), w-side, chartH)
	if side > 0 {
		chart = beside(chart, th.panel("Health", "", a.health(side-4, chartH-2), side, chartH))
	}
	out = append(out, chart...)
	if tiles > 0 {
		out = append(out, a.tiles(w)...)
	}
	if side == 0 {
		hh := min(rest/2, 7)
		out = append(out, th.panel("Health", "", a.health(w-4, hh-2), w, hh)...)
		rest -= hh
		return append(out, th.panel("Busiest programs", "", a.talkers(a.programs, w-4, rest-2), w, rest)...)
	}
	lanesH := 0
	if rest >= 18 {
		lanesH = rest / 2
		rest -= lanesH
	}
	lw := w / 2
	out = append(out, beside(
		th.panel("Busiest programs", "", a.talkers(a.programs, lw-4, rest-2), lw, rest),
		th.panel("Busiest remotes", "", a.talkers(a.remotes, w-lw-4, rest-2), w-lw, rest))...)
	if lanesH > 0 {
		out = append(out, th.panel("Live flow", "press 5 for all", a.drawLanes(w-4, lanesH-2, false), w, lanesH)...)
	}
	return out
}

// covered is how much time the newest n samples really span.
func (a *App) covered(n int) time.Duration {
	p := a.past(n)
	if len(p) < 2 {
		return 0
	}
	return p[len(p)-1].Time.Sub(p[0].Time).Round(time.Second)
}
