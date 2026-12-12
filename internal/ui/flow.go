package ui

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/justinmaks/eriw/internal/tools"
)

// lane is all traffic between one local owner and one remote service.
type lane struct {
	key, left, right string
	rx, tx, rtt      float64
	conns            int
	retrans          uint32
}

func portName(p uint16) string {
	if s := tools.Service(p); s != "" {
		return s
	}
	return fmt.Sprint(p)
}

func (a *App) buildLanes() []lane {
	by := map[string]*lane{}
	s := a.snap()
	for i := range s.Conns {
		c := &s.Conns[i]
		if c.State == "LISTEN" || c.State == "TIME_WAIT" || (c.State == "BOUND" && c.RxRate+c.TxRate == 0) || c.Remote.Addr().IsLoopback() {
			continue
		}
		ip := c.Remote.Addr().String()
		left, right := c.Owner(), a.name(ip)
		if c.Inbound {
			left += " :" + fmt.Sprint(c.Local.Port())
		} else if c.Remote.Port() != 0 {
			right += " :" + portName(c.Remote.Port())
		}
		k := left + "|" + ip + "|" + right
		l := by[k]
		if l == nil {
			l = &lane{key: k, left: left, right: right}
			by[k] = l
		}
		l.rx += c.RxRate
		l.tx += c.TxRate
		l.rtt = max(l.rtt, c.RTT)
		l.retrans += c.RetransNew
		l.conns++
	}
	out := make([]lane, 0, len(by))
	for _, l := range by {
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.rx+x.tx != y.rx+y.tx {
			return x.rx+x.tx > y.rx+y.tx
		}
		if x.conns != y.conns {
			return x.conns > y.conns
		}
		return x.key < y.key
	})
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}

// pace turns a byte rate into particle speed (cells/s) and spacing. Both follow
// the logarithm, so a kilobyte and a gigabyte flow are both legible.
func pace(rate float64) (speed float64, gap int) {
	if rate < 1 {
		return 0, 0
	}
	l := math.Log10(rate)
	return 4 + 3*l, max(4, int(26-3.2*l))
}

func (a *App) animate(now time.Time) {
	dt := now.Sub(a.animAt).Seconds()
	a.animAt = now
	if dt <= 0 || dt > 1 || (!a.follow && !a.replay()) || (a.screen != scFlow && a.screen != scOverview) {
		return
	}
	if len(a.phase) > 2000 {
		clear(a.phase)
	}
	for _, l := range a.lanes[:min(len(a.lanes), 100)] {
		for dir, r := range map[string]float64{"<": l.rx, ">": l.tx} {
			sp, gap := pace(r)
			if gap > 0 {
				a.phase[dir+l.key] = math.Mod(a.phase[dir+l.key]+sp*dt, float64(gap)*1000)
			}
		}
	}
}

// stream draws particles moving right (out) or left (in).
func (a *App) stream(key string, rate float64, w int, out bool) string {
	th := a.th
	_, gap := pace(rate)
	if gap == 0 {
		return th.line.on(strings.Repeat("·", w))
	}
	pos := int(a.phase[key])
	tail := min(gap-2, 1+int(math.Log10(max(rate, 1))))
	c := th.rx
	if out {
		c = th.tx
	}
	var sb strings.Builder
	prev := -1
	var run strings.Builder
	flush := func() {
		switch prev {
		case 0:
			sb.WriteString(th.line.on(run.String()))
		case 1:
			sb.WriteString(c.on(run.String()))
		}
		run.Reset()
	}
	for x := range w {
		at := w - 1 - x
		if out {
			at = x
		}
		d := ((pos-at)%gap + gap) % gap // cells behind the nearest particle head
		kind, g := 0, "·"
		if d == 0 {
			kind, g = 1, map[bool]string{true: "▶", false: "◀"}[out]
		} else if d <= tail {
			kind, g = 1, "━"
		}
		if kind != prev {
			flush()
			prev = kind
		}
		run.WriteString(g)
	}
	flush()
	return sb.String()
}

func (a *App) drawLanes(w, h int, double bool) []string {
	th := a.th
	if len(a.lanes) == 0 {
		return []string{th.dim.on("No open connections to other machines.")}
	}
	lw, rw := min(w/4, 34), min(w/4, 40)
	mid := w - lw - rw - 2
	var out []string
	for _, l := range a.lanes {
		if double && l.rx+l.tx == 0 {
			if len(out)+1 > h {
				break
			}
			out = append(out, fitRight(th.dim.on(fit1(l.left, lw)), lw)+" "+th.line.on(strings.Repeat("·", mid-12))+" "+th.faint.on(fit("idle", 11))+" "+th.dim.on(fit(l.right, rw)))
			continue
		}
		if double {
			if len(out)+3 > h {
				break
			}
			arm := mid - 12
			info := plural(l.conns, "connection", "connections")
			if l.rtt > 0 {
				info += " · " + msText(l.rtt)
			}
			extra := th.dim.on(info)
			if l.retrans > 0 {
				extra += th.warn.on(fmt.Sprintf(" · %d resent", l.retrans))
			}
			out = append(out,
				fitRight(bold(th.text.on(fit1(l.left, lw))), lw)+" "+a.stream(">"+l.key, l.tx, arm, true)+" "+th.text.on(fit(a.bps(l.tx), 11))+" "+bold(th.text.on(fit(l.right, rw))),
				fitRight("", lw)+" "+a.stream("<"+l.key, l.rx, arm, false)+" "+th.text.on(fit(a.bps(l.rx), 11))+" "+fit(extra, rw))
			if len(out) < h {
				out = append(out, "")
			}
			continue
		}
		if len(out) >= h {
			break
		}
		half := (mid - 26) / 2
		if half < 4 {
			half = 4
		}
		out = append(out, fitRight(th.text.on(fit1(l.left, lw)), lw)+" "+
			th.text.on(fitRight(a.bps(l.rx), 11))+" "+a.stream("<"+l.key, l.rx, half, false)+" "+a.stream(">"+l.key, l.tx, half, true)+" "+th.text.on(fit(a.bps(l.tx), 11))+" "+th.text.on(fit(l.right, rw)))
	}
	return out
}

// fit1 shortens without padding.
func fit1(s string, w int) string { return strings.TrimRight(fit(s, w), " ") }

func (a *App) flow(w, h int) []string {
	th := a.th
	key := th.tx.on("━▶") + th.dim.on(" out   ") + th.rx.on("◀━") + th.dim.on(" in   denser and faster means more traffic; the scale is logarithmic")
	body := append([]string{key, ""}, a.drawLanes(w-4, h-4, true)...)
	return th.panel("Flow", plural(len(a.lanes), "path", "paths")+", busiest first", body, w, h)
}
