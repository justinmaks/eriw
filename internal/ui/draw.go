package ui

import (
	"fmt"
	"math"
	"strings"

	"github.com/charmbracelet/x/ansi"
)

// ink is a foreground colour. Bubble Tea converts it to whatever the terminal supports.
type ink string

func hex(s string) ink {
	var r, g, b int
	fmt.Sscanf(s, "#%02x%02x%02x", &r, &g, &b)
	return ink(fmt.Sprintf("%d;%d;%d", r, g, b))
}

func (c ink) on(s string) string {
	if s == "" || c == "" {
		return s
	}
	return "\x1b[38;2;" + string(c) + "m" + s + "\x1b[39m"
}

func (c ink) bg(s string) string { return "\x1b[48;2;" + string(c) + "m" + s + "\x1b[49m" }

func bold(s string) string { return "\x1b[1m" + s + "\x1b[22m" }

type theme struct {
	text, dim, faint, line, sel ink
	rx, tx                      ink // categorical slots 1 and 2: in is always blue, out always orange
	good, warn, bad             ink
	ramp                        []ink // one hue, low to high
}

// Both palettes were checked for colour-blind separation and contrast.
var (
	dark = theme{text: hex("#efefef"), dim: hex("#9c9c9c"), faint: hex("#5c5c5c"), line: hex("#474747"), sel: hex("#26384d"),
		rx: hex("#338ced"), tx: hex("#e76624"), good: hex("#0aac23"), warn: hex("#fbb315"), bad: hex("#eb6263"),
		ramp: []ink{hex("#1757ac"), hex("#2370cd"), hex("#338ced"), hex("#6aabf1"), hex("#9dc8f7"), hex("#cce3fd")}}
	light = theme{text: hex("#191919"), dim: hex("#666666"), faint: hex("#9c9c9c"), line: hex("#c2c2c2"), sel: hex("#cce3fd"),
		rx: hex("#257de0"), tx: hex("#d4551a"), good: hex("#006c10"), warn: hex("#8a5a00"), bad: hex("#c42b2c"),
		ramp: []ink{hex("#84b9f3"), hex("#519ced"), hex("#338ced"), hex("#2370cd"), hex("#1757ac"), hex("#0e3d7e")}}
)

// fit makes s exactly w cells wide.
func fit(s string, w int) string {
	if w <= 0 {
		return ""
	}
	n := ansi.StringWidth(s)
	if n > w {
		s = ansi.Truncate(s, w, "…")
		n = ansi.StringWidth(s)
	}
	return s + strings.Repeat(" ", max(0, w-n))
}

func fitRight(s string, w int) string {
	if n := ansi.StringWidth(s); n < w {
		return strings.Repeat(" ", w-n) + s
	}
	return fit(s, w)
}

// block pads or cuts lines to exactly w by h.
func block(lines []string, w, h int) []string {
	out := make([]string, max(h, 0))
	for i := range out {
		if i < len(lines) {
			out[i] = fit(lines[i], w)
		} else {
			out[i] = strings.Repeat(" ", max(w, 0))
		}
	}
	return out
}

func (t *theme) panel(title, note string, body []string, w, h int) []string {
	if w < 4 || h < 2 {
		return block(nil, w, h)
	}
	in := w - 2
	head := ""
	if title != "" {
		head = " " + bold(t.text.on(ansi.Truncate(title, in-2, "…"))) + " "
	}
	if note != "" && ansi.StringWidth(head)+ansi.StringWidth(note)+3 <= in {
		note = " " + t.dim.on(note) + " "
	} else {
		note = ""
	}
	fill := in - ansi.StringWidth(head) - ansi.StringWidth(note)
	out := []string{t.line.on("╭") + head + t.line.on(strings.Repeat("─", max(0, fill))) + note + t.line.on("╮")}
	for _, l := range block(body, in-2, h-2) {
		out = append(out, t.line.on("│")+" "+l+" "+t.line.on("│"))
	}
	return append(out, t.line.on("╰"+strings.Repeat("─", in)+"╯"))
}

// beside joins blocks of equal height left to right.
func beside(blocks ...[]string) []string {
	out := make([]string, len(blocks[0]))
	for i := range out {
		for _, b := range blocks {
			if i < len(b) {
				out[i] += b[i]
			}
		}
	}
	return out
}

func wrap(s string, w int) []string { return strings.Split(ansi.Wordwrap(s, max(w, 8), ""), "\n") }

var sparks = []rune("▁▂▃▄▅▆▇█")

// spark draws the newest w values, scaled to their own peak.
func spark(v []float64, w int) string {
	if len(v) > w {
		v = v[len(v)-w:]
	}
	hi := 0.0
	for _, x := range v {
		hi = max(hi, x)
	}
	var sb strings.Builder
	sb.WriteString(strings.Repeat(" ", max(0, w-len(v))))
	for _, x := range v {
		if hi <= 0 || x <= 0 {
			sb.WriteRune('▁')
		} else {
			sb.WriteRune(sparks[min(int(x/hi*8), 7)])
		}
	}
	return sb.String()
}

func gauge(frac float64, w int) string {
	if math.IsNaN(frac) {
		frac = 0
	}
	frac = min(max(frac, 0), 1)
	eighths := int(math.Round(frac * float64(w) * 8))
	full := eighths / 8
	s := strings.Repeat("█", full)
	if r := eighths % 8; r > 0 && full < w {
		s += string([]rune("▏▎▍▌▋▊▉")[r-1])
	}
	return s
}

// area draws a filled braille chart, two samples per cell, newest at the right.
// down grows it from the top edge instead of the bottom.
func area(v []float64, peak float64, w, h int, down bool) []string {
	bits := [4][2]rune{{0x01, 0x08}, {0x02, 0x10}, {0x04, 0x20}, {0x40, 0x80}}
	n := w * 2
	if len(v) > n {
		v = v[len(v)-n:]
	}
	pad := n - len(v)
	rows := make([][]rune, h)
	for y := range rows {
		rows[y] = make([]rune, w)
		for x := range rows[y] {
			rows[y][x] = 0x2800
		}
	}
	for i, val := range v {
		dots := 0
		if peak > 0 && val > 0 {
			dots = max(1, int(math.Round(val/peak*float64(h*4)))) // never hide a non-zero value
		}
		x := pad + i
		for d := range min(dots, h*4) {
			y := d
			if !down {
				y = h*4 - 1 - d
			}
			rows[y/4][x/2] |= bits[y%4][x%2]
		}
	}
	out := make([]string, h)
	for i, r := range rows {
		out[i] = string(r)
	}
	return out
}

func (a *App) bps(v float64) string {
	if v < 0.5 {
		return "0"
	}
	unit := "B/s"
	if a.bits {
		v, unit = v*8, "b/s"
	}
	return si(v, 1000) + unit
}

func size(v float64) string { return si(v, 1000) + "B" }

func si(v, base float64) string {
	for _, u := range []string{"", "k", "M", "G", "T"} {
		if v < base || u == "T" {
			if u == "" || v >= 100 {
				return fmt.Sprintf("%.0f %s", v, u)
			}
			return fmt.Sprintf("%.1f %s", v, u)
		}
		v /= base
	}
	return ""
}

func num(v float64) string {
	switch {
	case v == 0:
		return "0"
	case v < 10:
		return fmt.Sprintf("%.1f", v)
	case v < 10000:
		return fmt.Sprintf("%.0f", v)
	}
	return strings.TrimSpace(si(v, 1000))
}

func msText(v float64) string {
	switch {
	case v <= 0:
		return "–"
	case v < 10:
		return fmt.Sprintf("%.1f ms", v)
	case v < 10000:
		return fmt.Sprintf("%.0f ms", v)
	}
	return fmt.Sprintf("%.0f s", v/1000)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
