package ui

import (
	"sort"
	"strings"
)

// col formats cells on demand, so a table of 50,000 rows costs only what is visible.
type col struct {
	title string
	w     int // width; for flex columns, the minimum
	flex  int // share of spare width
	right bool
	prio  int // higher is dropped first when space runs out; 0 never
	cell  func(i int) string
	less  func(i, j int) bool // nil: not sortable
}

type table struct {
	cols []col
	n    int
	key  func(i int) string // identity, so the selection follows a row as it moves
	text func(i int) string // what the filter searches
	none string
}

type tstate struct {
	sel, off int
	key      string
	sort     int // column index; -1 for source order
	desc     bool
	filter   string
	rows     []int
	page     int
}

// update refilters and resorts. Call it when data, filter or sort changes.
func (s *tstate) update(t *table) {
	s.rows = s.rows[:0]
	words := strings.Fields(strings.ToLower(s.filter))
next:
	for i := range t.n {
		if len(words) > 0 {
			text := strings.ToLower(t.text(i))
			for _, w := range words {
				neg := len(w) > 1 && w[0] == '!'
				if strings.Contains(text, strings.TrimPrefix(w, map[bool]string{true: "!"}[neg])) == neg {
					continue next
				}
			}
		}
		s.rows = append(s.rows, i)
	}
	if s.sort >= 0 && s.sort < len(t.cols) && t.cols[s.sort].less != nil {
		less := t.cols[s.sort].less
		sort.SliceStable(s.rows, func(a, b int) bool {
			if s.desc {
				return less(s.rows[b], s.rows[a])
			}
			return less(s.rows[a], s.rows[b])
		})
	}
	if s.key != "" {
		for p, i := range s.rows {
			if t.key(i) == s.key {
				s.sel = p
				return
			}
		}
	}
	s.move(t, 0)
}

func (s *tstate) move(t *table, d int) {
	s.sel = max(0, min(s.sel+d, len(s.rows)-1))
	s.key = ""
	if len(s.rows) > 0 && s.sel > 0 { // at the top, stay at the top as rows reorder
		s.key = t.key(s.rows[s.sel])
	}
}

// selected returns the source index of the highlighted row, or -1.
func (s *tstate) selected() int {
	if s.sel < 0 || s.sel >= len(s.rows) {
		return -1
	}
	return s.rows[s.sel]
}

func (s *tstate) nextSort(t *table) {
	for range t.cols {
		s.sort = (s.sort + 1) % len(t.cols)
		if t.cols[s.sort].less != nil {
			s.desc = t.cols[s.sort].right // numbers are most useful largest first
			return
		}
	}
}

func (a *App) drawTable(t *table, s *tstate, w, h int, focus bool) []string {
	th := a.th
	if t == nil {
		return block(nil, w, h)
	}
	show := make([]bool, len(t.cols))
	for i := range show {
		show[i] = true
	}
	need := func() (n int) {
		for i, c := range t.cols {
			if show[i] {
				n += c.w + 1
			}
		}
		return n - 1
	}
	for need() > w {
		worst := -1
		for i, c := range t.cols {
			if show[i] && c.prio > 0 && (worst < 0 || c.prio >= t.cols[worst].prio) {
				worst = i
			}
		}
		if worst < 0 {
			break
		}
		show[worst] = false
	}
	spare, shares := max(0, w-need()), 0
	for i, c := range t.cols {
		if show[i] {
			shares += c.flex
		}
	}
	widths := make([]int, len(t.cols))
	left, leftShares := spare, shares
	for i, c := range t.cols {
		widths[i] = c.w
		if show[i] && c.flex > 0 {
			x := left * c.flex / leftShares
			widths[i] += x
			left, leftShares = left-x, leftShares-c.flex
		}
	}
	line := func(f func(i int) string) string {
		var parts []string
		for i, c := range t.cols {
			if show[i] {
				if c.right {
					parts = append(parts, fitRight(f(i), widths[i]))
				} else {
					parts = append(parts, fit(f(i), widths[i]))
				}
			}
		}
		return strings.Join(parts, " ")
	}
	out := []string{line(func(i int) string {
		title := t.cols[i].title
		if i == s.sort {
			title += map[bool]string{true: "↓", false: "↑"}[s.desc]
			return bold(th.text.on(title))
		}
		return th.dim.on(title)
	})}
	s.page = max(1, h-1)
	if s.sel < s.off {
		s.off = s.sel
	}
	if s.sel >= s.off+s.page {
		s.off = s.sel - s.page + 1
	}
	s.off = max(0, min(s.off, len(s.rows)-s.page))
	if len(s.rows) == 0 {
		msg := t.none
		if s.filter != "" {
			msg = "Nothing matches \"" + s.filter + "\". Press esc to clear the filter."
		}
		for _, l := range wrap(msg, w) {
			out = append(out, th.dim.on(l))
		}
	}
	for p := s.off; p < min(len(s.rows), s.off+s.page); p++ {
		l := fit(line(func(i int) string { return t.cols[i].cell(s.rows[p]) }), w)
		if p == s.sel && focus {
			l = th.sel.bg(l)
		}
		out = append(out, l)
	}
	return block(out, w, h)
}
