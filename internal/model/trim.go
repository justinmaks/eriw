package model

import "sort"

// Trim keeps the n most interesting connections, so that history stays small on
// machines with tens of thousands of sockets. ConnTotal and States are untouched.
// It replaces the slice rather than editing it: other readers may hold the old one.
func (s *Snapshot) Trim(n int) {
	if len(s.Conns) <= n {
		return
	}
	score := func(c *Conn) float64 {
		v := c.RxRate + c.TxRate + float64(c.RetransNew)*1e4
		switch c.State {
		case "LISTEN":
			v += 1e6
		case "SYN_SENT", "CLOSE_WAIT":
			v += 1e4
		}
		return v + float64(c.SendQ+c.RecvQ)
	}
	idx := make([]int, len(s.Conns))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return score(&s.Conns[idx[a]]) > score(&s.Conns[idx[b]]) })
	out := make([]Conn, n)
	for i := range out {
		out[i] = s.Conns[idx[i]]
	}
	s.Conns = out
}
