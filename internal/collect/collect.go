// Package collect reads the machine's networking state. Each OS supplies a
// Collector; the rate arithmetic they share lives here.
package collect

import (
	"net/netip"
	"time"

	"github.com/justinmaks/eriw/internal/model"
)

type Options struct {
	// K8sAPI allows naming peers through the in-cluster API.
	K8sAPI bool
}

type Collector interface {
	Collect() *model.Snapshot
	Close()
}

// rate turns two readings of a counter into a per-second value. A counter that
// went backwards was reset, which says nothing about the rate.
func rate(now, before uint64, secs float64) float64 {
	if secs <= 0 || now < before {
		return 0
	}
	return float64(now-before) / secs
}

// tracker remembers the previous readings needed for rates.
type tracker struct {
	at       time.Time
	conns    map[model.Key]model.Conn
	seen     map[string]bool // namespaces that had sockets
	ifaces   map[string]model.Iface
	counters map[string]uint64
}

func (t *tracker) elapsed(now time.Time) float64 {
	if t.at.IsZero() {
		return 0
	}
	return now.Sub(t.at).Seconds()
}

// finish fills in every rate on s and stores its raw values for next time.
func (t *tracker) finish(s *model.Snapshot) {
	secs := s.Elapsed
	conns := make(map[model.Key]model.Conn, len(s.Conns))
	s.States = map[string]int{}
	seen := map[string]bool{}
	listening := map[string]map[uint16]bool{}
	for i := range s.Conns {
		c := &s.Conns[i]
		if c.Proto == "tcp" {
			s.States[c.State]++
		}
		if c.State == "LISTEN" {
			if listening[c.NS] == nil {
				listening[c.NS] = map[uint16]bool{}
			}
			listening[c.NS][c.Local.Port()] = true
		}
	}
	for i := range s.Conns {
		c := &s.Conns[i]
		c.Inbound = c.State != "LISTEN" && c.Proto == "tcp" && listening[c.NS][c.Local.Port()]
		p, ok := t.conns[c.Key()]
		if !ok || p.Inode != c.Inode {
			// A connection that was not there last time sent all its bytes since.
			// Without this, short requests would show no traffic at all. It only
			// holds if we did look in that namespace last time.
			p, ok = model.Conn{HasInfo: true}, t.seen[c.NS]
		}
		if ok {
			if c.HasInfo && p.HasInfo {
				c.RxRate = rate(c.RxBytes, p.RxBytes, secs)
				c.TxRate = rate(c.TxBytes, p.TxBytes, secs)
			}
			if c.Retrans > p.Retrans {
				c.RetransNew = c.Retrans - p.Retrans
			}
		}
		conns[c.Key()] = *c
		seen[c.NS] = true
	}
	s.ConnTotal = len(s.Conns)

	ifaces := make(map[string]model.Iface, len(s.Ifaces))
	for i := range s.Ifaces {
		f := &s.Ifaces[i]
		if p, ok := t.ifaces[f.Name]; ok {
			f.RxRate = rate(f.RxBytes, p.RxBytes, secs)
			f.TxRate = rate(f.TxBytes, p.TxBytes, secs)
			f.RxPPS = rate(f.RxPackets, p.RxPackets, secs)
			f.TxPPS = rate(f.TxPackets, p.TxPackets, secs)
			f.ErrRate = rate(f.RxErrs+f.TxErrs, p.RxErrs+p.TxErrs, secs)
			f.DropRate = rate(f.RxDrops+f.TxDrops, p.RxDrops+p.TxDrops, secs)
			for k, v := range f.ENA {
				if f.ENARate == nil {
					f.ENARate = map[string]float64{}
				}
				f.ENARate[k] = rate(v, p.ENA[k], secs)
			}
		}
		ifaces[f.Name] = *f
	}

	s.Kernel.Rates = map[string]float64{}
	if t.counters != nil {
		for k, v := range s.Kernel.Counters {
			if r := rate(v, t.counters[k], secs); r > 0 {
				s.Kernel.Rates[k] = r
			}
		}
	}
	t.at, t.conns, t.seen, t.ifaces, t.counters = s.Time, conns, seen, ifaces, s.Kernel.Counters
}

func addrPort(ip []byte, port uint16) netip.AddrPort {
	a, _ := netip.AddrFromSlice(ip)
	return netip.AddrPortFrom(a.Unmap(), port)
}
