package collect

import (
	"net/netip"
	"testing"
	"time"

	"github.com/justinmaks/eriw/internal/model"
)

func TestConnectionRates(t *testing.T) {
	conn := func(ns string, port uint16, inode uint32, rx uint64) model.Conn {
		return model.Conn{NS: ns, Proto: "tcp", State: "ESTABLISHED", Inode: inode, HasInfo: true, RxBytes: rx,
			Local: netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), port), Remote: netip.MustParseAddrPort("10.0.0.2:80")}
	}
	var tr tracker
	read := func(sec int64, cs ...model.Conn) []model.Conn {
		s := &model.Snapshot{Time: time.Unix(sec, 0), Conns: cs}
		s.Elapsed = tr.elapsed(s.Time)
		tr.finish(s)
		return s.Conns
	}
	// Nothing is known about what happened before the first reading.
	if c := read(100, conn("", 1, 1, 5000)); c[0].RxRate != 0 {
		t.Error("first reading:", c[0].RxRate)
	}
	c := read(102, conn("", 1, 1, 7000), conn("", 2, 2, 600), conn("9", 3, 3, 1e9))
	if c[0].RxRate != 1000 {
		t.Error("known connection:", c[0].RxRate)
	}
	if c[1].RxRate != 300 {
		t.Error("new connection:", c[1].RxRate)
	}
	if c[2].RxRate != 0 {
		t.Error("old connection in a newly found namespace:", c[2].RxRate)
	}
	// Same addresses, different socket: the old byte count does not apply.
	if c := read(103, conn("", 1, 8, 400)); c[0].RxRate != 400 {
		t.Error("reused port:", c[0].RxRate)
	}
}
