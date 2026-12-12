package capture

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/justinmaks/eriw/internal/model"
)

const (
	maxFrames    = 1800
	maxTracked   = 20_000
	maxAddrs     = 100_000
	idleEviction = 2 * time.Minute
)

type reader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

func openPcap(path string) (io.Closer, reader, func(gopacket.CaptureInfo) int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, nil, err
	}
	br := bufio.NewReaderSize(f, 1<<20)
	magic, err := br.Peek(4)
	if err != nil {
		f.Close()
		return nil, nil, nil, fmt.Errorf("%s: too short to be a capture", path)
	}
	if string(magic) == "\x0a\x0d\x0d\x0a" {
		r, err := pcapgo.NewNgReader(br, pcapgo.NgReaderOptions{WantMixedLinkType: true})
		if err != nil {
			f.Close()
			return nil, nil, nil, err
		}
		return f, r, func(ci gopacket.CaptureInfo) int {
			if i, err := r.Interface(ci.InterfaceIndex); err == nil {
				return int(i.LinkType)
			}
			return -1
		}, nil
	}
	r, err := pcapgo.NewReader(br)
	if err != nil {
		f.Close()
		return nil, nil, nil, fmt.Errorf("%s: not a pcap or pcapng file: %w", path, err)
	}
	lt := int(r.LinkType())
	if r.LinkType() == layers.LinkTypeLoop {
		lt = linkNull
	}
	return f, r, func(gopacket.CaptureInfo) int { return lt }, nil
}

// each calls fn for every IP packet. A capture cut off mid-packet is normal
// (tcpdump was killed), so that ends the walk without an error.
func each(path string, fn func(at time.Time, ip []byte, wire int)) error {
	c, r, link, err := openPcap(path)
	if err != nil {
		return err
	}
	defer c.Close()
	any := false
	for {
		data, ci, err := r.ReadPacketData()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || any {
				return nil
			}
			return err
		}
		any = true
		if ip, ok := stripLink(link(ci), data); ok {
			fn(ci.Timestamp, ip, max(ci.Length-(len(data)-len(ip)), len(ip)))
		}
	}
}

type seen struct {
	end uint32 // highest sequence number sent, plus one
	at  time.Time
	any bool
}

type tcpTrack struct {
	c          model.Conn
	out, in    seen
	lastSeq    uint32
	lastSeqOut bool
	lastSeqAt  time.Time
	synAt      time.Time
	probeSeq   uint32 // outbound data being timed for an RTT sample
	probeAt    time.Time
	finOut     bool
	finIn      bool
	last       time.Time
	rx, tx     uint64 // this frame
	retransNew uint32
	ended      bool
}

// ReadPcap rebuilds a timeline from a capture file. local picks whose point of
// view to take; if it is invalid, the busiest address is used.
func ReadPcap(path string, local netip.Addr) ([]*model.Snapshot, error) {
	var first, last time.Time
	talk := map[netip.Addr]int{}
	n := 0
	err := each(path, func(at time.Time, ip []byte, _ int) {
		p, ok := decodeIP(ip)
		if !ok {
			return
		}
		n++
		if first.IsZero() || at.Before(first) {
			first = at
		}
		if at.After(last) {
			last = at
		}
		for _, a := range []netip.Addr{p.src.Addr(), p.dst.Addr()} {
			if _, ok := talk[a]; ok || len(talk) < maxAddrs {
				talk[a]++
			}
		}
	})
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, fmt.Errorf("%s: no IP packets found", path)
	}
	if !local.IsValid() {
		best := 0
		for a, c := range talk {
			if !a.IsMulticast() && (c > best || (c == best && a.Less(local))) {
				local, best = a, c
			}
		}
	}
	step := time.Second
	if d := last.Sub(first) / maxFrames; d > step {
		step = d.Truncate(time.Second) + time.Second
	}

	var frames []*model.Snapshot
	t := NewTracker()
	conns := map[flowKey]*tcpTrack{}
	var segs, retrans uint64
	var rxTot, txTot uint64
	end := first.Add(step)
	emit := func() {
		s := &model.Snapshot{Time: end, Elapsed: step.Seconds(), States: map[string]int{}, Capture: t.Drain(end),
			Host: model.Host{Name: local.String(), OS: "pcap", Kernel: filepath.Base(path), Source: "pcap"}}
		s.Capture.On, s.Capture.Iface = true, "pcap"
		secs := step.Seconds()
		f := model.Iface{Name: "capture", Kind: "device", State: "up", Uplink: true}
		for _, fl := range s.Capture.Flows {
			f.RxBytes += fl.RxBytes
			f.TxBytes += fl.TxBytes
		}
		f.RxRate, f.TxRate, f.RxPPS = float64(f.RxBytes)/secs, float64(f.TxBytes)/secs, float64(s.Capture.Seen)/secs
		rxTot += f.RxBytes
		txTot += f.TxBytes
		f.RxBytes, f.TxBytes = rxTot, txTot
		s.Ifaces = []model.Iface{f}
		for k, c := range conns {
			c.c.RxRate, c.c.TxRate = float64(c.rx)/secs, float64(c.tx)/secs
			c.c.RetransNew = c.retransNew
			c.rx, c.tx, c.retransNew = 0, 0, 0
			s.Conns = append(s.Conns, c.c)
			s.States[c.c.State]++
			if c.ended || end.Sub(c.last) > idleEviction {
				delete(conns, k)
			}
		}
		s.ConnTotal = len(s.Conns)
		s.Trim(1000)
		s.Kernel.Counters = map[string]uint64{"TcpOutSegs": segs, "TcpRetransSegs": retrans}
		s.Kernel.Rates = map[string]float64{}
		if len(frames) > 0 {
			p := frames[len(frames)-1].Kernel.Counters
			for k, v := range s.Kernel.Counters {
				if v > p[k] {
					s.Kernel.Rates[k] = float64(v-p[k]) / secs
				}
			}
		}
		frames = append(frames, s)
	}

	err = each(path, func(at time.Time, ip []byte, wire int) {
		p, ok := decodeIP(ip)
		if !ok {
			return
		}
		for !at.Before(end) && len(frames) <= maxFrames+1 {
			emit()
			end = end.Add(step)
		}
		out := p.src.Addr() == local
		t.Add(at, "pcap", out, ip, wire)
		if p.proto != "tcp" || p.src.Port() == 0 {
			return
		}
		segs++
		k := flowKey{"tcp", p.dst, p.src}
		if out {
			k.local, k.remote = p.src, p.dst
		} else if p.dst.Addr() != local && conns[flowKey{"tcp", p.src, p.dst}] != nil {
			// Neither side is the chosen address: keep both directions on one row.
			k.local, k.remote, out = p.src, p.dst, true
		}
		c := conns[k]
		if c == nil {
			if len(conns) >= maxTracked {
				return
			}
			c = &tcpTrack{c: model.Conn{Proto: "tcp", State: "ESTABLISHED", Local: k.local, Remote: k.remote, HasInfo: true}}
			conns[k] = c
		}
		retrans += uint64(c.add(at, &p, out, wire))
	})
	if err != nil {
		return nil, err
	}
	emit()
	return frames, nil
}

// add updates one connection and returns 1 if the segment was a retransmission.
func (c *tcpTrack) add(at time.Time, p *packet, out bool, wire int) uint32 {
	c.last = at
	if out {
		c.tx += uint64(wire)
		c.c.TxBytes += uint64(wire)
	} else {
		c.rx += uint64(wire)
		c.c.RxBytes += uint64(wire)
	}
	switch {
	case p.flags&rst != 0:
		c.c.State, c.ended = "RESET", true
	case p.flags&syn != 0 && p.flags&ackF == 0:
		if c.synAt.IsZero() {
			c.synAt = at
		}
		c.c.Inbound = !out
		c.c.State = map[bool]string{true: "SYN_SENT", false: "SYN_RECV"}[out]
	case p.flags&syn != 0:
		if !c.synAt.IsZero() && c.c.RTT == 0 {
			c.c.RTT = float64(at.Sub(c.synAt).Microseconds()) / 1000
			c.c.MinRTT = c.c.RTT
		}
		c.c.State = "ESTABLISHED"
	case p.flags&fin != 0:
		if out {
			c.finOut = true
		} else {
			c.finIn = true
		}
		c.c.State = "CLOSING"
		c.ended = c.finOut && c.finIn
	case c.c.State == "SYN_RECV" || c.c.State == "SYN_SENT":
		c.c.State = "ESTABLISHED"
	}

	if !out && p.flags&ackF != 0 && !c.probeAt.IsZero() && int32(p.ack-c.probeSeq) >= 0 {
		ms := float64(at.Sub(c.probeAt).Microseconds()) / 1000
		if c.c.RTT == 0 {
			c.c.RTT = ms
		} else {
			c.c.RTT += (ms - c.c.RTT) / 8
		}
		if c.c.MinRTT == 0 || ms < c.c.MinRTT {
			c.c.MinRTT = ms
		}
		c.probeAt = time.Time{}
	}

	n := uint32(len(p.payload))
	if p.flags&(syn|fin) != 0 {
		n++
	}
	if n == 0 {
		return 0
	}
	d := &c.in
	if out {
		d = &c.out
	}
	segEnd := p.seq + n
	// The same segment again within a millisecond is one packet seen on two
	// interfaces; no retransmission timer fires that fast. One byte below the
	// expected sequence is a keepalive probe.
	dup := c.lastSeq == p.seq && c.lastSeqOut == out && at.Sub(c.lastSeqAt) < time.Millisecond
	keepalive := n == 1 && d.any && p.seq+1 == d.end && p.flags&(syn|fin) == 0
	c.lastSeq, c.lastSeqOut, c.lastSeqAt = p.seq, out, at
	if d.any && int32(segEnd-d.end) <= 0 {
		if dup || keepalive {
			return 0
		}
		// Old data soon after newer data is more likely reordering than loss.
		if at.Sub(d.at) < 3*time.Millisecond && p.flags&syn == 0 {
			c.c.OOO++
			return 0
		}
		c.c.Retrans++
		c.retransNew++
		c.probeAt = time.Time{} // Karn: never time a retransmitted segment
		return 1
	}
	d.end, d.at, d.any = segEnd, at, true
	if out && c.probeAt.IsZero() {
		c.probeSeq, c.probeAt = segEnd, at
	}
	return 0
}
