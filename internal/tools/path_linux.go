package tools

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func (e *Env) route(ip netip.Addr) (s string, err error) {
	err = e.in(func() error {
		rs, err := netlink.RouteGet(ip.AsSlice())
		if err != nil || len(rs) == 0 {
			return fmt.Errorf("no route to %s", ip)
		}
		r := rs[0]
		dev := fmt.Sprint(r.LinkIndex)
		if l, err := netlink.LinkByIndex(r.LinkIndex); err == nil {
			dev = l.Attrs().Name
		}
		via := "directly connected"
		if r.Gw != nil {
			via = "via " + r.Gw.String()
		}
		s = fmt.Sprintf("%s on %s from %s", via, dev, r.Src)
		return nil
	})
	return
}

func neighbours() map[string]string {
	out := map[string]string{}
	b, _ := os.ReadFile("/proc/thread-self/net/arp")
	for _, l := range strings.Split(string(b), "\n")[1:] {
		if f := strings.Fields(l); len(f) >= 4 && f[3] != "00:00:00:00:00:00" {
			out[f[0]] = f[3]
		}
	}
	return out
}

func sockaddr(ip netip.Addr, port int) unix.Sockaddr {
	if ip.Is4() {
		return &unix.SockaddrInet4{Port: port, Addr: ip.As4()}
	}
	return &unix.SockaddrInet6{Port: port, Addr: ip.As16()}
}

// wait polls fd until it has one of events, ctx ends, or the deadline passes.
func wait(ctx context.Context, fd int, events int16, deadline time.Time) bool {
	for ctx.Err() == nil {
		left := time.Until(deadline)
		if left <= 0 {
			return false
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: events}}
		n, err := unix.Poll(p, int(min(left, 100*time.Millisecond).Milliseconds())+1)
		if err != nil && err != unix.EINTR {
			return false
		}
		if n > 0 {
			return true
		}
	}
	return false
}

type hop struct {
	from    netip.Addr
	rtt     time.Duration
	reached bool
	note    string
}

// probe sends one UDP datagram with a limited TTL and reads the ICMP error from
// the socket's error queue. Unlike raw-socket traceroute this needs no privileges.
func (e *Env) probe(ctx context.Context, ip netip.Addr, ttl, port int) (h hop, err error) {
	fam, lvl, hops, rerr := unix.AF_INET, unix.IPPROTO_IP, unix.IP_TTL, unix.IP_RECVERR
	if ip.Is6() {
		fam, lvl, hops, rerr = unix.AF_INET6, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, unix.IPV6_RECVERR
	}
	var fd int
	if err = e.in(func() (err error) {
		fd, err = unix.Socket(fam, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
		return
	}); err != nil {
		return
	}
	defer unix.Close(fd)
	if err = errors.Join(unix.SetsockoptInt(fd, lvl, hops, ttl), unix.SetsockoptInt(fd, lvl, rerr, 1)); err != nil {
		return
	}
	start := time.Now()
	if err = unix.Sendto(fd, []byte("eriw path probe"), 0, sockaddr(ip, port)); err != nil {
		return h, fmt.Errorf("send: %s", explain(err))
	}
	if !wait(ctx, fd, unix.POLLIN, start.Add(time.Second)) {
		return h, nil // silent hop
	}
	h.rtt = time.Since(start)
	oob := make([]byte, 512)
	_, n, _, _, rcvErr := unix.Recvmsg(fd, make([]byte, 256), oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
	if rcvErr != nil {
		// Data rather than an error: something really answered on that port.
		h.from, h.reached = ip, true
		return h, nil
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:n])
	if err != nil {
		return
	}
	for _, m := range msgs {
		// struct sock_extended_err (16 bytes), then the sender's sockaddr.
		if int(m.Header.Type) != rerr || len(m.Data) < 16 {
			continue
		}
		origin, typ, code := m.Data[4], m.Data[5], m.Data[6]
		sa := m.Data[16:]
		switch {
		case origin == 2 && len(sa) >= 8:
			h.from = netip.AddrFrom4([4]byte(sa[4:8]))
			h.reached = typ == 3
			if typ == 3 && code != 3 {
				h.note = map[byte]string{0: "network unreachable", 1: "host unreachable", 9: "prohibited", 10: "prohibited", 13: "blocked by a firewall"}[code]
			}
		case origin == 3 && len(sa) >= 24:
			h.from = netip.AddrFrom16([16]byte(sa[8:24]))
			h.reached = typ == 1
			if typ == 1 && code != 4 {
				h.note = "unreachable"
			}
		case origin == 1:
			h.reached, h.from = true, ip
			h.note = unix.Errno(binary.NativeEndian.Uint32(m.Data)).Error()
		}
	}
	return h, nil
}

func runTrace(ctx context.Context, e *Env, arg string) error {
	t, err := parseTarget(arg, 443)
	if err != nil {
		return err
	}
	ip, err := e.one(ctx, t.host)
	if err != nil {
		return err
	}
	silent := 0
	for ttl := 1; ttl <= 30 && ctx.Err() == nil; ttl++ {
		e.row(fmt.Sprint("h", ttl), Dim, "%2d  …", ttl)
		var hs [3]hop
		errs := make([]error, 3)
		each(ctx, 3, 3, func(i int) { hs[i], errs[i] = e.probe(ctx, ip, ttl, 33434+ttl*3+i) })
		if err := errors.Join(errs...); err != nil {
			return err
		}
		var from []string
		times, note := "", ""
		reached := false
		for _, h := range hs {
			if !h.from.IsValid() {
				times += "       *"
				continue
			}
			times += fmt.Sprintf("  %6.1f", float64(h.rtt.Microseconds())/1000)
			if s := h.from.String(); !strings.Contains(strings.Join(from, " "), s) {
				from = append(from, s)
			}
			reached = reached || h.reached
			if h.note != "" {
				note = "  " + h.note
			}
		}
		if len(from) == 0 {
			silent++
			e.row(fmt.Sprint("h", ttl), Dim, "%2d  no answer", ttl)
			if silent == 6 {
				e.say(Warn, "Six silent hops in a row. Packets are dropped past here, or the routers and target hide themselves.")
				e.say(Dim, "Run TCP connect to tell these apart: if it works, the path is fine.")
				return nil
			}
			continue
		}
		silent = 0
		name := ""
		if e.ns == nil {
			c, cancel := context.WithTimeout(ctx, time.Second)
			if n, err := net.DefaultResolver.LookupAddr(c, from[0]); err == nil && len(n) > 0 {
				name = strings.TrimSuffix(n[0], ".")
			}
			cancel()
		}
		k := Plain
		if note != "" {
			k = Bad
		} else if reached {
			k = Good
		}
		e.row(fmt.Sprint("h", ttl), k, "%2d %s ms  %s  %s%s", ttl, times, strings.Join(from, ", "), name, note)
		if reached {
			return nil
		}
	}
	return nil
}

// mtu searches for the largest echo request that gets an answer with
// fragmentation forbidden. local is the outgoing interface's MTU.
func (e *Env) mtu(ctx context.Context, ip netip.Addr, report func(int, bool)) (best, local int, err error) {
	err = e.in(func() error {
		rs, err := netlink.RouteGet(ip.AsSlice())
		if err != nil || len(rs) == 0 {
			return fmt.Errorf("no route to %s", ip)
		}
		l, err := netlink.LinkByIndex(rs[0].LinkIndex)
		if err == nil {
			local = l.Attrs().MTU
		}
		return err
	})
	if err != nil {
		return
	}
	// Loopback reports 65536, one more than an IP packet can be.
	local = min(local, 65535)
	fam, proto, lvl, opt, over, echo := unix.AF_INET, unix.IPPROTO_ICMP, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, 28, byte(8)
	lo := 576
	if ip.Is6() {
		fam, proto, lvl, opt, over, echo = unix.AF_INET6, unix.IPPROTO_ICMPV6, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, 48, 128
		lo = 1280
	}
	var fd int
	if err = e.in(func() (err error) {
		fd, err = unix.Socket(fam, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, proto)
		return
	}); err != nil {
		return 0, 0, errNoICMP
	}
	defer unix.Close(fd)
	// PROBE sets "don't fragment" and ignores any cached path MTU.
	if err = unix.SetsockoptInt(fd, lvl, opt, unix.IP_PMTUDISC_PROBE); err != nil {
		return
	}
	seq := uint16(0)
	try := func(size int) bool {
		for range 2 { // one lost packet must not look like a smaller MTU
			seq++
			pkt := make([]byte, size-over+8)
			pkt[0] = echo
			binary.BigEndian.PutUint16(pkt[6:], seq)
			if ip.Is4() { // the kernel fills in the ICMPv6 checksum only
				binary.BigEndian.PutUint16(pkt[2:], checksum(pkt))
			}
			if unix.Sendto(fd, pkt, 0, sockaddr(ip, 0)) != nil {
				return false // larger than the local interface allows
			}
			deadline := time.Now().Add(time.Second)
			buf := make([]byte, 65536)
			for wait(ctx, fd, unix.POLLIN, deadline) {
				n, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
				if err == nil && n >= 8 && binary.BigEndian.Uint16(buf[6:]) == seq {
					return true
				}
			}
		}
		return false
	}
	test := func(size int) bool {
		ok := try(size)
		if report != nil && ctx.Err() == nil {
			report(size, ok)
		}
		return ok
	}
	if test(local) {
		return local, local, nil
	}
	if !test(lo) {
		return 0, local, errors.New("the target does not answer ping, so the path MTU cannot be measured")
	}
	best, hi := lo, local
	for hi-best > 1 && ctx.Err() == nil {
		mid := (best + hi) / 2
		if test(mid) {
			best = mid
		} else {
			hi = mid
		}
	}
	return best, local, ctx.Err()
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}
