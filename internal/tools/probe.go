package tools

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// pinger sends ICMP echoes on an unprivileged socket where the OS allows it.
type pinger struct {
	c     *icmp.PacketConn
	ip    netip.Addr
	raw   bool
	id    int
	seq   int
	token [8]byte
}

var errNoICMP = errors.New("ICMP is not permitted here (needs root or net.ipv4.ping_group_range)")

func (e *Env) pinger(ip netip.Addr) (*pinger, error) {
	p := &pinger{ip: ip}
	if _, err := rand.Read(p.token[:]); err != nil {
		return nil, err
	}
	p.id = int(p.token[0])<<8 | int(p.token[1])
	nets, any := []string{"udp4", "ip4:icmp"}, "0.0.0.0"
	if ip.Is6() {
		nets, any = []string{"udp6", "ip6:ipv6-icmp"}, "::"
	}
	for i, n := range nets {
		err := e.in(func() (err error) { p.c, err = icmp.ListenPacket(n, any); return })
		if err == nil {
			p.raw = i == 1
			return p, nil
		}
	}
	return nil, errNoICMP
}

func (p *pinger) ping(ctx context.Context, timeout time.Duration) (time.Duration, error) {
	p.seq = (p.seq + 1) & 0xffff
	var typ icmp.Type = ipv4.ICMPTypeEcho
	proto := 1
	if p.ip.Is6() {
		typ, proto = ipv6.ICMPTypeEchoRequest, 58
	}
	b, err := (&icmp.Message{Type: typ, Body: &icmp.Echo{ID: p.id, Seq: p.seq, Data: p.token[:]}}).Marshal(nil)
	if err != nil {
		return 0, err
	}
	var dst net.Addr = &net.UDPAddr{IP: p.ip.AsSlice()}
	if p.raw {
		dst = &net.IPAddr{IP: p.ip.AsSlice()}
	}
	start := time.Now()
	p.c.SetDeadline(start.Add(timeout))
	defer context.AfterFunc(ctx, func() { p.c.SetDeadline(time.Now()) })()
	if _, err := p.c.WriteTo(b, dst); err != nil {
		return 0, err
	}
	buf := make([]byte, 1500)
	for {
		n, _, err := p.c.ReadFrom(buf)
		if err != nil {
			return 0, err
		}
		m, err := icmp.ParseMessage(proto, buf[:n])
		if err != nil {
			continue
		}
		// The kernel rewrites the ID on unprivileged sockets, so match on our token.
		if r, ok := m.Body.(*icmp.Echo); ok && m.Type != typ && r.Seq == p.seq && string(r.Data) == string(p.token[:]) {
			return time.Since(start), nil
		}
	}
}

// history summarises a series of probes.
type history struct {
	ms         []float64 // -1 for a loss
	sent, lost int
}

func (h *history) add(d time.Duration, err error) {
	h.sent++
	v := float64(d.Microseconds()) / 1000
	if err != nil {
		h.lost++
		v = -1
	}
	if h.ms = append(h.ms, v); len(h.ms) > 300 {
		h.ms = h.ms[1:]
	}
}

func (h *history) stats() (lo, med, p95, hi float64) {
	var s []float64
	for _, v := range h.ms {
		if v >= 0 {
			s = append(s, v)
		}
	}
	if len(s) == 0 {
		return
	}
	sort.Float64s(s)
	return s[0], s[len(s)/2], s[min(len(s)*95/100, len(s)-1)], s[len(s)-1]
}

// spark draws the newest probes; × marks a loss.
func (h *history) spark(w int) string {
	_, _, _, hi := h.stats()
	v := h.ms[max(0, len(h.ms)-w):]
	var sb strings.Builder
	for _, x := range v {
		switch {
		case x < 0:
			sb.WriteRune('×')
		case hi == 0:
			sb.WriteRune('▁')
		default:
			sb.WriteRune([]rune("▁▂▃▄▅▆▇█")[min(int(x/hi*8), 7)])
		}
	}
	return sb.String()
}

func runMonitor(ctx context.Context, e *Env, arg string) error {
	names := strings.FieldsFunc(arg, func(r rune) bool { return r == ' ' || r == ',' })
	if len(names) == 0 {
		return errors.New("enter one or more targets first")
	}
	if len(names) > 20 {
		return errors.New("at most 20 targets at once")
	}
	e.say(Dim, "One probe per second. × is a lost probe. Press x to stop.")
	var wg sync.WaitGroup
	for i, name := range names {
		key := "m" + strconv.Itoa(i)
		e.row(key, Dim, "%-28s resolving", name)
		e.row(key+"s", Dim, "")
		wg.Go(func() {
			if err := e.monitor(ctx, key, name); err != nil && ctx.Err() == nil {
				e.row(key, Bad, "%-28s %v", name, err)
			}
		})
	}
	wg.Wait()
	return nil
}

func (e *Env) monitor(ctx context.Context, key, name string) error {
	t, err := parseTarget(name, 443)
	if err != nil {
		return err
	}
	ips, err := e.lookup(ctx, t.host)
	if err != nil || len(ips) == 0 {
		return fmt.Errorf("cannot resolve: %v", err)
	}
	ip := ips[0]
	var p *pinger
	how := "ping"
	if !t.explicit {
		if p, err = e.pinger(ip); err != nil {
			how = "tcp/443, as ICMP is not permitted"
		} else {
			defer p.c.Close()
		}
	} else {
		how = fmt.Sprintf("tcp/%d", t.port)
	}
	h := &history{}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		var d time.Duration
		if p != nil {
			d, err = p.ping(ctx, 900*time.Millisecond)
		} else {
			start := time.Now()
			var c net.Conn
			if c, err = e.dial(ctx, "tcp", join(ip, t.port), 900*time.Millisecond); err == nil {
				d = time.Since(start)
				c.Close()
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		h.add(d, err)
		lo, med, p95, hi := h.stats()
		loss := 100 * float64(h.lost) / float64(h.sent)
		kind := Good
		if loss >= 20 || h.lost == h.sent {
			kind = Bad
		} else if loss > 0 || p95 > 3*med+5 {
			kind = Warn
		}
		e.row(key, kind, "%-28s loss %3.0f%%  min %.1f  median %.1f  p95 %.1f  max %.1f ms  (%s)", name, loss, lo, med, p95, hi, how)
		e.row(key+"s", Plain, "  %s", h.spark(60))
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

func runTCP(ctx context.Context, e *Env, arg string) error {
	t, err := parseTarget(arg, 443)
	if err != nil {
		return err
	}
	ip, err := e.one(ctx, t.host)
	if err != nil {
		return err
	}
	h := &history{}
	for i := 1; i <= 5 && ctx.Err() == nil; i++ {
		start := time.Now()
		c, err := e.dial(ctx, "tcp", join(ip, t.port), 3*time.Second)
		d := time.Since(start)
		h.add(d, err)
		if err != nil {
			e.say(Bad, "%d  %s after %s", i, explain(err), ms(d))
			continue
		}
		e.say(Good, "%d  connected in %s from %s", i, ms(d), c.LocalAddr())
		c.Close()
	}
	if h.lost == 0 && h.sent > 0 {
		_, med, _, hi := h.stats()
		if hi > 900 {
			e.say(Warn, "One attempt took %.0f ms. A jump to about 1s or 3s means the first SYN was lost.", hi)
		} else {
			e.say(Good, "Healthy: median %.1f ms.", med)
		}
	}
	return nil
}

var commonPorts = map[int]string{21: "ftp", 22: "ssh", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 143: "imap", 179: "bgp", 389: "ldap", 443: "https", 445: "smb",
	465: "smtps", 587: "submission", 636: "ldaps", 993: "imaps", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2181: "zookeeper", 2379: "etcd", 2380: "etcd-peer",
	3000: "http-dev", 3306: "mysql", 3389: "rdp", 4317: "otlp", 5000: "registry", 5432: "postgres", 5672: "amqp", 6379: "redis", 6443: "kube-api", 8080: "http-alt",
	8443: "https-alt", 8500: "consul", 9000: "http-alt", 9090: "prometheus", 9092: "kafka", 9093: "alertmanager", 9100: "node-exporter", 9200: "elasticsearch",
	10250: "kubelet", 11211: "memcached", 15672: "rabbitmq-ui", 27017: "mongodb"}

// Service names a well-known port, or returns "".
func Service(port uint16) string { return commonPorts[int(port)] }

func parsePorts(s string) ([]int, error) {
	seen := map[int]bool{}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		a, b, isRange := strings.Cut(part, "-")
		lo, err := strconv.Atoi(a)
		hi := lo
		if err == nil && isRange {
			hi, err = strconv.Atoi(b)
		}
		if err != nil || lo < 1 || hi > 65535 || hi < lo {
			return nil, fmt.Errorf("%q is not a port or range", part)
		}
		if hi-lo >= 1024 {
			return nil, errors.New("at most 1024 ports at a time")
		}
		for p := lo; p <= hi; p++ {
			seen[p] = true
		}
	}
	if len(seen) == 0 {
		for p := range commonPorts {
			seen[p] = true
		}
	}
	if len(seen) > 1024 {
		return nil, errors.New("at most 1024 ports at a time")
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

func runPorts(ctx context.Context, e *Env, arg string) error {
	host, rest, _ := strings.Cut(arg, " ")
	t, err := parseTarget(host, 443)
	if err != nil {
		return err
	}
	ports, err := parsePorts(rest)
	if err != nil {
		return err
	}
	ip, err := e.one(ctx, t.host)
	if err != nil {
		return err
	}
	e.say(Dim, "Testing %d TCP ports", len(ports))
	type res struct {
		err error
		d   time.Duration
	}
	results := make([]res, len(ports))
	each(ctx, len(ports), 32, func(i int) {
		start := time.Now()
		c, err := e.dial(ctx, "tcp", join(ip, ports[i]), 1500*time.Millisecond)
		results[i] = res{err, time.Since(start)}
		if err == nil {
			c.Close()
		}
	})
	if ctx.Err() != nil {
		return nil
	}
	open, closed, silent := 0, 0, 0
	for i, r := range results {
		switch {
		case r.err == nil:
			open++
			e.say(Good, "%5d  open     %-14s %s", ports[i], commonPorts[ports[i]], ms(r.d))
		case strings.HasPrefix(explain(r.err), "refused"):
			closed++
		default:
			silent++
		}
	}
	e.say(Plain, "%d open, %d closed (refused), %d filtered (no answer)", open, closed, silent)
	if silent > 0 && open+closed > 0 {
		e.say(Dim, "The host answers on some ports, so the silent ones are being dropped by a firewall.")
	} else if open+closed == 0 {
		e.say(Warn, "Nothing answered at all: the host is down, or a firewall drops everything from here.")
	}
	return nil
}

// each runs fn for 0..n-1 with a limit on how many run at once.
func each(ctx context.Context, n, limit int, fn func(int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, limit)
	for i := range n {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		wg.Go(func() { defer func() { <-sem }(); fn(i) })
	}
	wg.Wait()
}

func runLAN(ctx context.Context, e *Env, arg string) error {
	var local []netip.Prefix
	err := e.in(func() error {
		addrs, err := net.InterfaceAddrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() && p.Bits() < 32 {
				local = append(local, p)
			}
		}
		return err
	})
	if err != nil {
		return err
	}
	if len(local) == 0 {
		return errors.New("this machine has no IPv4 subnet to search")
	}
	var subnet netip.Prefix
	if arg == "" {
		subnet = local[0]
		// Prefer the subnet that holds the way out.
		_ = e.in(func() error {
			if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil { // sends nothing
				defer c.Close()
				src := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
				for _, p := range local {
					if p.Addr() == src {
						subnet = p
					}
				}
			}
			return nil
		})
	} else if subnet, err = netip.ParsePrefix(arg); err != nil {
		return fmt.Errorf("%q is not a subnet such as 10.0.0.0/24", arg)
	}
	subnet = subnet.Masked()
	direct := false
	for _, p := range local {
		direct = direct || (p.Masked().Contains(subnet.Addr()) && p.Bits() <= subnet.Bits())
	}
	if !direct {
		return errors.New("only subnets this machine is directly connected to can be searched")
	}
	if subnet.Bits() < 22 {
		return fmt.Errorf("%s is too large: use a /22 or smaller", subnet)
	}
	var hosts []netip.Addr
	for a := subnet.Addr(); subnet.Contains(a); a = a.Next() {
		hosts = append(hosts, a)
	}
	if subnet.Bits() <= 30 {
		hosts = hosts[1 : len(hosts)-1] // network and broadcast addresses
	}
	e.say(Dim, "Pinging %d addresses in %s", len(hosts), subnet)
	rtt := make([]time.Duration, len(hosts))
	var denied sync.Once
	var pingErr error
	each(ctx, len(hosts), 64, func(i int) {
		p, err := e.pinger(hosts[i])
		if err != nil {
			denied.Do(func() { pingErr = err })
			return
		}
		defer p.c.Close()
		if d, err := p.ping(ctx, time.Second); err == nil {
			rtt[i] = max(d, 1)
		}
	})
	if ctx.Err() != nil {
		return nil
	}
	if pingErr != nil {
		return pingErr
	}
	var macs map[string]string
	_ = e.in(func() error { macs = neighbours(); return nil })
	found, quiet := 0, 0
	names := make([]string, len(hosts))
	each(ctx, len(hosts), 16, func(i int) {
		if (rtt[i] > 0 || macs[hosts[i].String()] != "") && e.ns == nil {
			c, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if n, err := net.DefaultResolver.LookupAddr(c, hosts[i].String()); err == nil && len(n) > 0 {
				names[i] = strings.TrimSuffix(n[0], ".")
			}
		}
	})
	for i, h := range hosts {
		mac := macs[h.String()]
		switch {
		case rtt[i] > 0:
			found++
			e.say(Good, "%-16s %-9s %-18s %s", h, ms(rtt[i]), mac, names[i])
		case mac != "":
			quiet++
			e.say(Warn, "%-16s %-9s %-18s %s", h, "no ping", mac, names[i])
		}
	}
	e.say(Plain, "%d hosts answered ping, %d more answered ARP only", found, quiet)
	return nil
}
