package tools

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/justinmaks/eriw/internal/model"
)

func readSmall(f *os.File) (string, error) {
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	return string(b), err
}

type resolvConf struct {
	servers, search []string
	ndots           int
}

func (e *Env) resolvConf() (resolvConf, error) {
	rc := resolvConf{ndots: 1}
	text, err := e.file("etc/resolv.conf")
	if err != nil {
		return rc, fmt.Errorf("read /etc/resolv.conf: %w", err)
	}
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			if _, err := netip.ParseAddr(f[1]); err == nil && len(rc.servers) < 3 {
				rc.servers = append(rc.servers, f[1])
			}
		case "search", "domain":
			rc.search = f[1:min(len(f), 7)]
		case "options":
			for _, o := range f[1:] {
				if v, ok := strings.CutPrefix(o, "ndots:"); ok {
					if n, err := strconv.Atoi(v); err == nil {
						rc.ndots = min(max(n, 0), 15)
					}
				}
			}
		}
	}
	if len(rc.servers) == 0 {
		rc.servers = []string{"127.0.0.1"}
	}
	return rc, nil
}

// candidates lists the names a resolver library would try, in order.
func (rc resolvConf) candidates(name string) []string {
	if strings.HasSuffix(name, ".") {
		return []string{name}
	}
	var out []string
	for _, s := range rc.search {
		out = append(out, name+"."+strings.Trim(s, ".")+".")
	}
	if strings.Count(name, ".") >= rc.ndots {
		return append([]string{name + "."}, out...)
	}
	return append(out, name+".")
}

type answer struct {
	rcode string
	ips   []netip.Addr
	lines []string
	took  time.Duration
}

// query sends one question over UDP, retrying over TCP if the answer is cut short.
func (e *Env) query(ctx context.Context, server, name string, typ dnsmessage.Type) (answer, error) {
	a, truncated, err := e.ask(ctx, "udp", server, name, typ)
	if err == nil && truncated {
		a, _, err = e.ask(ctx, "tcp", server, name, typ)
	}
	return a, err
}

func (e *Env) ask(ctx context.Context, network, server, name string, typ dnsmessage.Type) (a answer, truncated bool, err error) {
	qn, err := dnsmessage.NewName(name)
	if err != nil {
		return a, false, fmt.Errorf("%q is not a valid DNS name", name)
	}
	var id [2]byte
	if _, err = rand.Read(id[:]); err != nil {
		return
	}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qn, Type: typ, Class: dnsmessage.ClassINET}}}
	pkt, err := msg.Pack()
	if err != nil {
		return a, false, fmt.Errorf("%q is not a valid DNS name", name)
	}
	if !strings.Contains(server, "]:") && strings.Count(server, ":") != 1 {
		server = net.JoinHostPort(strings.Trim(server, "[]"), "53")
	}
	start := time.Now()
	c, err := e.dial(ctx, network, server, 3*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	c.SetDeadline(start.Add(3 * time.Second))
	if network == "tcp" {
		pkt = append(binary.BigEndian.AppendUint16(nil, uint16(len(pkt))), pkt...)
	}
	if _, err = c.Write(pkt); err != nil {
		return
	}
	buf := make([]byte, 65535)
	for {
		n := 0
		if network == "tcp" {
			if _, err = io.ReadFull(c, buf[:2]); err == nil {
				n = int(binary.BigEndian.Uint16(buf))
				_, err = io.ReadFull(c, buf[:n])
			}
		} else {
			n, err = c.Read(buf)
		}
		if err != nil {
			return
		}
		var m dnsmessage.Message
		// Ignore anything that is not the answer to this exact question.
		if m.Unpack(buf[:n]) != nil || m.ID != msg.ID || !m.Response || len(m.Questions) != 1 || !strings.EqualFold(m.Questions[0].Name.String(), name) {
			if network == "tcp" {
				return a, false, errors.New("malformed answer")
			}
			continue
		}
		a.took, a.rcode, truncated = time.Since(start), model.RCode(int(m.RCode)), m.Truncated
		for _, r := range m.Answers {
			ttl := fmt.Sprintf("ttl %ds", r.Header.TTL)
			switch b := r.Body.(type) {
			case *dnsmessage.AResource:
				ip := netip.AddrFrom4(b.A)
				a.ips = append(a.ips, ip)
				a.lines = append(a.lines, fmt.Sprintf("A      %-40s %s", ip, ttl))
			case *dnsmessage.AAAAResource:
				ip := netip.AddrFrom16(b.AAAA)
				a.ips = append(a.ips, ip)
				a.lines = append(a.lines, fmt.Sprintf("AAAA   %-40s %s", ip, ttl))
			case *dnsmessage.CNAMEResource:
				a.lines = append(a.lines, fmt.Sprintf("CNAME  %-40s %s", b.CNAME, ttl))
			case *dnsmessage.MXResource:
				a.lines = append(a.lines, fmt.Sprintf("MX     %-40s %s", fmt.Sprint(b.Pref, " ", b.MX), ttl))
			case *dnsmessage.NSResource:
				a.lines = append(a.lines, fmt.Sprintf("NS     %-40s %s", b.NS, ttl))
			case *dnsmessage.PTRResource:
				a.lines = append(a.lines, fmt.Sprintf("PTR    %-40s %s", b.PTR, ttl))
			case *dnsmessage.TXTResource:
				a.lines = append(a.lines, fmt.Sprintf("TXT    %q %s", strings.Join(b.TXT, ""), ttl))
			case *dnsmessage.SRVResource:
				a.lines = append(a.lines, fmt.Sprintf("SRV    %-40s %s", fmt.Sprintf("%s:%d prio %d weight %d", b.Target, b.Port, b.Priority, b.Weight), ttl))
			case *dnsmessage.SOAResource:
				a.lines = append(a.lines, fmt.Sprintf("SOA    %s serial %d %s", b.NS, b.Serial, ttl))
			}
		}
		return
	}
}

// lookup resolves a name the way a program in the chosen namespace would.
func (e *Env) lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(name); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if e.ns == nil {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		for i := range ips {
			ips[i] = ips[i].Unmap()
		}
		return v4First(ips), err
	}
	if hosts, err := e.file("etc/hosts"); err == nil {
		for _, l := range strings.Split(hosts, "\n") {
			l, _, _ = strings.Cut(l, "#")
			if f := strings.Fields(l); len(f) > 1 && slices.Contains(f[1:], name) {
				if ip, err := netip.ParseAddr(f[0]); err == nil {
					return []netip.Addr{ip.Unmap()}, nil
				}
			}
		}
	}
	rc, err := e.resolvConf()
	if err != nil {
		return nil, err
	}
	var last error
	for _, n := range rc.candidates(name) {
		for _, s := range rc.servers {
			var ips []netip.Addr
			answered := false
			for _, t := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
				a, err := e.query(ctx, s, n, t)
				if err != nil {
					last = fmt.Errorf("resolver %s: %s", s, explain(err))
					continue
				}
				answered = answered || a.rcode == "NOERROR" || a.rcode == "NXDOMAIN"
				ips = append(ips, a.ips...)
			}
			if len(ips) > 0 {
				return v4First(ips), nil
			}
			if answered {
				break // a real "no such name": the next resolver would say the same
			}
		}
	}
	if last == nil {
		last = fmt.Errorf("no such host: %s", name)
	}
	return nil, last
}

func v4First(ips []netip.Addr) []netip.Addr {
	slices.SortStableFunc(ips, func(a, b netip.Addr) int { return a.BitLen() - b.BitLen() })
	return ips
}

func (e *Env) one(ctx context.Context, host string) (netip.Addr, error) {
	ips, err := e.lookup(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("no address for %s", host)
	}
	if host != ips[0].String() {
		e.say(Dim, "%s is %s", host, ips[0])
	}
	return ips[0], nil
}

var dnsTypes = map[string]dnsmessage.Type{"A": dnsmessage.TypeA, "AAAA": dnsmessage.TypeAAAA, "CNAME": dnsmessage.TypeCNAME, "MX": dnsmessage.TypeMX,
	"NS": dnsmessage.TypeNS, "TXT": dnsmessage.TypeTXT, "SRV": dnsmessage.TypeSRV, "PTR": dnsmessage.TypePTR, "SOA": dnsmessage.TypeSOA}

func reverseName(ip netip.Addr) string {
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0])
	}
	var sb strings.Builder
	b := ip.As16()
	for i := 15; i >= 0; i-- {
		fmt.Fprintf(&sb, "%x.%x.", b[i]&15, b[i]>>4)
	}
	return sb.String() + "ip6.arpa."
}

func runDNS(ctx context.Context, e *Env, arg string) error {
	var name string
	var server string
	types := []string{"A", "AAAA"}
	for _, w := range strings.Fields(arg) {
		if s, ok := strings.CutPrefix(w, "@"); ok {
			server = s
		} else if _, ok := dnsTypes[strings.ToUpper(w)]; ok && name != "" {
			types = []string{strings.ToUpper(w)}
		} else {
			name = w
		}
	}
	if name == "" {
		return errors.New("enter a name first")
	}
	rc, err := e.resolvConf()
	if err != nil && server == "" {
		return err
	}
	if server != "" {
		if _, err := netip.ParseAddr(server); err != nil {
			return fmt.Errorf("the server after @ must be an IP address, not %q", server)
		}
		rc.servers = []string{server}
	}
	names := rc.candidates(name)
	if ip, err := netip.ParseAddr(name); err == nil {
		names, types = []string{reverseName(ip)}, []string{"PTR"}
	} else if len(names) > 1 {
		e.say(Dim, "ndots:%d and %d search domains: up to %d names are tried in order", rc.ndots, len(rc.search), len(names))
	}
	results := map[string][]string{}
	for _, s := range rc.servers {
		e.say(Head, "Resolver %s", s)
	names:
		for _, n := range names {
			for _, t := range types {
				a, err := e.query(ctx, s, n, dnsTypes[t])
				if ctx.Err() != nil {
					return nil
				}
				if err != nil {
					e.say(Bad, "  %-5s %s  %s", t, n, explain(err))
					break names // this resolver is not answering; do not wait for each name
				}
				kind := Good
				if a.rcode == "SERVFAIL" || a.rcode == "REFUSED" {
					kind = Bad
				} else if a.rcode != "NOERROR" || a.took > 500*time.Millisecond {
					kind = Warn
				}
				e.say(kind, "  %-5s %s  %s in %s, %d answers", t, n, a.rcode, ms(a.took), len(a.lines))
				for _, l := range a.lines {
					e.say(Plain, "        %s", l)
				}
				if len(a.lines) > 0 {
					for _, ip := range a.ips {
						results[s] = append(results[s], ip.String())
					}
					if t == types[len(types)-1] {
						break names
					}
				}
			}
			if len(results[s]) > 0 {
				break
			}
		}
		slices.Sort(results[s])
	}
	if len(rc.servers) > 1 {
		same := true
		for _, s := range rc.servers[1:] {
			same = same && slices.Equal(results[s], results[rc.servers[0]])
		}
		if same {
			e.say(Good, "All %d resolvers agree.", len(rc.servers))
		} else {
			e.say(Warn, "Resolvers gave different addresses. That is normal for load-balanced names, and a fault for internal ones.")
		}
	}
	return nil
}
