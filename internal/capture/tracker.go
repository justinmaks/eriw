package capture

import (
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/justinmaks/eriw/internal/model"
)

// Every table is bounded: capture has to survive a flood.
const (
	maxPending  = 4096
	maxFlows    = 4096
	keepFlows   = 500
	keepPackets = 200
	keepEvents  = 200
	maxNames    = 5000
	dnsTimeout  = 5 * time.Second
)

type flowKey struct {
	proto         string
	local, remote netip.AddrPort
}

// dnsKey leaves out the server on purpose. Behind a Kubernetes service the same
// query is seen twice, addressed to the service and then to the pod behind it.
type dnsKey struct {
	id        uint16
	client    netip.AddrPort
	name, typ string
}

type dnsWait struct {
	at     time.Time
	server string // who the client asked
}

// Tracker accumulates what happened between two snapshots.
type Tracker struct {
	mu     sync.Mutex
	cur    model.Capture
	flows  map[flowKey]*model.CapFlow
	dns    map[dnsKey]dnsWait
	tls    map[flowKey]model.TLSEvent
	http   map[flowKey]model.HTTPEvent
	names  map[string]string
	filter Filter
}

// Filter narrows which packets are listed. Flow totals and events still cover everything.
type Filter struct {
	Text string
}

func NewTracker() *Tracker {
	return &Tracker{flows: map[flowKey]*model.CapFlow{}, dns: map[dnsKey]dnsWait{}, tls: map[flowKey]model.TLSEvent{},
		http: map[flowKey]model.HTTPEvent{}, names: map[string]string{}}
}

func (t *Tracker) SetFilter(text string) {
	t.mu.Lock()
	t.filter.Text = strings.ToLower(text)
	t.mu.Unlock()
}

// Add processes one IP packet. out says it was leaving this machine.
func (t *Tracker) Add(at time.Time, iface string, out bool, ip []byte, wire int) {
	p, ok := decodeIP(ip)
	if !ok {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cur.Seen++
	k := flowKey{p.proto, p.dst, p.src}
	if out {
		k.local, k.remote = p.src, p.dst
	}
	f := t.flows[k]
	if f == nil && len(t.flows) < maxFlows {
		f = &model.CapFlow{Proto: p.proto, Local: k.local, Remote: k.remote}
		t.flows[k] = f
	}
	if f != nil {
		f.Packets++
		if out {
			f.TxBytes += uint64(wire)
		} else {
			f.RxBytes += uint64(wire)
		}
	}
	info, bad := p.info()
	switch {
	case p.proto == "udp" && (p.src.Port() == 53 || p.dst.Port() == 53):
		if s := t.addDNS(at, &p); s != "" {
			info = s
		}
	case p.proto == "udp" && len(p.payload) > 5 && p.payload[0]&0xc0 == 0xc0 && (p.src.Port() == 443 || p.dst.Port() == 443):
		info = "QUIC handshake " + info
	case p.proto == "tcp" && len(p.payload) > 0:
		if s := t.addTLS(at, &p); s != "" {
			info = s
		} else if s := t.addHTTP(at, &p); s != "" {
			info = s
		}
	}
	if len(t.cur.Packets) < keepPackets {
		pk := model.Packet{Time: at, Iface: iface, Out: out, Proto: p.proto, Src: p.src, Dst: p.dst, Len: wire, Info: info, Bad: bad}
		if t.filter.Text == "" || matches(&pk, t.filter.Text) {
			t.cur.Packets = append(t.cur.Packets, pk)
		}
	}
}

func matches(p *model.Packet, text string) bool {
	line := strings.ToLower(p.Iface + " " + p.Proto + " " + p.Src.String() + " " + p.Dst.String() + " " + p.Info)
	for _, w := range strings.Fields(text) {
		if !strings.Contains(line, w) {
			return false
		}
	}
	return true
}

func (t *Tracker) name(ip, name string) {
	if _, ok := t.names[ip]; ok || len(t.names) < maxNames {
		t.names[ip] = name
	}
}

func (t *Tracker) addDNS(at time.Time, p *packet) string {
	var ps dnsmessage.Parser
	h, err := ps.Start(p.payload)
	if err != nil {
		return ""
	}
	q, err := ps.Question()
	if err != nil {
		return ""
	}
	name := model.Clean(strings.TrimSuffix(q.Name.String(), "."))
	typ := strings.TrimPrefix(q.Type.String(), "Type")
	if !h.Response {
		k := dnsKey{h.ID, p.src, strings.ToLower(name), typ}
		// It also shows up on every interface it crosses; time the first.
		if _, dup := t.dns[k]; !dup && len(t.dns) < maxPending {
			t.dns[k] = dnsWait{at, p.dst.Addr().String()}
		}
		return "DNS " + typ + "? " + name
	}
	rcode := model.RCode(int(h.RCode))
	k := dnsKey{h.ID, p.dst, strings.ToLower(name), typ}
	wait, known := t.dns[k]
	delete(t.dns, k)
	ev := model.DNSEvent{Time: at, Client: p.dst.Addr().String(), Server: p.src.Addr().String(), Name: name, Type: typ, RCode: rcode}
	if known {
		ev.MS, ev.Server = float64(at.Sub(wait.at).Microseconds())/1000, wait.server
	}
	if ps.SkipAllQuestions() == nil {
		for i := 0; i < 32; i++ {
			a, err := ps.Answer()
			if err != nil {
				break
			}
			var ip netip.Addr
			switch r := a.Body.(type) {
			case *dnsmessage.AResource:
				ip = netip.AddrFrom4(r.A)
			case *dnsmessage.AAAAResource:
				ip = netip.AddrFrom16(r.AAAA)
			case *dnsmessage.CNAMEResource:
				ev.Answers = append(ev.Answers, model.Clean(strings.TrimSuffix(r.CNAME.String(), ".")))
				continue
			default:
				continue
			}
			ev.Answers = append(ev.Answers, ip.String())
			t.name(ip.String(), name)
		}
	}
	if known && len(t.cur.DNS) < keepEvents {
		t.cur.DNS = append(t.cur.DNS, ev)
	}
	return "DNS " + typ + " " + name + " → " + rcode + " " + strings.Join(ev.Answers, " ")
}

func (t *Tracker) addTLS(at time.Time, p *packet) string {
	if len(p.payload) >= 7 && p.payload[0] == 21 && p.payload[1] == 3 && p.payload[5] == 2 {
		k := flowKey{"tcp", p.dst, p.src}
		if ev, ok := t.tls[k]; ok {
			delete(t.tls, k)
			ev.Alert = alertName(p.payload[6])
			t.addTLSEvent(ev)
		}
		return "TLS fatal alert: " + alertName(p.payload[6])
	}
	kind, sni, alpn, ver, ok := parseHello(p.payload)
	if !ok {
		return ""
	}
	if kind == 1 {
		k := flowKey{"tcp", p.src, p.dst}
		if _, dup := t.tls[k]; !dup && len(t.tls) < maxPending {
			t.tls[k] = model.TLSEvent{Time: at, Client: p.src.String(), Server: p.dst.String(), SNI: sni, ALPN: alpn, Version: tlsVersion(ver)}
		}
		if sni != "" {
			t.name(p.dst.Addr().String(), sni)
		}
		return "TLS ClientHello " + sni
	}
	k := flowKey{"tcp", p.dst, p.src}
	if ev, known := t.tls[k]; known {
		delete(t.tls, k)
		ev.MS = float64(at.Sub(ev.Time).Microseconds()) / 1000
		ev.Version = tlsVersion(ver)
		t.addTLSEvent(ev)
	}
	return "TLS ServerHello " + tlsVersion(ver)
}

func (t *Tracker) addTLSEvent(ev model.TLSEvent) {
	if len(t.cur.TLS) < keepEvents {
		t.cur.TLS = append(t.cur.TLS, ev)
	}
}

func alertName(b byte) string {
	if n, ok := map[byte]string{40: "handshake_failure", 42: "bad_certificate", 45: "certificate_expired", 46: "certificate_unknown",
		48: "unknown_ca", 70: "protocol_version", 80: "internal_error", 112: "unrecognized_name", 116: "certificate_required"}[b]; ok {
		return n
	}
	return "alert " + string('0'+b/100) + string('0'+b/10%10) + string('0'+b%10)
}

func (t *Tracker) addHTTP(at time.Time, p *packet) string {
	method, host, path, status, ok := parseHTTP(p.payload)
	if !ok {
		return ""
	}
	if method != "" {
		k := flowKey{"tcp", p.src, p.dst}
		if _, dup := t.http[k]; !dup && len(t.http) < maxPending {
			t.http[k] = model.HTTPEvent{Time: at, Client: p.src.String(), Server: p.dst.String(), Method: method, Host: host, Path: path}
		}
		return "HTTP " + method + " " + host + path
	}
	k := flowKey{"tcp", p.dst, p.src}
	if ev, known := t.http[k]; known {
		delete(t.http, k)
		ev.Status, ev.MS = status, float64(at.Sub(ev.Time).Microseconds())/1000
		if len(t.cur.HTTP) < keepEvents {
			t.cur.HTTP = append(t.cur.HTTP, ev)
		}
	}
	return "HTTP " + string('0'+byte(status/100)) + string('0'+byte(status/10%10)) + string('0'+byte(status%10))
}

// Drain returns everything since the last call and starts a new interval.
func (t *Tracker) Drain(now time.Time) model.Capture {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, w := range t.dns {
		if now.Sub(w.at) > dnsTimeout {
			delete(t.dns, k)
			if len(t.cur.DNS) < keepEvents {
				t.cur.DNS = append(t.cur.DNS, model.DNSEvent{Time: w.at, Client: k.client.Addr().String(), Server: w.server,
					Name: k.name, Type: k.typ, RCode: "TIMEOUT", MS: float64(dnsTimeout.Milliseconds())})
			}
		}
	}
	for k, e := range t.tls {
		if now.Sub(e.Time) > 30*time.Second {
			delete(t.tls, k)
		}
	}
	for k, e := range t.http {
		if now.Sub(e.Time) > 60*time.Second {
			delete(t.http, k)
		}
	}
	c := t.cur
	t.cur = model.Capture{}
	for _, f := range t.flows {
		c.Flows = append(c.Flows, *f)
	}
	sort.Slice(c.Flows, func(i, j int) bool {
		return c.Flows[i].RxBytes+c.Flows[i].TxBytes > c.Flows[j].RxBytes+c.Flows[j].TxBytes
	})
	if len(c.Flows) > keepFlows {
		c.Flows = append([]model.CapFlow(nil), c.Flows[:keepFlows]...)
	}
	clear(t.flows)
	c.Names = map[string]string{}
	for _, f := range c.Flows {
		ip := f.Remote.Addr().String()
		if n := t.names[ip]; n != "" {
			c.Names[ip] = n
		}
	}
	return c
}
