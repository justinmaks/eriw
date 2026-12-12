package capture

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"golang.org/x/net/dns/dnsmessage"
)

var (
	cli = net.IP{10, 0, 0, 1}
	srv = net.IP{10, 0, 0, 2}
	t0  = time.Unix(1_700_000_000, 0)
)

// ipPacket is built by gopacket, an implementation independent of ours.
func ipPacket(t testing.TB, src, dst net.IP, l4 gopacket.SerializableLayer, payload []byte) []byte {
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: src, DstIP: dst}
	switch l := l4.(type) {
	case *layers.TCP:
		ip.Protocol = layers.IPProtocolTCP
		l.SetNetworkLayerForChecksum(ip)
	case *layers.UDP:
		ip.Protocol = layers.IPProtocolUDP
		l.SetNetworkLayerForChecksum(ip)
	}
	b := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, l4, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func dnsMsg(t testing.TB, name string, resp bool, rc dnsmessage.RCode) []byte {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, Response: resp, RCode: rc}, Questions: []dnsmessage.Question{q}}
	if resp && rc == 0 {
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}, Body: &dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}}}}
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDNS(t *testing.T) {
	tr := NewTracker()
	q := ipPacket(t, cli, srv, &layers.UDP{SrcPort: 4000, DstPort: 53}, dnsMsg(t, "api.example.com.", false, 0))
	tr.Add(t0, "eth0", true, q, len(q))
	tr.Add(t0.Add(time.Millisecond), "veth0", true, q, len(q)) // same query, second interface
	pod := net.IP{10, 1, 0, 9}                                 // and again after service NAT
	q2 := ipPacket(t, cli, pod, &layers.UDP{SrcPort: 4000, DstPort: 53}, dnsMsg(t, "api.example.com.", false, 0))
	tr.Add(t0.Add(time.Millisecond), "veth1", true, q2, len(q2))
	r2 := ipPacket(t, pod, cli, &layers.UDP{SrcPort: 53, DstPort: 4000}, dnsMsg(t, "api.example.com.", true, 0))
	tr.Add(t0.Add(20*time.Millisecond), "veth1", false, r2, len(r2))
	r := ipPacket(t, srv, cli, &layers.UDP{SrcPort: 53, DstPort: 4000}, dnsMsg(t, "api.example.com.", true, 0))
	tr.Add(t0.Add(20*time.Millisecond), "eth0", false, r, len(r))
	c := tr.Drain(t0.Add(time.Second))
	if len(c.DNS) != 1 || c.DNS[0].MS != 20 || c.DNS[0].RCode != "NOERROR" || c.DNS[0].Server != "10.0.0.2" || c.DNS[0].Answers[0] != "1.2.3.4" {
		t.Fatalf("%+v", c.DNS)
	}
	tr.Add(t0, "eth0", true, q, len(q))
	if c = tr.Drain(t0.Add(6 * time.Second)); len(c.DNS) != 1 || c.DNS[0].RCode != "TIMEOUT" {
		t.Fatalf("unanswered query: %+v", c.DNS)
	}
}

// TestTLS feeds a ClientHello produced by the real TLS stack.
func TestTLS(t *testing.T) {
	a, b := net.Pipe()
	go tls.Client(a, &tls.Config{ServerName: "shop.example.com", NextProtos: []string{"h2"}}).Handshake()
	buf := make([]byte, 8192)
	n, _ := b.Read(buf)
	b.Close()
	kind, sni, alpn, ver, ok := parseHello(buf[:n])
	if !ok || kind != 1 || sni != "shop.example.com" || alpn != "h2" || tlsVersion(ver) != "1.3" {
		t.Fatal(kind, sni, alpn, ver, ok)
	}
}

func TestHTTPDropsQuery(t *testing.T) {
	m, host, path, _, ok := parseHTTP([]byte("GET /login?token=secret HTTP/1.1\r\nHost: x.test\r\n\r\n"))
	if !ok || m != "GET" || host != "x.test" || path != "/login" {
		t.Fatal(m, host, path, ok)
	}
	if _, _, _, st, ok := parseHTTP([]byte("HTTP/1.1 503 Service Unavailable\r\n\r\n")); !ok || st != 503 {
		t.Fatal(st, ok)
	}
}

// TestHTTPExchange follows one request and its answer through the tracker.
func TestHTTPExchange(t *testing.T) {
	tr := NewTracker()
	q := ipPacket(t, cli, srv, &layers.TCP{SrcPort: 5000, DstPort: 8080, ACK: true, PSH: true}, []byte("GET /pay?card=4111 HTTP/1.1\r\nHost: x.test\r\n\r\n"))
	tr.Add(t0, "lo", false, q, len(q))
	r := ipPacket(t, srv, cli, &layers.TCP{SrcPort: 8080, DstPort: 5000, ACK: true, PSH: true}, []byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
	tr.Add(t0.Add(7*time.Millisecond), "lo", false, r, len(r))
	c := tr.Drain(t0.Add(time.Second))
	if len(c.HTTP) != 1 || c.HTTP[0].Status != 502 || c.HTTP[0].MS != 7 || c.HTTP[0].Path != "/pay" {
		t.Fatalf("%+v %+v", c.HTTP, c.Packets)
	}
}

func TestEscapeSequencesNeverSurvive(t *testing.T) {
	_, host, path, _, _ := parseHTTP([]byte("GET /\x1b[2Jx HTTP/1.1\r\nHost: \x1b]0;pwn\x07\r\n\r\n"))
	if strings.ContainsAny(host+path, "\x1b\x07") {
		t.Fatalf("%q %q", host, path)
	}
}

func TestPcapTimeline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.pcap")
	f, _ := os.Create(path)
	w := pcapgo.NewWriter(f)
	w.WriteFileHeader(65535, layers.LinkTypeRaw)
	put := func(ms int, out bool, tcp layers.TCP, payload string) {
		src, dst := cli, srv
		tcp.SrcPort, tcp.DstPort = 5000, 443
		if !out {
			src, dst = srv, cli
			tcp.SrcPort, tcp.DstPort = 443, 5000
		}
		tcp.Window = 1000
		b := ipPacket(t, src, dst, &tcp, []byte(payload))
		w.WritePacket(gopacket.CaptureInfo{Timestamp: t0.Add(time.Duration(ms) * time.Millisecond), CaptureLength: len(b), Length: len(b)}, b)
	}
	put(0, true, layers.TCP{SYN: true, Seq: 100}, "")
	put(30, false, layers.TCP{SYN: true, ACK: true, Seq: 500, Ack: 101}, "")
	put(31, true, layers.TCP{ACK: true, Seq: 101, Ack: 501}, "")
	put(40, true, layers.TCP{ACK: true, Seq: 101, Ack: 501}, "hello")
	put(340, true, layers.TCP{ACK: true, Seq: 101, Ack: 501}, "hello") // retransmission
	put(340, true, layers.TCP{ACK: true, Seq: 101, Ack: 501}, "hello") // same packet, second interface
	put(370, false, layers.TCP{ACK: true, Seq: 501, Ack: 106}, "")
	put(5000, true, layers.TCP{ACK: true, Seq: 105, Ack: 501}, "x") // keepalive
	f.Close()

	fr, err := ReadPcap(path, netip.MustParseAddr("10.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(fr) != 6 {
		t.Fatalf("%d frames for 5 seconds", len(fr))
	}
	c := fr[0].Conns[0]
	if c.State != "ESTABLISHED" || c.RTT != 30 || c.Retrans != 1 || c.Inbound {
		t.Errorf("%+v", c)
	}
	if last := fr[5].Conns[0]; last.Retrans != 1 {
		t.Errorf("keepalive counted as retransmission: %+v", last)
	}
}

func TestLimits(t *testing.T) {
	tr := NewTracker()
	for i := 0; i < 20000; i++ {
		b := ipPacket(t, net.IP{11, 0, byte(i >> 8), byte(i)}, srv, &layers.TCP{SrcPort: 1, DstPort: 2, SYN: true}, nil)
		tr.Add(t0, "e", false, b, len(b))
	}
	if len(tr.flows) > maxFlows {
		t.Fatal(len(tr.flows))
	}
	if c := tr.Drain(t0); len(c.Flows) > keepFlows || len(c.Packets) > keepPackets || c.Seen != 20000 {
		t.Fatal(len(c.Flows), len(c.Packets), c.Seen)
	}
}

func FuzzPacket(f *testing.F) {
	f.Add(1, ipPacket(f, cli, srv, &layers.UDP{SrcPort: 53, DstPort: 53}, dnsMsg(f, "a.b.", true, 0)))
	f.Add(101, ipPacket(f, cli, srv, &layers.TCP{SrcPort: 1, DstPort: 443}, []byte("\x16\x03\x01\x00\x05\x01\x00\x00\x01\x03\x03")))
	f.Add(101, ipPacket(f, cli, srv, &layers.TCP{SrcPort: 1, DstPort: 80}, []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")))
	v6 := make([]byte, 60)
	v6[0], v6[6] = 0x60, 44
	binary.BigEndian.PutUint16(v6[4:], 20)
	f.Add(101, v6)
	f.Fuzz(func(t *testing.T, link int, b []byte) {
		tr := NewTracker()
		for _, l := range []int{link, linkRaw, linkEthernet, linkSLL, linkSLL2, linkNull} {
			if ip, ok := stripLink(l, b); ok {
				tr.Add(t0, "x", false, ip, len(ip))
			}
		}
		for _, p := range tr.Drain(t0.Add(time.Minute)).Packets {
			for _, r := range p.Info {
				if r < 0x20 || r == 0x7f {
					t.Fatalf("control character in %q", p.Info)
				}
			}
		}
	})
}
