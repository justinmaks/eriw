// Package capture turns packets into flows, DNS/TLS/HTTP events and short
// packet summaries. Every byte here is attacker-controlled: the decoders
// bounds-check everything and keep no payload.
package capture

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"

	"github.com/justinmaks/eriw/internal/model"
)

// Link types, using pcap numbering.
const (
	linkNull     = 0
	linkEthernet = 1
	linkRaw      = 101
	linkSLL      = 113
	linkSLL2     = 276
)

type packet struct {
	proto              string
	src, dst           netip.AddrPort
	length             int
	seq, ack           uint32
	flags              byte
	window             uint16
	payload            []byte
	icmpType, icmpCode byte
	v6                 bool
	fragment           bool // not the first fragment: there are no ports to read
}

const (
	fin = 1 << iota
	syn
	rst
	psh
	ackF
)

// stripLink returns the IP packet inside a link-layer frame.
func stripLink(link int, b []byte) ([]byte, bool) {
	switch link {
	case linkNull:
		if len(b) < 4 {
			return nil, false
		}
		return b[4:], true
	case linkRaw, 12, 14, 228, 229:
		return b, true
	case linkSLL:
		if len(b) < 16 {
			return nil, false
		}
		return b[16:], true
	case linkSLL2:
		if len(b) < 20 {
			return nil, false
		}
		return b[20:], true
	case linkEthernet:
		if len(b) < 14 {
			return nil, false
		}
		et, off := binary.BigEndian.Uint16(b[12:]), 14
		for (et == 0x8100 || et == 0x88a8) && len(b) >= off+4 {
			et = binary.BigEndian.Uint16(b[off+2:])
			off += 4
		}
		if et != 0x0800 && et != 0x86dd {
			return nil, false
		}
		return b[off:], true
	}
	return nil, false
}

func decodeIP(b []byte) (p packet, ok bool) {
	if len(b) < 1 {
		return
	}
	var next byte
	var src, dst netip.Addr
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return
		}
		ihl := int(b[0]&15) * 4
		p.length = int(binary.BigEndian.Uint16(b[2:]))
		if ihl < 20 || len(b) < ihl {
			return
		}
		p.fragment = binary.BigEndian.Uint16(b[6:])&0x1fff != 0
		next = b[9]
		src, dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		// Segmentation offload leaves the total length at zero on large sends.
		if p.length == 0 {
			p.length = len(b)
		} else if p.length >= ihl && p.length < len(b) {
			b = b[:p.length] // drop Ethernet padding
		}
		b = b[ihl:]
	case 6:
		if len(b) < 40 {
			return
		}
		p.v6 = true
		p.length = 40 + int(binary.BigEndian.Uint16(b[4:]))
		next = b[6]
		src, dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		if p.length > 40 && p.length < len(b) {
			b = b[:p.length]
		}
		b = b[40:]
		for i := 0; i < 8; i++ { // extension headers, with a hard limit
			if next != 0 && next != 43 && next != 44 && next != 60 {
				break
			}
			if len(b) < 8 {
				return
			}
			n := 8
			if next == 44 {
				p.fragment = binary.BigEndian.Uint16(b[2:])&0xfff8 != 0
			} else {
				n = (int(b[1]) + 1) * 8
			}
			if len(b) < n {
				return
			}
			next, b = b[0], b[n:]
			if p.fragment {
				break
			}
		}
	default:
		return
	}
	p.src, p.dst = netip.AddrPortFrom(src, 0), netip.AddrPortFrom(dst, 0)
	ports := func() {
		p.src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(b))
		p.dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(b[2:]))
	}
	p.proto = fmt.Sprintf("ip/%d", next)
	switch {
	case next == 6:
		p.proto = "tcp"
		if p.fragment || len(b) < 20 {
			return p, true
		}
		ports()
		p.seq, p.ack = binary.BigEndian.Uint32(b[4:]), binary.BigEndian.Uint32(b[8:])
		p.flags, p.window = b[13], binary.BigEndian.Uint16(b[14:])
		if off := int(b[12]>>4) * 4; off >= 20 && off <= len(b) {
			p.payload = b[off:]
		}
	case next == 17:
		p.proto = "udp"
		if p.fragment || len(b) < 8 {
			return p, true
		}
		ports()
		p.payload = b[8:]
	case next == 1 || next == 58:
		p.proto = "icmp"
		if !p.fragment && len(b) >= 2 {
			p.icmpType, p.icmpCode = b[0], b[1]
		}
	}
	return p, true
}

func (p *packet) info() (string, bool) {
	switch p.proto {
	case "tcp":
		var f []string
		for i, n := range []string{"FIN", "SYN", "RST", "PSH", "ACK"} {
			if p.flags&(1<<i) != 0 {
				f = append(f, n)
			}
		}
		return fmt.Sprintf("%s seq=%d win=%d len=%d", strings.Join(f, ","), p.seq, p.window, len(p.payload)), p.flags&rst != 0
	case "icmp":
		return icmpText(p.v6, p.icmpType, p.icmpCode)
	}
	if p.fragment {
		return "IP fragment", false
	}
	return fmt.Sprintf("len=%d", len(p.payload)), false
}

func icmpText(v6 bool, t, code byte) (string, bool) {
	if v6 {
		switch t {
		case 1:
			return "destination unreachable", true
		case 2:
			return "packet too big (path MTU)", true
		case 3:
			return "hop limit exceeded", true
		case 128:
			return "echo request", false
		case 129:
			return "echo reply", false
		case 133, 134, 135, 136:
			return "neighbour discovery", false
		}
		return fmt.Sprintf("icmp6 type %d", t), false
	}
	switch t {
	case 0:
		return "echo reply", false
	case 8:
		return "echo request", false
	case 11:
		return "TTL exceeded", true
	case 3:
		why := map[byte]string{0: "network", 1: "host", 3: "port", 4: "fragmentation needed (path MTU)", 9: "network prohibited", 10: "host prohibited", 13: "filtered by a firewall"}[code]
		if why == "" {
			why = fmt.Sprintf("code %d", code)
		}
		return "unreachable: " + why, true
	}
	return fmt.Sprintf("icmp type %d", t), false
}

// parseHello reads a TLS ClientHello (kind 1) or ServerHello (kind 2) from the
// first segment of a record. A hello split over segments yields what fits.
func parseHello(b []byte) (kind byte, sni, alpn string, version uint16, ok bool) {
	if len(b) < 11 || b[0] != 22 || b[1] != 3 || (b[5] != 1 && b[5] != 2) {
		return
	}
	kind, ok = b[5], true
	b = b[9:]
	version = binary.BigEndian.Uint16(b)
	skip := func(n int) bool {
		if n > len(b) {
			b = nil
			return false
		}
		b = b[n:]
		return true
	}
	if !skip(34) || len(b) < 1 || !skip(1+int(b[0])) {
		return
	}
	if kind == 1 {
		if len(b) < 2 || !skip(2+int(binary.BigEndian.Uint16(b))) || len(b) < 1 || !skip(1+int(b[0])) {
			return
		}
	} else if !skip(3) {
		return
	}
	if !skip(2) {
		return
	}
	for len(b) >= 4 {
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		b = b[4:]
		if n > len(b) {
			return
		}
		e := b[:n]
		b = b[n:]
		switch typ {
		case 0:
			if len(e) >= 5 && e[2] == 0 {
				if l := int(binary.BigEndian.Uint16(e[3:])); 5+l <= len(e) {
					sni = model.Clean(string(e[5 : 5+l]))
				}
			}
		case 16:
			if len(e) >= 3 {
				if l := int(e[2]); 3+l <= len(e) {
					alpn = model.Clean(string(e[3 : 3+l]))
				}
			}
		case 43:
			if kind == 2 && len(e) == 2 {
				version = binary.BigEndian.Uint16(e)
			} else if kind == 1 {
				for i := 1; i+1 < len(e); i += 2 {
					// Ignore GREASE values (0x?a?a), which are deliberate noise.
					if v := binary.BigEndian.Uint16(e[i:]); v&0x0f0f != 0x0a0a && v > version {
						version = v
					}
				}
			}
		}
	}
	return
}

func tlsVersion(v uint16) string {
	if n, ok := map[uint16]string{0x0301: "1.0", 0x0302: "1.1", 0x0303: "1.2", 0x0304: "1.3"}[v]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", v)
}

// parseHTTP reads the first line of an HTTP/1 message. Query strings are cut:
// they routinely carry tokens.
func parseHTTP(b []byte) (method, host, path string, status int, ok bool) {
	head := string(b[:min(len(b), 2048)])
	line, rest, found := strings.Cut(head, "\r\n")
	if !found {
		return
	}
	if strings.HasPrefix(line, "HTTP/1.") {
		if len(line) < 12 {
			return "", "", "", 0, false
		}
		if _, err := fmt.Sscanf(line[8:], "%d", &status); err == nil && status >= 100 && status < 600 {
			return "", "", "", status, true
		}
		return "", "", "", 0, false
	}
	f := strings.Split(line, " ")
	if len(f) != 3 || !strings.HasPrefix(f[2], "HTTP/1.") {
		return
	}
	switch f[0] {
	case "GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS", "CONNECT", "TRACE":
	default:
		return
	}
	path, _, _ = strings.Cut(f[1], "?")
	for _, l := range strings.Split(rest, "\r\n") {
		if l == "" {
			break
		}
		if k, v, _ := strings.Cut(l, ":"); strings.EqualFold(k, "host") {
			host = strings.TrimSpace(v)
		}
	}
	return f[0], model.Clean(host), model.Clean(path), 0, true
}
