package collect

// Parsers for macOS command output. They carry no build tag so that they are
// tested on every platform.

import (
	"encoding/csv"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/justinmaks/eriw/internal/model"
)

// macAddr parses netstat's "10.0.0.1.443", "*.80" and "fe80::1%lo0.123" forms.
func macAddr(s string, v6 bool) netip.AddrPort {
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return netip.AddrPort{}
	}
	port, _ := strconv.ParseUint(s[i+1:], 10, 16) // "*" means any: 0
	host := s[:i]
	if host == "*" {
		if v6 {
			return netip.AddrPortFrom(netip.IPv6Unspecified(), uint16(port))
		}
		return netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(port))
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(a.Unmap().WithZone(""), uint16(port))
}

var macStates = map[string]string{"SYN_RCVD": "SYN_RECV", "FIN_WAIT_1": "FIN_WAIT1", "FIN_WAIT_2": "FIN_WAIT2", "CLOSED": "CLOSE"}

func parseMacNetstat(text string) (out []model.Conn) {
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 5 || !(strings.HasPrefix(f[0], "tcp") || strings.HasPrefix(f[0], "udp")) {
			continue
		}
		v6 := strings.Contains(f[0], "6")
		c := model.Conn{Proto: f[0][:3], Local: macAddr(f[3], v6), Remote: macAddr(f[4], v6), State: "BOUND"}
		if !c.Local.IsValid() {
			continue
		}
		rq, _ := strconv.ParseUint(f[1], 10, 32)
		sq, _ := strconv.ParseUint(f[2], 10, 32)
		c.RecvQ, c.SendQ = uint32(rq), uint32(sq)
		if c.Proto == "tcp" {
			if len(f) < 6 {
				continue
			}
			c.State = f[5]
			if s, ok := macStates[c.State]; ok {
				c.State = s
			}
			if c.State == "LISTEN" {
				c.RecvQ, c.SendQ = 0, 0 // not the backlog on macOS
			}
		} else if c.Remote.Port() != 0 {
			c.State = "CONNECTED"
		}
		out = append(out, c)
	}
	return
}

type macFlow struct {
	pid          int
	proc         string
	rx, tx       uint64
	rtt          float64
	retransBytes uint64
}

// parseNettop reads `nettop -x -n -L 1`: a CSV in which each process row is
// followed by that process's connections. Columns are found by name because
// they differ between macOS releases.
func parseNettop(text string) map[model.Key]macFlow {
	out := map[model.Key]macFlow{}
	r := csv.NewReader(strings.NewReader(text))
	r.FieldsPerRecord, r.LazyQuotes = -1, true
	rows, _ := r.ReadAll()
	if len(rows) == 0 {
		return out
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.TrimSpace(h)] = i
	}
	nameCol := 1
	if _, ok := col["time"]; !ok {
		nameCol = 0
	}
	var proc string
	var pid int
	for _, row := range rows[1:] {
		if len(row) <= nameCol {
			continue
		}
		get := func(k string) string {
			if i, ok := col[k]; ok && i < len(row) {
				return strings.TrimSpace(row[i])
			}
			return ""
		}
		kind, pair, isFlow := strings.Cut(row[nameCol], " ")
		a, b, hasPair := strings.Cut(pair, "<->")
		if !isFlow || !hasPair || !(strings.HasPrefix(kind, "tcp") || strings.HasPrefix(kind, "udp")) {
			if i := strings.LastIndexByte(row[nameCol], '.'); i > 0 {
				if n, err := strconv.Atoi(row[nameCol][i+1:]); err == nil {
					proc, pid = model.Clean(row[nameCol][:i]), n
				}
			}
			continue
		}
		v6 := strings.HasSuffix(kind, "6")
		ap := func(s string) netip.AddrPort {
			if !v6 {
				if i := strings.LastIndexByte(s, ':'); i >= 0 {
					s = s[:i] + "." + s[i+1:]
				}
			}
			return macAddr(s, v6)
		}
		f := macFlow{pid: pid, proc: proc}
		f.rx, _ = strconv.ParseUint(get("bytes_in"), 10, 64)
		f.tx, _ = strconv.ParseUint(get("bytes_out"), 10, 64)
		f.retransBytes, _ = strconv.ParseUint(get("re-tx"), 10, 64)
		f.rtt, _ = strconv.ParseFloat(strings.TrimSuffix(get("rtt_avg"), " ms"), 64)
		out[model.Key{Proto: kind[:3], Local: ap(a), Remote: ap(b)}] = f
	}
	return out
}

// parseMacIfaces reads `netstat -ibnd`. The address column is missing for some
// interfaces, so counters are located from the right.
func parseMacIfaces(text string) map[string]model.Iface {
	out := map[string]model.Iface{}
	lines := strings.Split(text, "\n")
	head := strings.Fields(lines[0])
	at := map[string]int{}
	for i, h := range head {
		at[h] = len(head) - i
	}
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) < 4 || !strings.HasPrefix(f[2], "<Link#") {
			continue
		}
		n := func(h string) uint64 {
			p, ok := at[h]
			if !ok || p > len(f) {
				return 0
			}
			v, _ := strconv.ParseUint(f[len(f)-p], 10, 64)
			return v
		}
		i := model.Iface{Name: strings.TrimSuffix(f[0], "*"), RxPackets: n("Ipkts"), RxErrs: n("Ierrs"), RxBytes: n("Ibytes"),
			TxPackets: n("Opkts"), TxErrs: n("Oerrs"), TxBytes: n("Obytes"), TxDrops: n("Drop")}
		i.MTU, _ = strconv.Atoi(f[1])
		out[i.Name] = i
	}
	return out
}

var macCounters = []struct {
	re   *regexp.Regexp
	name string
}{
	{regexp.MustCompile(`^(\d+) packets? sent$`), "TcpOutSegs"},
	{regexp.MustCompile(`^(\d+) packets? received$`), "TcpInSegs"},
	{regexp.MustCompile(`^(\d+) data packets? \(\d+ bytes?\) retransmitted$`), "TcpRetransSegs"},
	{regexp.MustCompile(`^(\d+) connection requests?$`), "TcpActiveOpens"},
	{regexp.MustCompile(`^(\d+) connection accepts?$`), "TcpPassiveOpens"},
	{regexp.MustCompile(`^(\d+) bad connection attempts?$`), "TcpAttemptFails"},
	{regexp.MustCompile(`^(\d+) listen queue overflows?$`), "TcpExtListenOverflows"},
	{regexp.MustCompile(`^(\d+) dropped due to full socket buffers$`), "UdpRcvbufErrors"},
}

func parseMacStats(text string, out map[string]uint64) {
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		for _, c := range macCounters {
			if m := c.re.FindStringSubmatch(l); m != nil {
				out[c.name], _ = strconv.ParseUint(m[1], 10, 64)
			}
		}
	}
}

func parseMacRoutes(text string, v6 bool) (out []model.Route) {
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || f[0] == "Destination" || !strings.Contains(f[2], "U") {
			continue
		}
		r := model.Route{Dst: f[0], Via: f[1], Dev: f[3], V6: v6}
		if strings.HasPrefix(r.Via, "link#") {
			r.Via = ""
		}
		out = append(out, r)
	}
	return
}

var arpRe = regexp.MustCompile(`\(([^)]+)\) at (\S+) on (\S+)`)

func parseMacArp(text string) (out []model.Neigh) {
	for _, m := range arpRe.FindAllStringSubmatch(text, -1) {
		n := model.Neigh{IP: m[1], MAC: m[2], Dev: m[3], State: "REACHABLE"}
		if n.MAC == "(incomplete)" {
			n.MAC, n.State = "", "INCOMPLETE"
		}
		out = append(out, n)
	}
	return
}

// hiddenMacStats reports whether the counters are a refusal rather than a
// reading. macOS answers users without root with zeros, and passing those on
// would make every check that relies on them report a healthy network.
func hiddenMacStats(c map[string]uint64) bool { return c["TcpInSegs"] == 0 && c["TcpOutSegs"] == 0 }
