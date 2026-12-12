package collect

import (
	"bufio"
	"regexp"
	"strconv"
	"strings"
)

// parseNstat reads /proc/net/snmp and /proc/net/netstat, where each protocol has a
// header line of names followed by a line of values, into nstat-style names.
func parseNstat(text string, out map[string]uint64) {
	lines := strings.Split(text, "\n")
	for i := 0; i+1 < len(lines); i += 2 {
		names, vals := strings.Fields(lines[i]), strings.Fields(lines[i+1])
		if len(names) < 2 || len(vals) < 2 || names[0] != vals[0] {
			continue
		}
		prefix := strings.TrimSuffix(names[0], ":")
		for j := 1; j < len(names) && j < len(vals); j++ {
			// Some values are legitimately -1 (TcpMaxConn); those are not counters.
			if v, err := strconv.ParseUint(vals[j], 10, 64); err == nil {
				out[prefix+names[j]] = v
			}
		}
	}
}

// parseSnmp6 reads /proc/net/snmp6: one "name value" pair per line.
func parseSnmp6(text string, out map[string]uint64) {
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) == 2 {
			if v, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				out[f[0]] = v
			}
		}
	}
}

// parseSoftnet sums the dropped and time_squeeze columns over all CPUs.
func parseSoftnet(text string) (dropped, squeezed uint64) {
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		d, _ := strconv.ParseUint(f[1], 16, 64)
		s, _ := strconv.ParseUint(f[2], 16, 64)
		dropped += d
		squeezed += s
	}
	return
}

// parseConntrackStat sums the per-CPU columns that mean a packet was dropped.
func parseConntrackStat(text string) (drops uint64) {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) < 2 {
		return 0
	}
	head := strings.Fields(lines[0])
	for _, l := range lines[1:] {
		for i, v := range strings.Fields(l) {
			if i < len(head) && (head[i] == "drop" || head[i] == "early_drop" || head[i] == "insert_failed") {
				n, _ := strconv.ParseUint(v, 16, 64)
				drops += n
			}
		}
	}
	return
}

// parseSockstat flattens /proc/net/sockstat into keys such as "TCP.tw".
func parseSockstat(text string) map[string]uint64 {
	out := map[string]uint64{}
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		for i := 1; i+1 < len(f); i += 2 {
			v, _ := strconv.ParseUint(f[i+1], 10, 64)
			out[strings.TrimSuffix(f[0], ":")+"."+f[i]] = v
		}
	}
	return out
}

type devCounters struct{ rxBytes, rxDrop, txBytes, txDrop uint64 }

// parseNetDev sums /proc/<pid>/net/dev over everything except loopback.
func parseNetDev(text string) (t devCounters) {
	for _, l := range strings.Split(text, "\n") {
		name, rest, ok := strings.Cut(l, ":")
		f := strings.Fields(rest)
		if !ok || strings.TrimSpace(name) == "lo" || len(f) < 12 {
			continue
		}
		n := func(i int) uint64 { v, _ := strconv.ParseUint(f[i], 10, 64); return v }
		t.rxBytes += n(0)
		t.rxDrop += n(3)
		t.txBytes += n(8)
		t.txDrop += n(11)
	}
	return
}

func parseResolv(text string) (servers, search, options []string) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			servers = append(servers, f[1])
		case "search", "domain":
			search = f[1:]
		case "options":
			options = append(options, f[1:]...)
		}
	}
	return
}

var (
	containerRe = regexp.MustCompile(`[0-9a-f]{64}`)
	podUIDRe    = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12}|[0-9a-f]{32})`)
)

// parseCgroup extracts the container ID and pod UID from /proc/<pid>/cgroup.
// It covers Docker, containerd and CRI-O, with either cgroup driver.
func parseCgroup(text string) (container, podUID string) {
	for _, l := range strings.Split(text, "\n") {
		if ids := containerRe.FindAllString(l, -1); container == "" && len(ids) > 0 {
			container = ids[len(ids)-1]
		}
		if m := podUIDRe.FindStringSubmatch(l); podUID == "" && m != nil {
			podUID = strings.ReplaceAll(m[1], "_", "-")
		}
	}
	return
}

// parseContainerLog splits a /var/log/containers file name:
// <pod>_<namespace>_<container>-<id>.log
func parseContainerLog(name string) (pod, ns, container, id string, ok bool) {
	parts := strings.SplitN(strings.TrimSuffix(name, ".log"), "_", 3)
	if len(parts) != 3 {
		return
	}
	i := strings.LastIndexByte(parts[2], '-')
	if i < 0 || len(parts[2])-i-1 != 64 {
		return
	}
	return parts[0], parts[1], parts[2][:i], parts[2][i+1:], true
}
