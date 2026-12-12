package tools

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// These use Apple's own binaries by absolute path, and only ever pass them a
// parsed IP address, so a target cannot smuggle in options.

func (e *Env) route(ip netip.Addr) (string, error) {
	fam := "-inet"
	if ip.Is6() {
		fam = "-inet6"
	}
	out, err := exec.Command("/sbin/route", "-n", "get", fam, ip.String()).Output()
	if err != nil {
		return "", fmt.Errorf("no route to %s", ip)
	}
	f := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), ": "); ok {
			f[k] = strings.TrimSpace(v)
		}
	}
	if f["gateway"] == "" {
		return "directly connected on " + f["interface"], nil
	}
	return "via " + f["gateway"] + " on " + f["interface"], nil
}

var arpLine = regexp.MustCompile(`\(([^)]+)\) at ([0-9a-f:]+) on`)

func neighbours() map[string]string {
	out := map[string]string{}
	b, _ := exec.Command("/usr/sbin/arp", "-an").Output()
	for _, m := range arpLine.FindAllStringSubmatch(string(b), -1) {
		out[m[1]] = m[2]
	}
	return out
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
	bin := "/usr/sbin/traceroute"
	if ip.Is6() {
		bin = "/usr/sbin/traceroute6"
	}
	cmd := exec.CommandContext(ctx, bin, "-n", "-q", "3", "-w", "1", "-m", "30", ip.String())
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	for sc := bufio.NewScanner(out); sc.Scan(); {
		e.say(Plain, "%s", sc.Text())
	}
	return cmd.Wait()
}

func (e *Env) mtu(ctx context.Context, ip netip.Addr, report func(int, bool)) (int, int, error) {
	if ip.Is6() {
		return 0, 0, errors.New("IPv6 path MTU is not supported on macOS")
	}
	if ip.IsLoopback() {
		lo, err := net.InterfaceByName("lo0")
		if err != nil {
			return 0, 0, err
		}
		return lo.MTU, lo.MTU, nil // there is no path to measure
	}
	// macOS refuses to send pings above net.inet.raw.maxdgram, 8192 bytes.
	const maxPing = 8000
	local := 1500
	if c, err := net.Dial("udp4", join(ip, 9)); err == nil {
		src := c.LocalAddr().(*net.UDPAddr).IP
		c.Close()
		ifs, _ := net.Interfaces()
		for _, i := range ifs {
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.Equal(src) {
					local = min(i.MTU, maxPing)
				}
			}
		}
	}
	test := func(size int) bool {
		c, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		ok := exec.CommandContext(c, "/sbin/ping", "-D", "-c", "2", "-i", "0.2", "-t", "1", "-s", fmt.Sprint(size-28), ip.String()).Run() == nil
		if report != nil && ctx.Err() == nil {
			report(size, ok)
		}
		return ok
	}
	if test(local) {
		return local, local, nil
	}
	lo, hi := 576, local
	if !test(lo) {
		return 0, local, errors.New("the target does not answer ping, so the path MTU cannot be measured")
	}
	for hi-lo > 1 && ctx.Err() == nil {
		if mid := (lo + hi) / 2; test(mid) {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo, local, ctx.Err()
}
