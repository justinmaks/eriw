package tools

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// runCheck walks the layers bottom-up and stops describing things as broken at
// the first layer that explains the rest.
func runCheck(ctx context.Context, e *Env, arg string) error {
	t, err := parseTarget(arg, 443)
	if err != nil {
		return err
	}
	step := func(k Kind, name, f string, a ...any) {
		mark := map[Kind]string{Good: "✔", Warn: "!", Bad: "✘", Dim: "–"}[k]
		e.say(k, "%s %-6s %s", mark, name, fmt.Sprintf(f, a...))
	}
	verdict := func(k Kind, f string, a ...any) error {
		if ctx.Err() == nil {
			e.say(Head, "Verdict")
			e.say(k, f, a...)
		}
		return nil
	}
	e.say(Head, "Checking %s port %d", t.host, t.port)

	start := time.Now()
	ips, err := e.lookup(ctx, t.host)
	took := time.Since(start)
	if err != nil || len(ips) == 0 {
		step(Bad, "DNS", "%v", err)
		return verdict(Bad, "It breaks at DNS: the name does not resolve from here, so nothing was sent to the target. Use DNS lookup to compare resolvers.")
	}
	ip := ips[0]
	k := Good
	if took > 500*time.Millisecond {
		k = Warn
	}
	step(k, "DNS", "%s in %s (%d addresses)", ip, ms(took), len(ips))
	slowDNS := k == Warn

	route, err := e.route(ip)
	if err != nil {
		step(Bad, "Route", "%v", err)
		return verdict(Bad, "It breaks at routing: this machine has no route to %s.", ip)
	}
	step(Good, "Route", "%s", route)

	pinged := false
	if p, err := e.pinger(ip); err != nil {
		step(Dim, "Ping", "skipped: %v", err)
	} else {
		h := &history{}
		for i := 0; i < 3 && ctx.Err() == nil; i++ {
			h.add(p.ping(ctx, time.Second))
		}
		p.c.Close()
		_, med, _, _ := h.stats()
		switch {
		case h.lost == h.sent:
			step(Dim, "Ping", "no answer, which proves nothing: many networks block ICMP")
		case h.lost > 0:
			pinged = true
			step(Warn, "Ping", "%d of %d lost, median %.1f ms", h.lost, h.sent, med)
		default:
			pinged = true
			step(Good, "Ping", "median %.1f ms", med)
		}
	}

	start = time.Now()
	c, err := e.dial(ctx, "tcp", join(ip, t.port), 5*time.Second)
	if err != nil {
		why := explain(err)
		step(Bad, "TCP", "port %d: %s", t.port, why)
		if len(ips) > 1 {
			for _, other := range ips[1:min(len(ips), 5)] {
				if c, err := e.dial(ctx, "tcp", join(other, t.port), 3*time.Second); err == nil {
					c.Close()
					return verdict(Warn, "%s fails but %s accepts connections: one backend or address family is broken, so clients fail intermittently.", ip, other)
				}
			}
		}
		if pinged {
			return verdict(Bad, "It breaks at TCP: the host is up and answers ping, but port %d does not accept connections. Suspect the service or a firewall rule for that port.", t.port)
		}
		return verdict(Bad, "It breaks at TCP: port %d could not be reached, and ping got no answer either. Run Trace route to see how far packets get.", t.port)
	}
	step(Good, "TCP", "port %d connected in %s", t.port, ms(time.Since(start)))
	c.Close()

	useTLS := t.scheme == "https" || (t.scheme == "" && (t.port == 443 || t.port == 8443 || t.port == 6443))
	certBad := ""
	if useTLS {
		r, err := e.inspect(ctx, t.host, ip, t.port)
		if err != nil {
			step(Bad, "TLS", "%s", explain(err))
			return verdict(Bad, "It breaks at TLS: the port is open but the handshake fails. Suspect a protocol mismatch, a required client certificate, or a proxy in between.")
		}
		if r.verify != nil {
			certBad = r.verify.Error()
			step(Bad, "TLS", "certificate rejected: %s", certBad)
		} else {
			k, left := expiry(r.state.PeerCertificates[0].NotAfter)
			step(k, "TLS", "handshake in %s, certificate valid, %s", ms(r.took), left)
		}
	}

	status := 0
	if certBad == "" && (useTLS || t.scheme == "http" || t.port == 80 || t.port == 8080) {
		p, err := e.fetch(ctx, t, ip, 0)
		if err != nil {
			step(Bad, "HTTP", "%s", explain(err))
			return verdict(Bad, "The network is fine up to the server, but it did not return a valid HTTP response.")
		}
		status = p.code
		step(statusKind(p.code), "HTTP", "%s, first byte after %s", p.status, ms(p.wait))
	}

	mtuSmall := false
	if pinged {
		// The search can be slow where big packets vanish. It must not use up the
		// time and cost the reader the verdict.
		mctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		mtu, local, err := e.mtu(mctx, ip, nil)
		cancel()
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			step(Dim, "MTU", "not measured: it took too long; run Path MTU for the full search")
		} else if err != nil {
			step(Dim, "MTU", "not measured: %v", err)
		} else if mtu < local {
			mtuSmall = true
			step(Warn, "MTU", "path carries %d bytes, this machine sends up to %d", mtu, local)
		} else {
			step(Good, "MTU", "%d bytes, the full interface size", mtu)
		}
	}

	switch {
	case certBad != "":
		return verdict(Bad, "The network path works. The certificate is the problem: %s", certBad)
	case status >= 500:
		return verdict(Bad, "The network path works. The server itself is failing with HTTP %d.", status)
	case status >= 400:
		return verdict(Warn, "The network path works. The server answered HTTP %d, which is about the request, not the network.", status)
	case slowDNS:
		return verdict(Warn, "Everything works, but DNS is slow enough for users to notice.")
	case mtuSmall:
		return verdict(Warn, "Everything works. The smaller path MTU is fine unless ICMP is blocked; suspect it if large transfers hang.")
	}
	return verdict(Good, "Every step works from here.")
}

func runRoute(ctx context.Context, e *Env, arg string) error {
	t, err := parseTarget(arg, 443)
	if err != nil {
		return err
	}
	ips, err := e.lookup(ctx, t.host)
	if err != nil {
		return err
	}
	for _, ip := range ips[:min(len(ips), 8)] {
		r, err := e.route(ip)
		if err != nil {
			e.say(Bad, "%-40s %v", ip, err)
			continue
		}
		e.say(Plain, "%-40s %s", ip, r)
	}
	return nil
}

func runMTU(ctx context.Context, e *Env, arg string) error {
	t, err := parseTarget(arg, 443)
	if err != nil {
		return err
	}
	ip, err := e.one(ctx, t.host)
	if err != nil {
		return err
	}
	mtu, local, err := e.mtu(ctx, ip, func(size int, ok bool) {
		k, w := Good, "passed"
		if !ok {
			k, w = Dim, "did not pass"
		}
		e.say(k, "  %5d bytes %s", size, w)
	})
	if err != nil {
		return err
	}
	if mtu >= local {
		e.say(Good, "Path MTU is %d, the full size this machine sends.", mtu)
		return nil
	}
	e.say(Warn, "Path MTU is %d, but this machine sends up to %d.", mtu, local)
	e.say(Plain, "If large transfers hang, lower the interface MTU to %d, or allow ICMP \"fragmentation needed\" on the path.", mtu)
	return nil
}
