package tools

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"time"
)

type certReport struct {
	state  tls.ConnectionState
	took   time.Duration
	verify error
}

// inspect completes a handshake even when the certificate is bad, because a bad
// certificate is what people come here to look at. Nothing is sent over it.
func (e *Env) inspect(ctx context.Context, host string, ip netip.Addr, port int) (*certReport, error) {
	raw, err := e.dial(ctx, "tcp", join(ip, port), 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(8 * time.Second))
	start := time.Now()
	c := tls.Client(raw, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, NextProtos: []string{"h2", "http/1.1"}})
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	r := &certReport{state: c.ConnectionState(), took: time.Since(start)}
	if certs := r.state.PeerCertificates; len(certs) > 0 {
		pool := x509.NewCertPool()
		for _, i := range certs[1:] {
			pool.AddCert(i)
		}
		_, r.verify = certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: pool})
	}
	return r, nil
}

func runTLS(ctx context.Context, e *Env, arg string) error {
	t, err := parseTarget(arg, 443)
	if err != nil {
		return err
	}
	ip, err := e.one(ctx, t.host)
	if err != nil {
		return err
	}
	r, err := e.inspect(ctx, t.host, ip, t.port)
	if err != nil {
		return fmt.Errorf("handshake failed: %s", explain(err))
	}
	s := r.state
	kind := Good
	if s.Version < tls.VersionTLS12 {
		kind = Bad
	}
	e.say(kind, "%s  %s  in %s", tls.VersionName(s.Version), tls.CipherSuiteName(s.CipherSuite), ms(r.took))
	if s.NegotiatedProtocol != "" {
		e.say(Plain, "Application protocol: %s", s.NegotiatedProtocol)
	}
	if r.verify == nil {
		e.say(Good, "Trusted, and valid for %s", t.host)
	} else {
		e.say(Bad, "Not trusted: %v", r.verify)
	}
	for i, c := range s.PeerCertificates {
		e.say(Head, "Certificate %d of %d", i+1, len(s.PeerCertificates))
		e.say(Plain, "  Subject  %s", c.Subject)
		e.say(Plain, "  Issuer   %s", c.Issuer)
		k, text := expiry(c.NotAfter)
		e.say(k, "  Expires  %s (%s)", c.NotAfter.Format("2006-01-02 15:04 MST"), text)
		if i == 0 && len(c.DNSNames) > 0 {
			n := c.DNSNames[:min(12, len(c.DNSNames))]
			more := ""
			if len(c.DNSNames) > len(n) {
				more = fmt.Sprintf(" and %d more", len(c.DNSNames)-len(n))
			}
			e.say(Plain, "  Names    %s%s", strings.Join(n, ", "), more)
		}
	}
	if len(s.PeerCertificates) == 1 && r.verify != nil {
		e.say(Dim, "Only one certificate was sent. A missing intermediate works in browsers but fails in most programs.")
	}
	return nil
}

func expiry(at time.Time) (Kind, string) {
	days := int(time.Until(at).Hours() / 24)
	switch {
	case time.Now().After(at):
		return Bad, "expired"
	case days < 14:
		return Warn, fmt.Sprintf("%d days left", days)
	}
	return Good, fmt.Sprintf("%d days left", days)
}

type phases struct {
	dns, connect, tls, wait, body time.Duration
	status                        string
	code                          int
	proto, location, server       string
	bytes                         int64
}

func (e *Env) fetch(ctx context.Context, t target, ip netip.Addr, dns time.Duration) (*phases, error) {
	scheme := t.scheme
	if scheme == "" {
		scheme = "https"
		if t.port == 80 || t.port == 8080 {
			scheme = "http"
		}
	}
	p := &phases{dns: dns}
	tr := &http.Transport{ForceAttemptHTTP2: true, DisableKeepAlives: true, TLSHandshakeTimeout: 8 * time.Second,
		// Always the address already resolved, so one run measures one server.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return e.dial(ctx, "tcp", join(ip, t.port), 5*time.Second)
		}}
	defer tr.CloseIdleConnections()
	var c0, t0, sent time.Time
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn:           func(string) { c0 = time.Now() },
		TLSHandshakeStart: func() { t0 = time.Now(); p.connect = t0.Sub(c0) },
		TLSHandshakeDone:  func(tls.ConnectionState, error) { p.tls = time.Since(t0) },
		GotConn: func(httptrace.GotConnInfo) {
			if t0.IsZero() {
				p.connect = time.Since(c0)
			}
		},
		WroteRequest:         func(httptrace.WroteRequestInfo) { sent = time.Now() },
		GotFirstResponseByte: func() { p.wait = time.Since(sent) },
	})
	req, err := http.NewRequestWithContext(ctx, "GET", scheme+"://"+net.JoinHostPort(t.host, fmt.Sprint(t.port))+t.path, nil)
	if err != nil {
		return nil, err
	}
	if (scheme == "https" && t.port == 443) || (scheme == "http" && t.port == 80) {
		req.Host = t.host
		if strings.Contains(t.host, ":") {
			req.Host = "[" + t.host + "]"
		}
	}
	req.Header.Set("User-Agent", "eriw")
	cl := &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b0 := time.Now()
	p.bytes, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 32<<20))
	p.body = time.Since(b0)
	p.status, p.code, p.proto, p.location, p.server = resp.Status, resp.StatusCode, resp.Proto, resp.Header.Get("Location"), resp.Header.Get("Server")
	return p, nil
}

func statusKind(code int) Kind {
	if code >= 500 {
		return Bad
	} else if code >= 400 {
		return Warn
	}
	return Good
}

func runHTTP(ctx context.Context, e *Env, arg string) error {
	t, err := parseTarget(arg, 443)
	if err != nil {
		return err
	}
	start := time.Now()
	ip, err := e.one(ctx, t.host)
	if err != nil {
		return err
	}
	p, err := e.fetch(ctx, t, ip, time.Since(start))
	if err != nil {
		return fmt.Errorf("request failed: %s", explain(err))
	}
	e.say(statusKind(p.code), "%s %s", p.proto, p.status)
	if p.location != "" {
		e.say(Plain, "Redirects to %s (not followed)", p.location)
	}
	if p.server != "" {
		e.say(Dim, "Server: %s", p.server)
	}
	steps := []struct {
		name string
		d    time.Duration
	}{{"DNS", p.dns}, {"Connect", p.connect}, {"TLS", p.tls}, {"Wait", p.wait}, {"Download", p.body}}
	var total time.Duration
	worst := steps[0]
	for _, s := range steps {
		total += s.d
		if s.d > worst.d {
			worst = s
		}
	}
	const width = 50
	var at time.Duration
	for _, s := range steps {
		off, n := 0, 0
		if total > 0 {
			off, n = int(at*width/total), int(s.d*width/total)
		}
		if s.d > 0 {
			n = max(n, 1)
		}
		off = min(off, width-n)
		e.say(Plain, "  %-9s %9s  %s%s", s.name, ms(s.d), strings.Repeat(" ", off), strings.Repeat("█", n))
		at += s.d
	}
	e.say(Plain, "  %-9s %9s  %d bytes", "Total", ms(total), p.bytes)
	hint := map[string]string{"DNS": "name resolution", "Connect": "network distance to the server", "TLS": "the TLS handshake (distance, or a slow server)",
		"Wait": "the server producing its answer, not the network", "Download": "transfer size or bandwidth"}[worst.name]
	e.say(Dim, "Most of the time went to %s.", hint)
	return nil
}
