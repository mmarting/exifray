package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	"golang.org/x/net/proxy"
	"golang.org/x/time/rate"
)

// browserTransport routes HTTPS through HTTP/2 (with Chrome TLS fingerprint)
// and falls back to HTTP/1.1 when h2 is unavailable. Plain HTTP uses h1.
type browserTransport struct {
	h2 *http2.Transport
	h1 *http.Transport
}

func (t *browserTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == "https" {
		resp, err := t.h2.RoundTrip(req)
		if err == nil {
			return resp, nil
		}
		// h2 failed, fall back to h1
		return t.h1.RoundTrip(req)
	}
	return t.h1.RoundTrip(req)
}

// utlsDialTLS returns a dial function that performs a TLS handshake using
// uTLS with Chrome's fingerprint. When forceH1 is true, only http/1.1 is
// offered in ALPN (used for h1 fallback).
func utlsDialTLS(tcpDial func(ctx context.Context, network, addr string) (net.Conn, error), forceH1, insecure bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		tcpConn, err := tcpDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}

		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}

		config := &utls.Config{
			ServerName:         host,
			InsecureSkipVerify: insecure,
		}
		if forceH1 {
			config.NextProtos = []string{"http/1.1"}
		}

		tlsConn := utls.UClient(tcpConn, config, utls.HelloChrome_Auto)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			tcpConn.Close()
			return nil, err
		}

		return tlsConn, nil
	}
}

// checkProxy refuses a proxy that cannot be used. Without it, an address with
// no scheme, such as 127.0.0.1:8080, would be a direct connection.
func checkProxy(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid proxy %q (use http://host:port or socks5://host:port)", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
		return nil
	}
	return fmt.Errorf("unsupported proxy scheme %q (use http:// or socks5://)", u.Scheme)
}

// newHTTPClient creates an http.Client with uTLS fingerprinting, optional proxy, and rate limiting.
func newHTTPClient(cfg *Config) *http.Client {
	dialer := &net.Dialer{
		Timeout:   cfg.Timeout,
		KeepAlive: 30 * time.Second,
	}

	tcpDial := dialer.DialContext
	var useHTTPProxy bool

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.Insecure {
		// Required to route through an intercepting proxy such as Burp or
		// mitmproxy, whose certificate will not chain to a public root.
		tlsConfig.InsecureSkipVerify = true
	}

	h1Transport := &http.Transport{
		TLSClientConfig:     tlsConfig,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
		DisableKeepAlives:   false,
	}

	if cfg.Proxy != "" {
		proxyURL, err := url.Parse(cfg.Proxy)
		if err == nil {
			if strings.HasPrefix(strings.ToLower(proxyURL.Scheme), "socks5") {
				// A SOCKS5 proxy only carries TCP, so the TLS handshake still
				// happens here. Dialling through it directly, rather than
				// handing it to Transport.Proxy, keeps the uTLS Chrome
				// fingerprint and HTTP/2, both of which are otherwise lost
				// the moment a proxy is configured.
				if socksDialer, derr := proxy.FromURL(proxyURL, dialer); derr == nil {
					if ctxDialer, ok := socksDialer.(proxy.ContextDialer); ok {
						tcpDial = ctxDialer.DialContext
					} else {
						tcpDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
							return socksDialer.Dial(network, addr)
						}
					}
				} else {
					useHTTPProxy = true
					h1Transport.Proxy = http.ProxyURL(proxyURL)
				}
			} else {
				// An HTTP proxy needs CONNECT, which Go performs itself; the
				// custom TLS dialer is bypassed in that path, so the browser
				// fingerprint is not available here.
				useHTTPProxy = true
				h1Transport.Proxy = http.ProxyURL(proxyURL)
			}
		}
	}

	h1Transport.DialContext = tcpDial
	h1Transport.DialTLSContext = utlsDialTLS(tcpDial, true, cfg.Insecure) // h1-only ALPN for fallback

	var transport http.RoundTripper
	if useHTTPProxy {
		transport = h1Transport
	} else {
		h2DialTLS := utlsDialTLS(tcpDial, false, cfg.Insecure)
		h2Transport := &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				return h2DialTLS(ctx, network, addr)
			},
		}
		transport = &browserTransport{h2: h2Transport, h1: h1Transport}
	}

	target := &targetTransport{base: transport, domains: cfg.Domains, headers: cfg.Headers, exclude: cfg.Exclude, archiveOnly: cfg.ArchiveOnly}
	client := &http.Client{
		Transport: target,
		// No global Timeout here, each request uses context.WithTimeout instead.
		// A global Timeout kills the entire request (including body read), which
		// causes failures on sources returning large responses (Wayback, crt.sh).
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			// A file of the target can redirect to a server of someone else,
			// which is usually out of the scope of the test.
			if !cfg.FollowExternal && target.owns(via[0].URL) && !target.owns(req.URL) {
				return errLeavesTarget
			}
			return nil
		},
	}

	if cfg.RateLimit > 0 {
		client.Transport = &rateLimitedTransport{
			base:    client.Transport,
			limiter: rate.NewLimiter(rate.Limit(cfg.RateLimit), 1),
		}
	}

	return client
}

type rateLimitedTransport struct {
	base    http.RoundTripper
	limiter *rate.Limiter
}

func (t *rateLimitedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.limiter.Wait(req.Context()); err != nil {
		return nil, err
	}
	return t.base.RoundTrip(req)
}
