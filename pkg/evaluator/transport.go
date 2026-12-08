package evaluator

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"runtime"
	"sync"
	"time"
)

// NewTransport constructs a direct, system-trusted transport with an
// independent root pool that callers may customize.
func NewTransport() *http.Transport {
	transport := newDirectTransport()
	transport.TLSClientConfig.RootCAs = clonedTrustedRoots()
	return transport
}

func newDirectTransport() *http.Transport {
	return &http.Transport{
		Proxy:       nil,
		DialContext: (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		// GODEBUG=http2debug logs authorization headers.
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

func newJudgeTransport() *http.Transport {
	if runtime.GOOS != "linux" {
		return NewTransport()
	}
	transport := newDirectTransport()
	var roots *x509.CertPool
	startRoots := sync.OnceValue(func() <-chan struct{} {
		ready := make(chan struct{})
		go func() {
			roots = clonedTrustedRoots()
			close(ready)
		}()
		return ready
	})

	// Delay trust-root loading until the first HTTPS dial and let it run
	// alongside TCP setup. A TLS handshake still requires the installed roots.
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		cfg := transport.TLSClientConfig.Clone()
		var rootsReady <-chan struct{}
		if cfg.RootCAs == nil {
			rootsReady = startRoots()
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
		conn, err := transport.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if transport.TLSHandshakeTimeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, transport.TLSHandshakeTimeout)
			defer cancel()
		}
		if rootsReady != nil {
			select {
			case <-rootsReady:
				cfg.RootCAs = roots
			case <-ctx.Done():
				conn.Close()
				return nil, ctx.Err()
			}
		}
		tlsConn := tls.Client(conn, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return transport
}
