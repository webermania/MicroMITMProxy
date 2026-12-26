package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

// route is the way to the origin: straight, or through the proxy. Everything
// the client side does goes through dial, so the direct baseline runs the
// same code minus the CONNECT exchange.
type route struct {
	proxyAddr string         // empty for the direct baseline
	roots     *x509.CertPool // the authority behind what the client sees
	dials     atomic.Int64   // connections opened so far
}

// dial opens a TLS connection to the origin and returns it after the handshake.
func (r *route) dial(ctx context.Context, hostPort string) (*tls.Conn, error) {
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, err
	}
	target := hostPort
	if r.proxyAddr != "" {
		target = r.proxyAddr
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	if r.proxyAddr != "" {
		if err := openTunnel(ctx, conn, hostPort); err != nil {
			conn.Close()
			return nil, err
		}
	}
	// HTTP/1.1 is the only protocol offered, to the proxy and to the origin
	// alike, so that all subjects are compared on the same protocol.
	secure := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: r.roots, NextProtos: []string{"http/1.1"}})
	if err := secure.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	r.dials.Add(1)
	return secure, nil
}

// openTunnel asks the proxy for a tunnel to hostPort, the way browsers do.
func openTunnel(ctx context.Context, conn net.Conn, hostPort string) error {
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
		defer conn.SetDeadline(time.Time{})
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hostPort, hostPort); err != nil {
		return err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("answer to CONNECT: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("answer to CONNECT: %s", resp.Status)
	}
	if reader.Buffered() > 0 {
		// The client speaks first inside the tunnel; bytes here would be lost to the handshake.
		return errors.New("the proxy sent data right after its answer to CONNECT")
	}
	return nil
}

// client returns an HTTP client with one connection of its own, kept alive
// between requests.
func (r *route) client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return r.dial(ctx, addr)
		},
		MaxIdleConnsPerHost: 1,
		DisableCompression:  true,
	}}
}

// fetch sends a GET and reads the answer to its end; want is the body length expected.
func fetch(ctx context.Context, c *http.Client, target string, want int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		return fmt.Errorf("after %d of %d bytes: %w", n, want, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %s", resp.Status)
	}
	if n != want {
		return fmt.Errorf("body of %d bytes, expected %d", n, want)
	}
	return nil
}

// send posts size bytes with a declared length, as a file upload does, and
// checks that the origin received all of them.
func send(ctx context.Context, c *http.Client, target string, size int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, io.LimitReader(filler{}, size))
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %s", resp.Status)
	}
	if string(answer) != strconv.FormatInt(size, 10) {
		return fmt.Errorf("the origin received %q of %d bytes", answer, size)
	}
	return nil
}
