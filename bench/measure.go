package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// The request measurements ask for a response of 1 KiB.
const (
	smallBody = 1024
	smallPath = "/bytes?n=1024"
)

// figures are the numbers one measurement reports, by name. Times end in
// _us (microseconds), sizes in _mib, rates in _per_second.
type figures map[string]float64

// stand is what one measurement works with: the origin, the way to it, and
// the proxy in between, if there is one. Every measurement gets a stand of
// its own with a freshly started proxy, so that peak memory belongs to that
// measurement and a proxy that got stuck cannot spoil the next one.
type stand struct {
	o      options
	origin *origin
	route  *route
	proxy  *proxy // nil for the direct baseline

	// Filled in by measured.
	window   time.Duration // how long the measured part took
	proxyCPU float64       // processor seconds the proxy used meanwhile
	ownCPU   float64       // and this program, load and origin together
}

// step is one measurement: its name, what it does, its settings, and the code.
type step struct {
	name       string
	what       string
	parameters map[string]any
	run        func(*stand, context.Context) (figures, error)
}

func steps(o options) []step {
	limit := o.timeLimit.String()
	return []step{
		{"B1", "HTTPS GET with a 1 KiB answer, one request after another on one kept-alive connection",
			map[string]any{"warmup_requests": o.warmup, "requests": o.requests, "time_limit": limit},
			(*stand).latency},
		{"B2", "the same request on many kept-alive connections at once, for a fixed time",
			map[string]any{"connections": o.connections, "duration": o.duration.String()},
			(*stand).throughput},
		{"B3-sequential", "new connections one after another, each with CONNECT, TLS handshake and one request",
			map[string]any{"connections": o.newConnections, "time_limit": limit},
			(*stand).connectionsInTurn},
		{"B3-parallel", "new connections, several being opened at the same time",
			map[string]any{"connections": o.newConnections, "at_once": o.parallel, "time_limit": limit},
			(*stand).connectionsAtOnce},
		{"B3-new-host", "first connection to host names the proxy has not seen, so that it makes a certificate for each",
			map[string]any{"hosts": o.newHosts},
			(*stand).firstContacts},
		{"B4-download", "one large response body",
			map[string]any{"mib": o.transferMiB},
			(*stand).download},
		{"B4-upload", "one large request body with a declared length",
			map[string]any{"mib": o.transferMiB},
			(*stand).upload},
		{"B5", "WebSocket over TLS: text messages echoed by the origin, one after another on one connection",
			map[string]any{"warmup_messages": o.messages / 100, "messages": o.messages, "message_bytes": o.messageBytes, "time_limit": limit},
			(*stand).echo},
	}
}

// measured runs the part of a measurement that counts, and records how long
// it took and how much processor time the proxy and this program used. The
// time is the client's; the proxy's processor time runs on until its log is
// quiet, because a proxy may log an exchange after it has passed it on.
func (s *stand) measured(part func() error) error {
	proxyBefore, ownBefore := s.proxy.cpuSeconds(), ownCPUSeconds()
	start := time.Now()
	if err := part(); err != nil {
		return err
	}
	s.window = time.Since(start)
	s.ownCPU = hundredths(ownCPUSeconds() - ownBefore)
	s.proxy.settle()
	s.proxyCPU = hundredths(s.proxy.cpuSeconds() - proxyBefore)
	return nil
}

// hundredths rounds a difference of processor times to the unit they are counted in.
func hundredths(seconds float64) float64 { return math.Round(seconds*100) / 100 }

// within gives one small exchange the stall time and no more, so that a
// stuck proxy is reported and not waited for.
func (s *stand) within(ctx context.Context, exchange func(ctx context.Context) error) error {
	limited, cancel := context.WithTimeout(ctx, s.o.stall)
	defer cancel()
	err := exchange(limited)
	if err != nil && ctx.Err() == nil && limited.Err() != nil {
		return fmt.Errorf("no complete answer within %s", s.o.stall)
	}
	return err
}

// get fetches the small response.
func (s *stand) get(ctx context.Context, c *http.Client, target string) error {
	return s.within(ctx, func(ctx context.Context) error { return fetch(ctx, c, target, smallBody) })
}

// repeat calls once up to count times, stops early at the time limit, and
// returns how long each call took.
func (s *stand) repeat(count int, what string, once func() error) ([]time.Duration, error) {
	samples := make([]time.Duration, 0, count)
	stop := time.Now().Add(s.o.timeLimit)
	for start := time.Now(); len(samples) < count && start.Before(stop); start = time.Now() {
		if err := once(); err != nil {
			return nil, fmt.Errorf("%s %d: %w", what, len(samples)+1, err)
		}
		samples = append(samples, time.Since(start))
	}
	return samples, nil
}

// inParallel runs work on n goroutines and waits for all of them. The first
// error stops the others and is the one returned.
func inParallel(ctx context.Context, n int, work func(ctx context.Context, worker int) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var wg sync.WaitGroup
	for worker := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := work(ctx, worker); err != nil {
				cancel(err)
			}
		}()
	}
	wg.Wait()
	return context.Cause(ctx)
}

// latency is B1: the time of one request when nothing else is going on.
func (s *stand) latency(ctx context.Context) (figures, error) {
	client := s.route.client()
	defer client.CloseIdleConnections()
	target := s.origin.url("localhost", smallPath)
	for i := range s.o.warmup {
		if err := s.get(ctx, client, target); err != nil {
			return nil, fmt.Errorf("warm-up request %d: %w", i+1, err)
		}
	}
	var samples []time.Duration
	err := s.measured(func() (err error) {
		samples, err = s.repeat(s.o.requests, "request", func() error { return s.get(ctx, client, target) })
		return err
	})
	if err != nil {
		return nil, err
	}
	f := spread(samples)
	s.count(f, "requests", len(samples), s.o.requests)
	s.cpuPerRequests(f, len(samples))
	// More than one connection would mean the proxy does not keep them alive,
	// and the figures would be those of new connections.
	f["connections_opened"] = float64(s.route.dials.Load())
	return f, nil
}

// throughput is B2: how many requests pass per second under load.
func (s *stand) throughput(ctx context.Context) (figures, error) {
	target := s.origin.url("localhost", smallPath)
	clients := make([]*http.Client, s.o.connections)
	for i := range clients {
		clients[i] = s.route.client()
		defer clients[i].CloseIdleConnections()
		// Connections are opened before the clock starts.
		if err := s.get(ctx, clients[i], target); err != nil {
			return nil, fmt.Errorf("opening connection %d: %w", i+1, err)
		}
	}
	samples := make([][]time.Duration, len(clients))
	err := s.measured(func() error {
		stop := time.Now().Add(s.o.duration)
		return inParallel(ctx, len(clients), func(ctx context.Context, worker int) error {
			for start := time.Now(); start.Before(stop); start = time.Now() {
				if err := s.get(ctx, clients[worker], target); err != nil {
					return fmt.Errorf("connection %d, request %d: %w", worker+1, len(samples[worker])+1, err)
				}
				samples[worker] = append(samples[worker], time.Since(start))
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	all := slices.Concat(samples...)
	f := spread(all)
	s.count(f, "requests", len(all), len(all))
	s.cpuPerRequests(f, len(all))
	f["connections_opened"] = float64(s.route.dials.Load())
	return f, nil
}

// connectOnce opens a connection of its own, sends one request over it and
// closes it again, as a client does that starts, asks and ends.
func (s *stand) connectOnce(ctx context.Context, host string) (time.Duration, error) {
	client := s.route.client()
	defer client.CloseIdleConnections()
	start := time.Now()
	err := s.get(ctx, client, s.origin.url(host, smallPath))
	return time.Since(start), err
}

// firstConnection makes the proxy create its certificate for "localhost"
// before the measured part, which is about connections to a known host.
func (s *stand) firstConnection(ctx context.Context) error {
	if _, err := s.connectOnce(ctx, "localhost"); err != nil {
		return fmt.Errorf("first connection: %w", err)
	}
	return nil
}

// connectionsInTurn is B3, one connection after another.
func (s *stand) connectionsInTurn(ctx context.Context) (figures, error) {
	if err := s.firstConnection(ctx); err != nil {
		return nil, err
	}
	var samples []time.Duration
	err := s.measured(func() (err error) {
		samples, err = s.repeat(s.o.newConnections, "connection", func() error {
			_, err := s.connectOnce(ctx, "localhost")
			return err
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	f := spread(samples)
	s.count(f, "connections", len(samples), s.o.newConnections)
	return f, nil
}

// connectionsAtOnce is B3 with several connections being opened at any moment.
func (s *stand) connectionsAtOnce(ctx context.Context) (figures, error) {
	if err := s.firstConnection(ctx); err != nil {
		return nil, err
	}
	samples := make([][]time.Duration, s.o.parallel)
	var begun atomic.Int64
	err := s.measured(func() error {
		stop := time.Now().Add(s.o.timeLimit)
		return inParallel(ctx, len(samples), func(ctx context.Context, worker int) error {
			for begun.Add(1) <= int64(s.o.newConnections) && time.Now().Before(stop) {
				took, err := s.connectOnce(ctx, "localhost")
				if err != nil {
					return fmt.Errorf("connection: %w", err)
				}
				samples[worker] = append(samples[worker], took)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	all := slices.Concat(samples...)
	f := spread(all)
	s.count(f, "connections", len(all), s.o.newConnections)
	return f, nil
}

// firstContacts is B3 for host names that are new to the proxy.
func (s *stand) firstContacts(ctx context.Context) (figures, error) {
	names := newHostNames(s.o.newHosts)
	if err := resolveToLoopback(ctx, names); err != nil {
		return nil, err
	}
	if err := s.firstConnection(ctx); err != nil {
		return nil, err
	}
	samples := make([]time.Duration, 0, len(names))
	err := s.measured(func() error {
		for _, name := range names {
			took, err := s.connectOnce(ctx, name)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			samples = append(samples, took)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	f := spread(samples)
	delete(f, "p99_us") // too few samples for it; the highest value is reported as max_us
	f["hosts"] = float64(len(samples))
	return f, nil
}

// resolveToLoopback checks that the names can be used at all. Whether they
// resolve depends on the system: some resolvers answer for everything under
// .localhost, others need the names in the hosts file.
func resolveToLoopback(ctx context.Context, names []string) error {
	for _, name := range names {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, name)
		if err != nil {
			return fmt.Errorf("%s does not resolve (%v); the names %s to %s have to point to 127.0.0.1, for example in the hosts file",
				name, err, names[0], names[len(names)-1])
		}
		for _, addr := range addrs {
			if !addr.IP.IsLoopback() {
				return fmt.Errorf("%s resolves to %s, which is not this machine", name, addr.IP)
			}
		}
	}
	return nil
}

// download is B4 towards the client.
func (s *stand) download(ctx context.Context) (figures, error) {
	return s.transfer(ctx, func(client *http.Client, size int64) error {
		return fetch(ctx, client, s.origin.url("localhost", "/bytes?n="+strconv.FormatInt(size, 10)), size)
	})
}

// upload is B4 towards the origin.
func (s *stand) upload(ctx context.Context) (figures, error) {
	return s.transfer(ctx, func(client *http.Client, size int64) error {
		return send(ctx, client, s.origin.url("localhost", "/sink"), size)
	})
}

func (s *stand) transfer(ctx context.Context, move func(client *http.Client, size int64) error) (figures, error) {
	client := s.route.client()
	defer client.CloseIdleConnections()
	// The connection and the certificate exist before the clock starts.
	if err := s.get(ctx, client, s.origin.url("localhost", smallPath)); err != nil {
		return nil, fmt.Errorf("first request: %w", err)
	}
	size := int64(s.o.transferMiB) << 20
	if err := s.measured(func() error { return move(client, size) }); err != nil {
		return nil, err
	}
	return figures{"mib": float64(s.o.transferMiB), "mib_per_second": float64(s.o.transferMiB) / s.window.Seconds()}, nil
}

// echo is B5: the round trip of one WebSocket message.
func (s *stand) echo(ctx context.Context) (figures, error) {
	var conn *wsConn
	err := s.within(ctx, func(ctx context.Context) (err error) {
		conn, err = dialWebSocket(ctx, s.route, s.origin.hostPort("localhost"), "/ws")
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("opening the WebSocket: %w", err)
	}
	defer conn.close()
	payload := block[:s.o.messageBytes]
	roundTrip := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		conn.setDeadline(time.Now().Add(s.o.stall))
		if err := conn.writeMessage(opText, payload); err != nil {
			return err
		}
		answer, err := conn.readMessage()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("no echo within %s", s.o.stall)
		}
		if err != nil {
			return err
		}
		if !bytes.Equal(answer, payload) {
			return errors.New("the echo differs from the message")
		}
		return nil
	}
	for i := range s.o.messages / 100 {
		if err := roundTrip(); err != nil {
			return nil, fmt.Errorf("warm-up message %d: %w", i+1, err)
		}
	}
	var samples []time.Duration
	err = s.measured(func() (err error) {
		samples, err = s.repeat(s.o.messages, "message", roundTrip)
		return err
	})
	if err != nil {
		return nil, err
	}
	f := spread(samples)
	s.count(f, "messages", len(samples), s.o.messages)
	return f, nil
}

// count records how many units were measured and their rate over the
// measured time, and notes when the time limit ended the run before the
// planned number was reached.
func (s *stand) count(f figures, unit string, done, planned int) {
	f[unit] = float64(done)
	f[unit+"_per_second"] = float64(done) / s.window.Seconds()
	if done < planned {
		f["stopped_at_time_limit"] = 1
	}
}

// cpuPerRequests is B6: what the proxy's work costs in processor time,
// scaled to 10,000 requests.
func (s *stand) cpuPerRequests(f figures, requests int) {
	if s.proxy != nil && requests > 0 {
		f["proxy_cpu_seconds_per_10k_requests"] = s.proxyCPU / float64(requests) * 10000
	}
}

// spread describes samples by their median, upper percentiles and maximum,
// in microseconds. It sorts the samples.
func spread(samples []time.Duration) figures {
	slices.Sort(samples)
	return figures{
		"median_us": microseconds(percentile(samples, 50)),
		"p90_us":    microseconds(percentile(samples, 90)),
		"p99_us":    microseconds(percentile(samples, 99)),
		"max_us":    microseconds(percentile(samples, 100)),
	}
}

// percentile returns the smallest sample that at least p percent of the
// sorted samples do not exceed (nearest rank).
func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(math.Ceil(p / 100 * float64(len(sorted))))
	return sorted[max(rank, 1)-1]
}

func microseconds(d time.Duration) float64 { return float64(d.Nanoseconds()) / 1e3 }
