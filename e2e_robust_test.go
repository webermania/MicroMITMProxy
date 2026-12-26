// Robustness tests. Three requirements stand behind them: the proxy has to run for
// long periods, it has to carry every kind of connection that a client such as
// Microsoft Teams opens (HTTPS, long-lived WebSockets, long polling, tunnels that
// carry something other than HTTP), and it has to behave sensibly when something
// fails. Same black-box rules and the same name prefixes as in e2e_test.go.
package main_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// procStats is what the operating system reports about the proxy process.
type procStats struct {
	rssKB   int // resident memory now
	peakKB  int // highest resident memory so far
	fds     int // open file descriptors (sockets, pipes)
	threads int
}

func (s procStats) String() string {
	return fmt.Sprintf("memory %d MiB (peak %d MiB), %d descriptors, %d threads", s.rssKB/1024, s.peakKB/1024, s.fds, s.threads)
}

func needProc(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc, Linux only")
	}
}

// stats adds up the proxy process and the processes it started. Our proxy is one
// process; a proxy that stands in for it in a comparison may be several (a loader
// and the program itself). The small helpers of the adapter script are left out.
func (p *proxyProcess) stats() procStats {
	var s procStats
	for _, pid := range processTree(p.cmd.Process.Pid) {
		data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			n, _ := strconv.Atoi(f[1])
			switch f[0] {
			case "VmRSS:":
				s.rssKB += n
			case "VmHWM:":
				s.peakKB += n
			case "Threads:":
				s.threads += n
			}
		}
		if entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid)); err == nil {
			s.fds += len(entries)
		}
	}
	return s
}

// processTree returns pid and its descendants, without shell helpers.
func processTree(root int) []int {
	parent := map[int]int{}
	name := map[int]string{}
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			continue
		}
		// "pid (name) state ppid ..."; the name may contain spaces and brackets
		text := string(data)
		open, shut := strings.IndexByte(text, '('), strings.LastIndexByte(text, ')')
		if open < 0 || shut < open {
			continue
		}
		rest := strings.Fields(text[shut+1:])
		if len(rest) < 2 {
			continue
		}
		parent[pid], _ = strconv.Atoi(rest[1])
		name[pid] = text[open+1 : shut]
	}
	tree := []int{root}
	for i := 0; i < len(tree); i++ {
		for pid, pp := range parent {
			if pp != tree[i] {
				continue
			}
			switch name[pid] {
			case "bash", "sh", "sleep", "cut", "pgrep":
			default:
				tree = append(tree, pid)
			}
		}
	}
	return tree
}

// connectRaw opens a CONNECT tunnel through the proxy and returns the raw
// connection and the status code of the proxy's answer. Nothing behind the
// answer's blank line is read.
func (p *proxyProcess) connectRaw(t *testing.T, target string) (net.Conn, int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", p.addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	var head []byte
	one := make([]byte, 1)
	for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
		if _, err := conn.Read(one); err != nil {
			t.Fatalf("reading the answer to CONNECT: %v (got %q)", err, head)
		}
		head = append(head, one[0])
	}
	conn.SetReadDeadline(time.Time{})
	fields := strings.Fields(string(head))
	code := 0
	if len(fields) > 1 {
		code, _ = strconv.Atoi(fields[1])
	}
	return conn, code
}

func tlsOriginWith(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{goodOriginCert()}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

var plainUpgrader = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

// wsOrigin is a TLS origin whose every request becomes a WebSocket session.
func wsOrigin(t *testing.T, up websocket.Upgrader, session func(c *websocket.Conn)) *httptest.Server {
	t.Helper()
	return tlsOriginWith(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		session(c)
	}))
}

func (p *proxyProcess) dialWS(t *testing.T, origin *httptest.Server) *websocket.Conn {
	t.Helper()
	c, _, err := p.wsDialer(false).Dial(wsURL(viaLocalhost(origin.URL), "/ws"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// dropTCP closes the TCP connection under a WebSocket without a close frame and
// without a TLS goodbye: what a lost network or a killed program looks like.
func dropTCP(c *websocket.Conn) {
	if tc, ok := c.UnderlyingConn().(*tls.Conn); ok {
		tc.NetConn().Close()
		return
	}
	c.UnderlyingConn().Close()
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// breakOffMidBody answers with a header that promises 1000 bytes, sends 100 and closes.
func breakOffMidBody(w http.ResponseWriter, r *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\n"+strings.Repeat("a", 100))
}

// ---------------------------------------------------------------------------
// Error situations
// ---------------------------------------------------------------------------

// Servers close connections that have been idle for a while. A client that keeps
// its connection to the proxy must not notice: its next request has to work.
func TestFinding_HTTPS_UpstreamClosedIdleConnection(t *testing.T) {
	srv := httptest.NewUnstartedServer(originHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{goodOriginCert()}}
	srv.Config.IdleTimeout = 300 * time.Millisecond
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p := startProxy(t, proxyOptions{})
	c := p.client()
	post := func() (reused bool, err error) {
		// POST: the client library must not repeat it on its own, as it would a GET.
		req, _ := http.NewRequest(http.MethodPost, viaLocalhost(srv.URL)+"/echo", strings.NewReader("x"))
		trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
		resp, err := c.Do(req)
		if err != nil {
			return reused, err
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusOK {
			return reused, fmt.Errorf("status %d", resp.StatusCode)
		}
		return reused, nil
	}
	if _, err := post(); err != nil {
		t.Fatalf("first request: %v", err)
	}
	time.Sleep(time.Second) // the origin closes its side after 300 ms
	reused, err := post()
	t.Logf("OBSERVED: second request after the origin closed the idle connection: client connection reused=%v, error=%v", reused, err)
	if err != nil {
		t.Errorf("the request after an idle second failed: %v", err)
	}
}

// When the origin cannot be reached, the client should get an HTTP error it can
// show (502, 503 or 504), not a connection that opens and then just ends.
func TestFinding_HTTPS_UnreachableOriginGivesAnHTTPError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	_, deadPort, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	cases := map[string]string{
		"connection refused":    "localhost:" + deadPort,
		"name does not resolve": "no-such-host.invalid:443",
	}
	for name, target := range cases {
		t.Run(name, func(t *testing.T) {
			p := startProxy(t, proxyOptions{})
			start := time.Now()
			resp, err := p.client().Get("https://" + target + "/echo")
			took := time.Since(start).Round(10 * time.Millisecond)
			if err == nil {
				resp.Body.Close()
				t.Logf("OBSERVED: status %d after %s", resp.StatusCode, took)
				if resp.StatusCode < 500 {
					t.Errorf("status = %d, want a 5xx", resp.StatusCode)
				}
				return
			}
			t.Logf("OBSERVED: client error after %s: %v", took, err)
			for _, want := range []string{"Bad Gateway", "Service Unavailable", "Gateway Timeout"} {
				if strings.Contains(err.Error(), want) {
					return
				}
			}
			t.Errorf("the client got no HTTP error status, only: %v", err)
		})
	}
}

// An origin that breaks off in the middle of a body: the client must see an
// error, never a response that looks complete.
func TestWorks_OriginBreaksOffMidBody_ClientSeesAnError(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			var base string
			if scheme == "http" {
				srv := httptest.NewServer(http.HandlerFunc(breakOffMidBody))
				t.Cleanup(srv.Close)
				base = srv.URL
			} else {
				base = viaLocalhost(tlsOriginWith(t, http.HandlerFunc(breakOffMidBody)).URL)
			}
			p := startProxy(t, proxyOptions{})
			resp, err := p.client().Get(base + "/")
			if err != nil {
				t.Logf("OBSERVED: client error: %v", err)
				return
			}
			defer resp.Body.Close()
			body, readErr := io.ReadAll(resp.Body)
			t.Logf("OBSERVED: status %d, %d body bytes, read error: %v", resp.StatusCode, len(body), readErr)
			if resp.StatusCode == http.StatusOK && readErr == nil {
				t.Errorf("a broken-off body reached the client as a complete 200 response (%d of 1000 bytes)", len(body))
			}
		})
	}
}

// An origin that never answers, and a client that gives up: the proxy must then
// let go of its connection to the origin. Otherwise every such case stays open
// for as long as the proxy runs.
func TestFinding_OriginNeverAnswers_ClientGone_UpstreamIsReleased(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			released := make(chan struct{}, 1)
			stop := make(chan struct{})
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done(): // the connection from the proxy was closed
					released <- struct{}{}
				case <-stop:
				}
			})
			var base string
			if scheme == "http" {
				srv := httptest.NewServer(h)
				t.Cleanup(srv.Close)
				base = srv.URL
			} else {
				base = viaLocalhost(tlsOriginWith(t, h).URL)
			}
			t.Cleanup(func() { close(stop) }) // runs before the server's Close
			p := startProxy(t, proxyOptions{})
			c := p.client()
			c.Timeout = 500 * time.Millisecond
			if _, err := c.Get(base + "/"); err == nil {
				t.Fatal("the request should have timed out")
			}
			c.CloseIdleConnections()
			start := time.Now()
			select {
			case <-released:
				t.Logf("OBSERVED: connection to the origin released %s after the client gave up", time.Since(start).Round(10*time.Millisecond))
			case <-time.After(5 * time.Second):
				t.Error("5 s after the client gave up, the proxy still holds its connection to the origin")
			}
		})
	}
}

// A client that asks for a tunnel and sends nothing for a while. Without a proxy
// the origin alone decides how long it keeps such a connection, so the proxy
// keeps the tunnel, and the tunnel works when the client begins to speak.
//
// Until 25 December 2026 this test asked for the opposite: a time limit in the proxy
// (TestFinding_ClientOpensTunnelAndGoesSilent_IsReleased). The requirement "as
// if the proxy was not there" decided against a limit of the proxy's own. What
// must not happen is covered by the second part: when the client leaves, the
// connection to the origin is given up at once.
func TestWorks_Tunnel_SilentAtFirst_IsKeptAndStillWorks(t *testing.T) {
	t.Parallel()
	t.Run("the tunnel works after 10 s of silence", func(t *testing.T) {
		origin := tlsOrigin(t, goodOriginCert())
		p := startProxy(t, proxyOptions{})
		conn, code := p.connectRaw(t, hostPort(viaLocalhost(origin.URL)))
		if code != http.StatusOK {
			t.Fatalf("CONNECT answered %d", code)
		}
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); !isTimeout(err) {
			t.Fatalf("the proxy ended a tunnel that was silent for less than 10 s: %v", err)
		}
		conn.SetReadDeadline(time.Time{})
		tc := tls.Client(conn, &tls.Config{RootCAs: poolOf(mitmCA), ServerName: "localhost"})
		tc.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(tc, "GET /echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
		data, err := io.ReadAll(tc)
		if err != nil || !bytes.Contains(data, []byte("GET /echo|")) {
			t.Errorf("request after the silence: %q, %v", data, err)
		}
	})
	t.Run("a silent tunnel is given up when the client leaves", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		must(err)
		t.Cleanup(func() { l.Close() })
		ended := make(chan struct{}, 1)
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			c.Read(make([]byte, 1)) // returns when the proxy ends the connection
			ended <- struct{}{}
		}()
		_, port, _ := net.SplitHostPort(l.Addr().String())
		p := startProxy(t, proxyOptions{})
		conn, code := p.connectRaw(t, "localhost:"+port)
		if code != http.StatusOK {
			t.Fatalf("CONNECT answered %d", code)
		}
		time.Sleep(300 * time.Millisecond)
		conn.Close()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Error("5 s after the client left, the proxy still holds its connection to the origin")
		}
	})
}

// rawProxy starts the proxy without the reading goroutine of startProxy, so that
// a test can decide when the parent reads its output.
func rawProxy(t *testing.T) (cmd *exec.Cmd, out io.ReadCloser, rd *bufio.Reader, port int) {
	t.Helper()
	cmd = exec.Command(proxyBinary)
	cmd.Dir = mitmCADir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + workDir,
		"SSL_CERT_FILE=" + originBundle,
		"SSL_CERT_DIR=" + filepath.Join(workDir, "no-such-dir"),
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderrMu sync.Mutex
	var stderrText bytes.Buffer
	cmd.Stderr = &lockedWriter{mu: &stderrMu, w: &stderrText}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		stderrMu.Lock()
		defer stderrMu.Unlock()
		if t.Failed() && stderrText.Len() > 0 {
			t.Logf("the proxy's error output:\n%s", stderrText.String())
		}
	})
	rd = bufio.NewReader(out)
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			t.Fatalf("proxy output ended before the port was reported: %v", err)
		}
		if strings.Contains(line, `"type":"up"`) {
			i := strings.Index(line, `"body":"`)
			port, _ = strconv.Atoi(strings.TrimRight(line[i+8:], "\"}\n"))
			return cmd, out, rd, port
		}
	}
}

func clientVia(port int, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(port)}),
			TLSClientConfig: &tls.Config{RootCAs: poolOf(mitmCA)},
		},
	}
}

// The proxy writes every request and response to its output and the parent
// program reads it. This records what happens while the parent does not read.
// It is a record and cannot fail; what is required of the proxy is in
// TestWorks_ParentDoesNotRead_TrafficGoesOnAndTheLossIsReported.
func TestPin_ParentDoesNotReadOutput(t *testing.T) {
	origin := plainOrigin(t)
	_, _, rd, port := rawProxy(t)
	c := clientVia(port, 2*time.Second)
	body := strings.Repeat("0123456789abcdef", 256) // 4 KiB
	done := 0
	var firstErr error
	for done < 400 {
		resp, err := c.Post(origin.URL+"/echo", "text/plain", strings.NewReader(body))
		if err != nil {
			firstErr = err
			break
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		done++
	}
	if firstErr == nil {
		t.Logf("OBSERVED: 400 requests answered although nobody read the proxy's output")
		return
	}
	t.Logf("OBSERVED: with nobody reading the output, the proxy answered %d requests of 4 KiB and then stopped answering (%v)", done, firstErr)
	go io.Copy(io.Discard, rd) // the parent reads again
	time.Sleep(500 * time.Millisecond)
	resp, err := c.Post(origin.URL+"/echo", "text/plain", strings.NewReader("after"))
	if err != nil {
		t.Logf("OBSERVED: after the parent reads again, the next request fails: %v", err)
		return
	}
	resp.Body.Close()
	t.Logf("OBSERVED: after the parent reads again, the proxy answers again (status %d)", resp.StatusCode)
}

// What the proxy does when its parent is gone (the reading end of its output is closed).
// It is a record and cannot fail; what is required of the proxy is in
// TestWorks_ParentPid_ProxyEndsWhenTheParentIsGone.
func TestPin_ParentIsGone(t *testing.T) {
	needProc(t)
	origin := plainOrigin(t)
	cmd, out, _, port := rawProxy(t)
	running := func() bool {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", cmd.Process.Pid))
		return err == nil && !strings.Contains(string(data), ") Z ")
	}
	out.Close() // the parent goes away
	time.Sleep(500 * time.Millisecond)
	t.Logf("OBSERVED: half a second after its output was closed, without traffic: proxy running=%v", running())
	_, reqErr := clientVia(port, 2*time.Second).Get(origin.URL + "/echo")
	for i := 0; i < 30 && running(); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("OBSERVED: after one request (client error: %v): proxy running=%v", reqErr, running())
}

// ---------------------------------------------------------------------------
// Kinds of connection
// ---------------------------------------------------------------------------

// Not everything that asks for a tunnel to port 443 speaks HTTP inside TLS.
// Teams, for one, falls back to sending call media over TCP 443 when UDP is
// blocked. The proxy cannot read such traffic, but it must carry it.
func TestFinding_Tunnel_TLSWithSomethingOtherThanHTTPInside(t *testing.T) {
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{goodOriginCert()}})
	must(err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	p := startProxy(t, proxyOptions{})
	conn, code := p.connectRaw(t, "localhost:"+port)
	if code != http.StatusOK {
		t.Fatalf("CONNECT answered %d", code)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: poolOf(mitmCA), ServerName: "localhost"})
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake through the proxy: %v", err)
	}
	msg := []byte{0x00, 0x01, 0x00, 0x08, 0x21, 0x12, 0xa4, 0x42, 0xde, 0xad, 0xbe, 0xef, 0x00, 0xff, 0x10, 0x80} // binary, not HTTP
	if _, err := tc.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(tc, got); err != nil {
		t.Fatalf("binary data inside TLS did not come back through the tunnel: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Errorf("echo differs: %x", got)
	}
}

// A tunnel whose content is not TLS at all (any TCP protocol through CONNECT;
// ws:// through CONNECT is one case of it).
func TestFinding_Tunnel_ContentThatIsNotTLS(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	p := startProxy(t, proxyOptions{})
	conn, code := p.connectRaw(t, l.Addr().String())
	if code != http.StatusOK {
		t.Fatalf("CONNECT answered %d", code)
	}
	msg := []byte("\x05plain bytes, not TLS\n")
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("plain data did not come back through the tunnel: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Errorf("echo differs: %q", got)
	}
}

// A client that does not accept the proxy's certificate (a program with its own
// list of trusted authorities). Recorded: what the client and the parent see,
// and that the proxy keeps serving others.
func TestPin_ClientDoesNotTrustTheProxy(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	strict := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(p.url()),
		TLSClientConfig: &tls.Config{RootCAs: poolOf(originCA)}, // trusts the real authority only
	}}
	_, err := strict.Get(viaLocalhost(origin.URL) + "/echo")
	if err == nil {
		t.Fatal("a client that trusts only the origin's authority accepted the proxy's certificate")
	}
	t.Logf("OBSERVED: client error: %v", err)
	for _, ev := range p.waitEvents(1, func(ev map[string]any) bool { return ev["type"] == "error" }) {
		t.Logf("OBSERVED: proxy reports: %v", ev["body"])
	}
	if resp, body := get(t, p.client(), viaLocalhost(origin.URL)+"/echo"); resp.StatusCode != http.StatusOK {
		t.Errorf("after the refused handshake a trusting client gets %d %q", resp.StatusCode, body)
	}
}

// Long polling: the origin holds the request for a while before it answers.
func TestWorks_HTTPS_LongPoll(t *testing.T) {
	origin := tlsOriginWith(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2500 * time.Millisecond)
		io.WriteString(w, "event after the wait")
	}))
	p := startProxy(t, proxyOptions{})
	start := time.Now()
	resp, body := get(t, p.client(), viaLocalhost(origin.URL)+"/poll")
	if resp.StatusCode != http.StatusOK || body != "event after the wait" {
		t.Errorf("got %d %q", resp.StatusCode, body)
	}
	if d := time.Since(start); d < 2400*time.Millisecond || d > 4*time.Second {
		t.Errorf("took %s, the origin waited 2.5 s", d.Round(10*time.Millisecond))
	}
}

type xReader struct{}

func (xReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 'x'
	}
	return len(b), nil
}

// Files move through the proxy too. Its memory must not grow with the size of
// what passes through.
func TestFinding_LargeBodies_MemoryStaysBounded(t *testing.T) {
	needProc(t)
	const size = 64 << 20
	const allowedGrowthKB = 32 << 10
	handler := func() http.Handler {
		mux := http.NewServeMux()
		mux.Handle("/", originHandler())
		mux.HandleFunc("/sink", func(w http.ResponseWriter, r *http.Request) {
			n, _ := io.Copy(io.Discard, r.Body)
			fmt.Fprintf(w, "%d", n)
		})
		return mux
	}
	for _, dir := range []string{"download", "upload"} {
		t.Run(dir, func(t *testing.T) {
			origin := tlsOriginWith(t, handler())
			p := startProxy(t, proxyOptions{})
			c := p.client()
			c.Timeout = 90 * time.Second
			get(t, c, viaLocalhost(origin.URL)+"/echo") // warm up: certificate, first connection
			before := p.stats()
			if dir == "download" {
				resp, err := c.Get(viaLocalhost(origin.URL) + "/big?bytes=" + strconv.Itoa(size))
				if err != nil {
					t.Fatal(err)
				}
				n, err := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if err != nil || n != size {
					t.Fatalf("downloaded %d of %d bytes: %v", n, size, err)
				}
			} else {
				resp, err := c.Post(viaLocalhost(origin.URL)+"/sink", "application/octet-stream", io.LimitReader(xReader{}, size))
				if err != nil {
					t.Fatal(err)
				}
				got, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if string(got) != strconv.Itoa(size) {
					t.Fatalf("origin received %s of %d bytes", got, size)
				}
			}
			after := p.stats()
			growth := after.peakKB - before.rssKB
			t.Logf("OBSERVED: %d MiB %s: proxy memory %d MiB before, peak %d MiB (+%d MiB)", size>>20, dir, before.rssKB/1024, after.peakKB/1024, growth/1024)
			if growth > allowedGrowthKB {
				t.Errorf("memory grew by %d MiB for a %d MiB body (allowed: %d MiB)", growth/1024, size>>20, allowedGrowthKB>>10)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// WebSocket over TLS: the cases a long-lived connection meets sooner or later
// ---------------------------------------------------------------------------

// The origin's side of the connection is lost without a goodbye. The client is
// waiting for messages and has to learn about it, or it waits forever.
func TestFinding_WSS_OriginConnectionLost_ClientIsTold(t *testing.T) {
	origin := wsOrigin(t, plainUpgrader, func(c *websocket.Conn) {
		c.ReadMessage()
		dropTCP(c)
	})
	p := startProxy(t, proxyOptions{})
	c := p.dialWS(t, origin)
	c.WriteMessage(websocket.TextMessage, []byte("drop me"))
	start := time.Now()
	c.SetReadDeadline(start.Add(4 * time.Second))
	_, _, err := c.ReadMessage()
	if isTimeout(err) {
		t.Error("4 s after the origin's connection was lost, the client has not been told")
		return
	}
	t.Logf("OBSERVED: client learned of the loss after %s: %v", time.Since(start).Round(10*time.Millisecond), err)
}

// The other way round: the client is gone without a goodbye. The origin has to
// learn about it, and the proxy must not keep the connection to the origin.
func TestFinding_WSS_ClientConnectionLost_OriginIsTold(t *testing.T) {
	ended := make(chan error, 1)
	origin := wsOrigin(t, plainUpgrader, func(c *websocket.Conn) {
		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				ended <- err
				return
			}
			c.WriteMessage(mt, msg)
		}
	})
	p := startProxy(t, proxyOptions{})
	c := p.dialWS(t, origin)
	echoOnce(t, c, websocket.TextMessage, []byte("still here"))
	dropTCP(c)
	start := time.Now()
	select {
	case err := <-ended:
		t.Logf("OBSERVED: origin learned of the loss after %s: %v", time.Since(start).Round(10*time.Millisecond), err)
	case <-time.After(4 * time.Second):
		t.Error("4 s after the client's connection was lost, the proxy still holds the connection to the origin")
	}
}

func TestWorks_WSS_CloseCodeFromOriginReachesClient(t *testing.T) {
	origin := wsOrigin(t, plainUpgrader, func(c *websocket.Conn) {
		c.ReadMessage()
		c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(4001, "session expired"), time.Now().Add(2*time.Second))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		c.ReadMessage()
	})
	p := startProxy(t, proxyOptions{})
	c := p.dialWS(t, origin)
	c.WriteMessage(websocket.TextMessage, []byte("close me"))
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	_, _, err := c.ReadMessage()
	var ce *websocket.CloseError
	if !errors.As(err, &ce) {
		t.Fatalf("want a close with code 4001, got: %v", err)
	}
	if ce.Code != 4001 || ce.Text != "session expired" {
		t.Errorf("close code %d %q, want 4001 %q", ce.Code, ce.Text, "session expired")
	}
}

func TestWorks_WSS_CloseCodeFromClientReachesOrigin(t *testing.T) {
	ended := make(chan error, 1)
	origin := wsOrigin(t, plainUpgrader, func(c *websocket.Conn) {
		_, _, err := c.ReadMessage()
		ended <- err
	})
	p := startProxy(t, proxyOptions{})
	c := p.dialWS(t, origin)
	c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(4002, "client leaves"), time.Now().Add(2*time.Second))
	select {
	case err := <-ended:
		var ce *websocket.CloseError
		if !errors.As(err, &ce) || ce.Code != 4002 || ce.Text != "client leaves" {
			t.Errorf("origin saw %v, want close 4002 %q", err, "client leaves")
		}
	case <-time.After(4 * time.Second):
		t.Error("the close frame did not reach the origin within 4 s")
	}
}

func TestWorks_WSS_LargeBinaryMessage(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	c := p.dialWS(t, origin)
	payload := make([]byte, 4<<20)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	c.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if err := c.WriteMessage(websocket.BinaryMessage, payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	mt, got, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if mt != websocket.BinaryMessage || !bytes.Equal(got, payload) {
		t.Errorf("4 MiB message changed on the way: type %d, %d bytes", mt, len(got))
	}
}

// Services keep idle connections alive with pings from their side.
func TestWorks_WSS_PingFromOriginIsAnswered(t *testing.T) {
	origin := wsOrigin(t, plainUpgrader, func(c *websocket.Conn) {
		c.SetPongHandler(func(data string) error {
			return c.WriteMessage(websocket.TextMessage, []byte("pong seen: "+data))
		})
		c.WriteControl(websocket.PingMessage, []byte("keepalive-1"), time.Now().Add(2*time.Second))
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		c.ReadMessage() // drives the pong handler
	})
	p := startProxy(t, proxyOptions{})
	c := p.dialWS(t, origin)
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	_, msg, err := c.ReadMessage() // the client library answers the ping while it reads
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(msg) != "pong seen: keepalive-1" {
		t.Errorf("got %q", msg)
	}
}

func TestWorks_WSS_ManyMessagesInBothDirectionsAtOnce(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	p.discard.Store(true)
	c := p.dialWS(t, origin)
	const n = 2000
	writeErr := make(chan error, 1)
	go func() {
		for i := 0; i < n; i++ {
			c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.WriteMessage(websocket.TextMessage, []byte(fmt.Sprintf("message %04d %s", i, strings.Repeat("-", i%300)))); err != nil {
				writeErr <- err
				return
			}
		}
		writeErr <- nil
	}()
	for i := 0; i < n; i++ {
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, msg, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if want := fmt.Sprintf("message %04d ", i); !strings.HasPrefix(string(msg), want) || len(msg) != len(want)+i%300 {
			t.Fatalf("message %d arrived as %q", i, msg[:min(len(msg), 40)])
		}
	}
	if err := <-writeErr; err != nil {
		t.Errorf("write: %v", err)
	}
}

func TestWorks_WSS_SubprotocolIsNegotiated(t *testing.T) {
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }, Subprotocols: []string{"chat.v2"}}
	origin := wsOrigin(t, up, func(c *websocket.Conn) { c.ReadMessage() })
	p := startProxy(t, proxyOptions{})
	d := p.wsDialer(false)
	d.Subprotocols = []string{"chat.v1", "chat.v2"}
	c, _, err := d.Dial(wsURL(viaLocalhost(origin.URL), "/ws"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if c.Subprotocol() != "chat.v2" {
		t.Errorf("subprotocol = %q, want chat.v2", c.Subprotocol())
	}
}

func TestWorks_WSS_RefusedUpgradeReachesClientAsStatus(t *testing.T) {
	origin := tlsOriginWith(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "token expired", http.StatusForbidden)
	}))
	p := startProxy(t, proxyOptions{})
	_, resp, err := p.wsDialer(false).Dial(wsURL(viaLocalhost(origin.URL), "/ws"), nil)
	if err == nil {
		t.Fatal("the dial should fail")
	}
	if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("want status 403 at the client, got response %v, error %v", resp, err)
	}
}

// ---------------------------------------------------------------------------
// Invisible to both ends: what the origin receives and what the client receives
// must be what the other side sent.
// ---------------------------------------------------------------------------

// rawTLSOrigin accepts TLS connections and hands each one to serve.
func rawTLSOrigin(t *testing.T, serve func(c net.Conn)) (hostPort string) {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{goodOriginCert()}})
	must(err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); serve(c) }()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return "localhost:" + port
}

// readUntil reads from c until the data ends with end, the deadline passes or the connection ends.
func readUntil(c net.Conn, end string, limit time.Duration) []byte {
	c.SetReadDeadline(time.Now().Add(limit))
	defer c.SetReadDeadline(time.Time{})
	var got []byte
	buf := make([]byte, 4096)
	for !bytes.HasSuffix(got, []byte(end)) {
		n, err := c.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			break
		}
	}
	return got
}

// tlsThroughProxy opens a tunnel to target and completes TLS with the proxy.
func (p *proxyProcess) tlsThroughProxy(t *testing.T, target string) *tls.Conn {
	t.Helper()
	conn, code := p.connectRaw(t, target)
	if code != http.StatusOK {
		t.Fatalf("CONNECT answered %d", code)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: poolOf(mitmCA), ServerName: "localhost"})
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake through the proxy: %v", err)
	}
	tc.SetDeadline(time.Time{})
	return tc
}

func TestFinding_Invisible_RequestReachesOriginUnchanged(t *testing.T) {
	seen := make(chan []byte, 1)
	target := rawTLSOrigin(t, func(c net.Conn) {
		seen <- readUntil(c, "\r\n\r\n", 5*time.Second)
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		readUntil(c, "never", 2*time.Second)
	})
	p := startProxy(t, proxyOptions{})
	tc := p.tlsThroughProxy(t, target)
	// Header names in the client's own spelling and order, an encoded slash and a double slash in the path, no User-Agent.
	sent := "GET /a%2Fb//c?x=1&x=2&y=%20 HTTP/1.1\r\nhost: " + target + "\r\nX-b-Second: 2\r\nx-a-first: 1\r\nACCEPT: */*\r\n\r\n"
	io.WriteString(tc, sent)
	select {
	case got := <-seen:
		if string(got) != sent {
			t.Errorf("the origin did not receive what the client sent.\nsent:     %q\nreceived: %q", sent, got)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("the request did not reach the origin")
	}
}

func TestFinding_Invisible_ResponseReachesClientUnchanged(t *testing.T) {
	// Header names in the origin's own spelling and order, two chunks of the origin's choosing, a trailer.
	sent := "HTTP/1.1 200 OK\r\nserver: odd-Case\r\nX-Z: 1\r\nX-A: 2\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n" +
		"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Sum: 11\r\n\r\n"
	target := rawTLSOrigin(t, func(c net.Conn) {
		readUntil(c, "\r\n\r\n", 5*time.Second)
		io.WriteString(c, sent)
		readUntil(c, "never", 2*time.Second)
	})
	p := startProxy(t, proxyOptions{})
	tc := p.tlsThroughProxy(t, target)
	io.WriteString(tc, "GET / HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	got := readUntil(tc, "X-Sum: 11\r\n\r\n", 3*time.Second)
	if string(got) != sent {
		t.Errorf("the client did not receive what the origin sent.\nsent:     %q\nreceived: %q", sent, got)
	}
}

// "Expect: 100-continue" is what .NET Framework sends with every POST by default:
// the client waits for the origin's "100 Continue" before it sends the body.
func TestFinding_Invisible_Expect100Continue(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	c := p.client()
	c.Timeout = 6 * time.Second
	var got100 atomic.Int32
	req, _ := http.NewRequest(http.MethodPost, viaLocalhost(origin.URL)+"/echo", strings.NewReader("payload"))
	req.Header.Set("Expect", "100-continue")
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{Got100Continue: func() { got100.Add(1) }}))
	start := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("POST with Expect: 100-continue: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("OBSERVED: status %d, body %q, \"100 Continue\" seen by the client: %d, took %s", resp.StatusCode, body, got100.Load(), time.Since(start).Round(10*time.Millisecond))
	if resp.StatusCode != http.StatusOK || string(body) != "POST /echo|payload" {
		t.Errorf("got %d %q, want 200 %q", resp.StatusCode, body, "POST /echo|payload")
	}
	// The next request on the same connection must get its own answer, not a leftover.
	resp2, body2 := get(t, c, viaLocalhost(origin.URL)+"/echo?n=2")
	if resp2.StatusCode != http.StatusOK || body2 != "GET /echo?n=2|" {
		t.Errorf("the request after it got %d %q, want 200 %q", resp2.StatusCode, body2, "GET /echo?n=2|")
	}
}

// Interim responses (103 Early Hints) come before the final one and belong to the same request.
func TestFinding_Invisible_InterimResponse(t *testing.T) {
	origin := tlsOriginWith(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hints" {
			w.Header().Set("Link", "</style.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
		}
		io.WriteString(w, "final "+r.URL.Path)
	}))
	p := startProxy(t, proxyOptions{})
	c := p.client()
	c.Timeout = 5 * time.Second
	var interim atomic.Int32
	req, _ := http.NewRequest(http.MethodGet, viaLocalhost(origin.URL)+"/hints", nil)
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, _ textproto.MIMEHeader) error { interim.Add(1); return nil },
	}))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("request with an interim response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	t.Logf("OBSERVED: status %d, body %q, interim responses seen by the client: %d", resp.StatusCode, body, interim.Load())
	if resp.StatusCode != http.StatusOK || string(body) != "final /hints" || interim.Load() != 1 {
		t.Errorf("want one 103 and then 200 %q", "final /hints")
	}
	resp2, body2 := get(t, c, viaLocalhost(origin.URL)+"/next")
	if resp2.StatusCode != http.StatusOK || body2 != "final /next" {
		t.Errorf("the request after it got %d %q, want 200 %q", resp2.StatusCode, body2, "final /next")
	}
}

// Headers that are meant for the proxy itself must not travel on to the origin.
func TestFinding_Invisible_ProxyHeadersStayAtTheProxy(t *testing.T) {
	seen := make(chan http.Header, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
	}))
	t.Cleanup(srv.Close)
	p := startProxy(t, proxyOptions{})
	conn, err := net.DialTimeout("tcp", p.addr(), 5*time.Second)
	must(err)
	defer conn.Close()
	fmt.Fprintf(conn, "GET %s/ HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\n\r\n", srv.URL, hostPort(srv.URL))
	select {
	case h := <-seen:
		for _, name := range []string{"Proxy-Authorization", "Proxy-Connection"} {
			if v := h.Get(name); v != "" {
				t.Errorf("the origin received %s: %s", name, v)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request did not reach the origin")
	}
}

// ---------------------------------------------------------------------------
// Edge cases
// ---------------------------------------------------------------------------

// A request that names the proxy itself as its destination (a browser or a port
// scanner that opens the proxy's address). It must be refused, not forwarded to
// itself again and again.
func TestWorks_Edge_RequestAddressedToTheProxyItself(t *testing.T) {
	needProc(t)
	// %[1]s is the proxy's address as it reports it, %[2]d its port. The last
	// three name the same listener in a way that only shows once it is dialled.
	forms := map[string]string{
		"path only":             "GET /self HTTP/1.1\r\nHost: %[1]s\r\n\r\n",
		"full URL":              "GET http://%[1]s/self HTTP/1.1\r\nHost: %[1]s\r\n\r\n",
		"unspecified address":   "GET /self HTTP/1.1\r\nHost: 0.0.0.0:%[2]d\r\n\r\n",
		"name with a final dot": "GET /self HTTP/1.1\r\nHost: localhost.:%[2]d\r\n\r\n",
		"loopback in decimal":   "GET http://2130706433:%[2]d/self HTTP/1.1\r\nHost: 2130706433:%[2]d\r\n\r\n",
	}
	for name, form := range forms {
		t.Run(name, func(t *testing.T) {
			p := startProxy(t, proxyOptions{})
			before := p.stats()
			conn, err := net.DialTimeout("tcp", p.addr(), 5*time.Second)
			must(err)
			defer conn.Close()
			fmt.Fprintf(conn, form, p.addr(), p.port)
			time.Sleep(2 * time.Second)
			n := len(p.waitEvents(1<<30, byTypeAndURL("http_request", "/self")))
			after := p.stats()
			t.Logf("OBSERVED: one request was logged %d times within 7 s; descriptors %d -> %d, memory %d -> %d MiB", n, before.fds, after.fds, before.rssKB/1024, after.rssKB/1024)
			if n > 2 {
				t.Errorf("the proxy forwarded the request to itself %d times", n)
			}
		})
	}
}

// connectWithHello sends the CONNECT request and the first TLS bytes in one
// write, as a client does that does not wait for the proxy's answer.
type connectWithHello struct {
	net.Conn
	head    []byte
	skipped bool
}

func (c *connectWithHello) Write(b []byte) (int, error) {
	if c.head != nil {
		buf := append(c.head, b...)
		c.head = nil
		_, err := c.Conn.Write(buf)
		return len(b), err
	}
	return c.Conn.Write(b)
}

func (c *connectWithHello) Read(b []byte) (int, error) {
	if !c.skipped {
		var head []byte
		one := make([]byte, 1)
		for !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
			if _, err := c.Conn.Read(one); err != nil {
				return 0, err
			}
			head = append(head, one[0])
		}
		c.skipped = true
	}
	return c.Conn.Read(b)
}

func TestFinding_Edge_TunnelRequestAndTLSHelloInOneWrite(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	target := hostPort(viaLocalhost(origin.URL))
	p := startProxy(t, proxyOptions{})
	raw, err := net.DialTimeout("tcp", p.addr(), 5*time.Second)
	must(err)
	defer raw.Close()
	conn := &connectWithHello{Conn: raw, head: []byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n")}
	tc := tls.Client(conn, &tls.Config{RootCAs: poolOf(mitmCA), ServerName: "localhost"})
	tc.SetDeadline(time.Now().Add(4 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake when the hello arrives together with CONNECT: %v", err)
	}
}

// Programs that resolve names themselves ask for a tunnel to an IP address and
// put the name into the TLS hello. The certificate has to follow the hello.
func TestFinding_Edge_TunnelToAddress_NameInTLSHello(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	conn, code := p.connectRaw(t, hostPort(origin.URL)) // 127.0.0.1:port
	if code != http.StatusOK {
		t.Fatalf("CONNECT answered %d", code)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: poolOf(mitmCA), ServerName: "localhost"})
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("tunnel to an address with the name \"localhost\" in the hello: %v", err)
	}
}

// Sign-in schemes that belong to a connection (NTLM, Negotiate) rely on this:
// two clients never share one connection to the origin.
func TestFinding_Edge_HTTP_ClientsDoNotShareAnOriginConnection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.RemoteAddr)
	}))
	t.Cleanup(srv.Close)
	p := startProxy(t, proxyOptions{})
	_, first := get(t, p.client(), srv.URL+"/")
	_, second := get(t, p.client(), srv.URL+"/") // a second client with its own connection to the proxy
	t.Logf("OBSERVED: the origin saw client one on %s and client two on %s", first, second)
	if first == second {
		t.Errorf("two different clients reached the origin over the same connection (%s)", first)
	}
}

// 101 Switching Protocols to something other than WebSocket (container tools
// and remote shells do this). After the 101 the connection carries that protocol.
func TestFinding_Edge_UpgradeToAnotherProtocol(t *testing.T) {
	target := rawTLSOrigin(t, func(c net.Conn) {
		readUntil(c, "\r\n\r\n", 5*time.Second)
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		io.Copy(c, c)
	})
	p := startProxy(t, proxyOptions{})
	tc := p.tlsThroughProxy(t, target)
	io.WriteString(tc, "GET /attach HTTP/1.1\r\nHost: "+target+"\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	head := readUntil(tc, "\r\n\r\n", 3*time.Second)
	if !bytes.HasPrefix(head, []byte("HTTP/1.1 101")) {
		t.Fatalf("no 101 at the client: %q", head)
	}
	msg := []byte{0x01, 0x00, 0xfe, 'r', 'a', 'w', 0x00}
	tc.Write(msg)
	got := make([]byte, len(msg))
	tc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(tc, got); err != nil || !bytes.Equal(got, msg) {
		t.Errorf("data after the 101 did not come back: %x %v", got, err)
	}
}

// Inside TLS the origin speaks first (mail and database protocols do).
func TestFinding_Edge_OriginSpeaksFirstInsideTLS(t *testing.T) {
	target := rawTLSOrigin(t, func(c net.Conn) {
		io.WriteString(c, "220 ready\r\n")
		io.Copy(c, c)
	})
	p := startProxy(t, proxyOptions{})
	tc := p.tlsThroughProxy(t, target)
	got := readUntil(tc, "\r\n", 3*time.Second)
	if string(got) != "220 ready\r\n" {
		t.Errorf("the origin's greeting did not reach the client: %q", got)
	}
}

func TestWorks_Edge_TwoRequestsSentBeforeTheFirstAnswer(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	target := hostPort(viaLocalhost(origin.URL))
	p := startProxy(t, proxyOptions{})
	tc := p.tlsThroughProxy(t, target)
	io.WriteString(tc, "GET /echo?n=1 HTTP/1.1\r\nHost: "+target+"\r\n\r\nGET /echo?n=2 HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	rd := bufio.NewReader(tc)
	for _, want := range []string{"GET /echo?n=1|", "GET /echo?n=2|"} {
		resp, err := http.ReadResponse(rd, nil)
		if err != nil {
			t.Fatalf("answer to %q: %v", want, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != want {
			t.Errorf("got %q, want %q", body, want)
		}
	}
}

func TestWorks_Edge_HEADKeepsItsContentLength(t *testing.T) {
	origin := tlsOriginWith(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1234")
		if r.Method != http.MethodHead {
			w.Write(bytes.Repeat([]byte("h"), 1234))
		}
	}))
	p := startProxy(t, proxyOptions{})
	c := p.client()
	c.Timeout = 5 * time.Second
	resp, err := c.Head(viaLocalhost(origin.URL) + "/file")
	if err != nil {
		t.Fatalf("HEAD: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength != 1234 {
		t.Errorf("HEAD gave %d with Content-Length %d, want 200 with 1234", resp.StatusCode, resp.ContentLength)
	}
	if resp2, body := get(t, c, viaLocalhost(origin.URL)+"/file"); resp2.StatusCode != http.StatusOK || len(body) != 1234 {
		t.Errorf("the GET after it gave %d with %d bytes", resp2.StatusCode, len(body))
	}
}

// A ping may arrive between the fragments of a message. Both must get through.
func TestFinding_Edge_WSS_PingBetweenFragments(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	d := p.wsDialer(false)
	d.WriteBufferSize = 1024 // the first part leaves as a fragment of its own
	c, _, err := d.Dial(wsURL(viaLocalhost(origin.URL), "/ws"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	pong := make(chan string, 1)
	c.SetPongHandler(func(data string) error { pong <- data; return nil })
	w, err := c.NextWriter(websocket.TextMessage)
	must(err)
	w.Write(bytes.Repeat([]byte("a"), 3000))
	c.WriteControl(websocket.PingMessage, []byte("mid"), time.Now().Add(2*time.Second))
	w.Write(bytes.Repeat([]byte("b"), 100))
	must(w.Close())
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	_, msg, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("the fragmented message did not come back: %v", err)
	}
	if len(msg) != 3100 {
		t.Errorf("message came back with %d bytes, want 3100", len(msg))
	}
	select {
	case data := <-pong:
		if data != "mid" {
			t.Errorf("pong payload %q", data)
		}
	default:
		go c.ReadMessage() // give the pong a moment
		select {
		case <-pong:
		case <-time.After(2 * time.Second):
			t.Error("the ping sent between two fragments was not answered")
		}
	}
}

// The parent learns the port from the "up" line. That line must mean that the
// proxy listens there.
func TestFinding_Edge_UpIsReportedOnlyWhenListening(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	defer busy.Close()
	_, port, _ := net.SplitHostPort(busy.Addr().String())
	p, up := launchProxy(t, proxyOptions{args: []string{"-port", port}})
	select {
	case <-p.exited:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy neither listens nor exits on a port that is in use")
	}
	select {
	case <-up:
		var last any
		for _, ev := range p.snapshot() {
			if ev["type"] == "error" {
				last = ev["body"]
			}
		}
		t.Errorf("the proxy reported port %s as up although another program holds it; then: %v", port, last)
	default:
		t.Logf("OBSERVED: no \"up\" line; exit: %v", p.waitErr)
	}
}

func TestWorks_Edge_WSS_MessageSizesAtTheLengthBoundaries(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	p.discard.Store(true)
	c := p.dialWS(t, origin)
	for _, n := range []int{0, 1, 125, 126, 127, 65535, 65536, 65537} {
		payload := bytes.Repeat([]byte{byte('a' + n%26)}, n)
		for _, mt := range []int{websocket.TextMessage, websocket.BinaryMessage} {
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := c.WriteMessage(mt, payload); err != nil {
				t.Fatalf("%d bytes: write: %v", n, err)
			}
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			gotType, got, err := c.ReadMessage()
			if err != nil {
				t.Fatalf("%d bytes: read: %v", n, err)
			}
			if gotType != mt || !bytes.Equal(got, payload) {
				t.Errorf("%d bytes, type %d: came back as %d bytes, type %d", n, mt, len(got), gotType)
			}
		}
	}
}

// 200 WebSocket connections opened at once. Version 1.0 passed this with the normal
// build; with the race-detector build (everything slower) one connection in 200
// received bytes that are no WebSocket frame in most runs. The cause is the one
// the next test names. The first part is the comparison without the proxy.
func TestWorks_Edge_WSS_ManyConnectionsAtOnce(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	p.discard.Store(true)
	const n = 200
	many := func(dialer func() *websocket.Dialer) (int32, any, time.Duration) {
		var wg sync.WaitGroup
		var failed atomic.Int32
		var firstErr atomic.Value
		start := time.Now()
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				d := dialer()
				d.HandshakeTimeout = 30 * time.Second
				c, _, err := d.Dial(wsURL(viaLocalhost(origin.URL), "/ws"), nil)
				if err != nil {
					failed.Add(1)
					firstErr.CompareAndSwap(nil, "connect: "+err.Error())
					return
				}
				defer c.Close()
				for k := 0; k < 3; k++ {
					msg := []byte(fmt.Sprintf("connection %d message %d", i, k))
					c.SetWriteDeadline(time.Now().Add(10 * time.Second))
					c.SetReadDeadline(time.Now().Add(10 * time.Second))
					if err := c.WriteMessage(websocket.TextMessage, msg); err != nil {
						failed.Add(1)
						firstErr.CompareAndSwap(nil, fmt.Sprintf("message %d, write: %v", k, err))
						return
					}
					if _, got, err := c.ReadMessage(); err != nil || !bytes.Equal(got, msg) {
						failed.Add(1)
						firstErr.CompareAndSwap(nil, fmt.Sprintf("message %d, read: %q %v", k, got, err))
						return
					}
				}
			}(i)
		}
		wg.Wait()
		return failed.Load(), firstErr.Load(), time.Since(start).Round(10 * time.Millisecond)
	}
	failed, first, took := many(func() *websocket.Dialer {
		return &websocket.Dialer{TLSClientConfig: &tls.Config{RootCAs: poolOf(originCA)}}
	})
	t.Logf("OBSERVED: without the proxy: %d WebSocket connections at once, 3 messages each: %d failed, %s", n, failed, took)
	if failed > 0 {
		t.Skipf("fails without the proxy as well (%v); nothing to compare", first)
	}
	failed, first, took = many(func() *websocket.Dialer { return p.wsDialer(false) })
	t.Logf("OBSERVED: through the proxy: %d WebSocket connections at once, 3 messages each: %d failed, %s", n, failed, took)
	if failed > 0 {
		t.Errorf("%d of %d connections failed, first: %v", failed, n, first)
	}
}

func TestWorks_Edge_HTTPS_ManyNewConnectionsAtOnce(t *testing.T) {
	var asChunked atomic.Int32 // requests that arrive with a chunked body although the client sent none
	echo := originHandler()
	origin := tlsOriginWith(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TransferEncoding) > 0 {
			asChunked.Add(1)
		}
		echo.ServeHTTP(w, r)
	}))
	p := startProxy(t, proxyOptions{})
	p.discard.Store(true)
	const n = 300
	var wg sync.WaitGroup
	var failed atomic.Int32
	var firstErr atomic.Value
	start := time.Now()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := p.client()
			c.Timeout = 60 * time.Second
			c.Transport.(*http.Transport).DisableKeepAlives = true
			resp, err := c.Get(fmt.Sprintf("%s/echo?n=%d", viaLocalhost(origin.URL), i))
			if err != nil {
				failed.Add(1)
				firstErr.CompareAndSwap(nil, err.Error())
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != fmt.Sprintf("GET /echo?n=%d|", i) {
				failed.Add(1)
				firstErr.CompareAndSwap(nil, fmt.Sprintf("request %d got %q", i, body))
			}
		}(i)
	}
	wg.Wait()
	t.Logf("OBSERVED: %d requests on %d new connections at once to a host seen for the first time: %d failed, %s; %d arrived at the origin with a chunked body that the client never sent", n, n, failed.Load(), time.Since(start).Round(10*time.Millisecond), asChunked.Load())
	if failed.Load() > 0 {
		t.Errorf("%d of %d failed, first: %v", failed.Load(), n, firstErr.Load())
	}
}

// Found in version 1.0 through the test with 200 WebSocket connections: when the
// machine was busy, a request without a body reached the origin with
// "Transfer-Encoding: chunked" and an empty chunk. A WebSocket origin reads that
// chunk as its first frame and closes with 1002; a strict HTTP server may refuse
// a GET that carries a body. It was rare with the normal build (about 1 request
// in 10,000 in bursts of 300 new connections; this test caught it in 2 of 8 runs)
// and frequent with the slower race-detector build. Version 1.0 built every
// request anew, and what exactly made it add the chunk was not established;
// version 2.0 passes on the bytes the client sent. The test repeats a burst
// against a fresh proxy until it has seen the fault, so a pass is twelve bursts
// without it, not a proof.
func TestFinding_Edge_UnderLoad_RequestWithoutBodyStaysWithoutBody(t *testing.T) {
	var asChunked atomic.Int32
	echo := originHandler()
	origin := tlsOriginWith(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TransferEncoding) > 0 {
			asChunked.Add(1)
		}
		echo.ServeHTTP(w, r)
	}))
	const perRound, rounds = 300, 12
	sent := 0
	for round := 1; round <= rounds && asChunked.Load() == 0; round++ {
		p := startProxy(t, proxyOptions{}) // a fresh proxy: it has no certificate for the host yet
		p.discard.Store(true)
		var wg sync.WaitGroup
		for i := 0; i < perRound; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := p.client()
				c.Timeout = 60 * time.Second
				c.Transport.(*http.Transport).DisableKeepAlives = true
				if resp, err := c.Get(viaLocalhost(origin.URL) + "/echo"); err == nil {
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			}()
		}
		wg.Wait()
		sent += perRound
	}
	t.Logf("OBSERVED: %d GET requests without a body, %d at a time to a host that is new to the proxy: %d arrived at the origin as chunked", sent, perRound, asChunked.Load())
	if asChunked.Load() > 0 {
		t.Errorf("%d of %d requests without a body arrived at the origin with a chunked body", asChunked.Load(), sent)
	}
}

// Whatever arrives on the proxy's port, it has to keep serving.
func TestWorks_Edge_GarbageOnTheProxyPort(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	send := func(data []byte) {
		conn, err := net.DialTimeout("tcp", p.addr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		conn.Write(data)
		conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		io.Copy(io.Discard, conn)
		conn.Close()
	}
	send([]byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03}) // start of a TLS hello, sent to the proxy itself
	send(bytes.Repeat([]byte{0xff, 0x00, 0x7f}, 5000))                             // noise
	send([]byte("GET http://unfinished"))                                          // half a request
	send([]byte("CONNECT \r\n\r\n"))                                               // tunnel request without a target
	send([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))                               // HTTP/2 without asking
	if resp, body := get(t, p.client(), viaLocalhost(origin.URL)+"/echo"); resp.StatusCode != http.StatusOK || body != "GET /echo|" {
		t.Errorf("after the noise a normal request gives %d %q", resp.StatusCode, body)
	}
	if s := p.stderrText(); strings.Contains(s, "panic") {
		t.Errorf("proxy panicked:\n%s", s)
	}
}

func TestWorks_Edge_WSS_SilentForAWhile(t *testing.T) {
	t.Parallel()
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	c := p.dialWS(t, origin)
	echoOnce(t, c, websocket.TextMessage, []byte("before the silence"))
	time.Sleep(45 * time.Second)
	echoOnce(t, c, websocket.TextMessage, []byte("after 45 s of silence"))
}

// The origin refuses an upload at once (too large, not signed in) while the
// client is still sending. The client has to hear of it then, not after it has
// pushed everything into the proxy. The first part shows that the client used
// here does hear of it when no proxy is in the way.
func TestFinding_Edge_OriginAnswersWhileTheClientStillUploads(t *testing.T) {
	target := rawTLSOrigin(t, func(c net.Conn) {
		readUntil(c, "\r\n\r\n", 5*time.Second)
		io.WriteString(c, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		c.SetReadDeadline(time.Now().Add(15 * time.Second))
		io.Copy(io.Discard, c) // keep taking the upload, as careful servers do
	})
	upload := func(c *http.Client) (int, time.Duration, error) {
		c.Timeout = 6 * time.Second
		pr, pw := io.Pipe()
		stop := make(chan struct{})
		defer close(stop)
		go func() { // an upload that takes ten seconds
			defer pw.Close()
			chunk := bytes.Repeat([]byte("u"), 64<<10)
			for i := 0; i < 200; i++ {
				select {
				case <-stop:
					return
				case <-time.After(50 * time.Millisecond):
				}
				if _, err := pw.Write(chunk); err != nil {
					return
				}
			}
		}()
		start := time.Now()
		resp, err := c.Post("https://"+target+"/upload", "application/octet-stream", pr)
		if err != nil {
			return 0, time.Since(start), err
		}
		resp.Body.Close()
		return resp.StatusCode, time.Since(start), nil
	}
	direct := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: poolOf(originCA)}}}
	code, took, err := upload(direct)
	t.Logf("OBSERVED: without the proxy: status %d after %s, %v", code, took.Round(10*time.Millisecond), err)
	if err != nil || code != http.StatusRequestEntityTooLarge || took > 3*time.Second {
		t.Skip("the test client does not hear of the early answer even without a proxy; nothing to compare")
	}
	p := startProxy(t, proxyOptions{})
	code, took, err = upload(p.client())
	t.Logf("OBSERVED: through the proxy: status %d after %s, %v", code, took.Round(10*time.Millisecond), err)
	if err != nil || code != http.StatusRequestEntityTooLarge || took > 3*time.Second {
		t.Errorf("want 413 within 3 s as without the proxy, got %d after %s (%v)", code, took.Round(10*time.Millisecond), err)
	}
}

// A response that never ends (a live stream, a notification channel). The proxy
// must pass it on as it comes, must not collect it, and must let go of the
// origin when the client leaves.
func TestFinding_Edge_EndlessResponse(t *testing.T) {
	needProc(t)
	released := make(chan struct{}, 1)
	origin := tlsOriginWith(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/live" {
			io.WriteString(w, "ok")
			return
		}
		chunk := bytes.Repeat([]byte("s"), 256<<10)
		w.Header().Set("Content-Type", "application/octet-stream")
		for end := time.Now().Add(12 * time.Second); time.Now().Before(end); {
			if _, err := w.Write(chunk); err != nil {
				released <- struct{}{}
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				released <- struct{}{}
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}))
	p := startProxy(t, proxyOptions{})
	get(t, p.client(), viaLocalhost(origin.URL)+"/warm-up")
	before := p.stats()
	c := p.client()
	c.Timeout = 3 * time.Second // the client watches for three seconds, then leaves
	start := time.Now()
	gotFirst := time.Duration(0)
	if resp, err := c.Get(viaLocalhost(origin.URL) + "/live"); err == nil {
		if n, _ := resp.Body.Read(make([]byte, 1024)); n > 0 {
			gotFirst = time.Since(start)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	c.CloseIdleConnections()
	after := p.stats()
	growth := (after.peakKB - before.rssKB) / 1024
	t.Logf("OBSERVED: first bytes at the client after %s (0s = never); proxy memory +%d MiB in 3 s", gotFirst.Round(10*time.Millisecond), growth)
	if gotFirst == 0 {
		t.Error("the client received nothing of a running stream in 3 s")
	}
	if growth > 16 && os.Getenv("E2E_RACE") != "1" { // the race detector multiplies memory use (+18 MiB measured there, +6 MiB without)
		t.Errorf("the proxy collected the stream: +%d MiB in 3 s", growth)
	}
	select {
	case <-released:
		t.Logf("OBSERVED: origin released %s after the client left", time.Since(start.Add(3*time.Second)).Round(10*time.Millisecond))
	case <-time.After(4 * time.Second):
		t.Errorf("4 s after the client left, the proxy still reads the stream from the origin (memory now %d MiB)", p.stats().rssKB/1024)
	}
}

// ---------------------------------------------------------------------------
// Cases taken from the bug history of mitmproxy (github.com/mitmproxy/mitmproxy)
// ---------------------------------------------------------------------------

// mitmproxy changelog 6.0: "Fix OpenSSL requiring different CN for root and
// leaf certificates". Programs built on OpenSSL (curl, Python, Node, git)
// check a certificate differently from Go. The second certificate here is the
// comparison: same authority, same key usage, only the subject is not the
// authority's.
func TestFinding_Cert_OpenSSLAcceptsTheLeaf(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not installed")
	}
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	tc := p.tlsThroughProxy(t, hostPort(viaLocalhost(origin.URL)))
	leaf := tc.ConnectionState().PeerCertificates[0]
	tc.Close()
	t.Logf("OBSERVED: leaf subject %q, issuer %q, names %v, valid %d days, starts %s before now, own key id %d bytes, authority key id matches the authority: %v, same key id as the authority: %v",
		leaf.Subject, leaf.Issuer, leaf.DNSNames, int(leaf.NotAfter.Sub(leaf.NotBefore).Hours()/24), time.Since(leaf.NotBefore).Round(time.Second),
		len(leaf.SubjectKeyId), bytes.Equal(leaf.AuthorityKeyId, mitmCA.cert.SubjectKeyId), bytes.Equal(leaf.SubjectKeyId, mitmCA.cert.SubjectKeyId))
	dir := t.TempDir()
	write := func(name string, der []byte) string {
		f := filepath.Join(dir, name)
		must(os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
		return f
	}
	proxyLeaf := write("proxy-leaf.pem", leaf.Raw)
	control := write("control-leaf.pem", mitmCA.leaf([]string{"localhost"}, nil, time.Now().Add(-time.Minute), time.Now().Add(365*24*time.Hour)).Certificate[0])
	ca := filepath.Join(mitmCADir, "ca.crt")
	verify := func(file string, extra ...string) string {
		out, _ := exec.Command(openssl, append(append([]string{"verify", "-CAfile", ca, "-verify_hostname", "localhost"}, extra...), file)...).CombinedOutput()
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		for _, l := range lines {
			if strings.Contains(l, "error ") {
				return strings.TrimSpace(l)
			}
		}
		return strings.TrimSpace(lines[len(lines)-1])
	}
	if v, err := exec.Command(openssl, "version").Output(); err == nil {
		t.Logf("OBSERVED: %s", strings.TrimSpace(string(v)))
	}
	controlVerdict := verify(control)
	t.Logf("OBSERVED: comparison certificate (subject differs from the authority): %s", controlVerdict)
	if !strings.HasSuffix(controlVerdict, ": OK") {
		t.Skip("openssl refuses the comparison certificate as well; nothing to compare")
	}
	for _, c := range []struct {
		name  string
		extra []string
	}{{"default checks", nil}, {"strict checks (the default of Python 3.13)", []string{"-x509_strict"}}} {
		t.Run(c.name, func(t *testing.T) {
			verdict := verify(proxyLeaf, c.extra...)
			t.Logf("OBSERVED: proxy's certificate: %s; comparison: %s", verdict, verify(control, c.extra...))
			if !strings.HasSuffix(verdict, ": OK") {
				t.Errorf("openssl refuses the proxy's certificate: %s", verdict)
			}
		})
	}
}

// Real client programs, when they are installed. curl brings its own HTTP and TLS code.
func TestWorks_RealClient_Curl(t *testing.T)   { curlCases(t, false) }
func TestFinding_RealClient_Curl(t *testing.T) { curlCases(t, true) }

func curlCases(t *testing.T, findings bool) {
	sub := func(finding bool, name string, f func(t *testing.T)) {
		if finding == findings {
			t.Run(name, f)
		}
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl is not installed")
	}
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	ca := filepath.Join(mitmCADir, "ca.crt")
	base := viaLocalhost(origin.URL)
	run := func(args ...string) (string, error, time.Duration) {
		cmd := exec.Command(curl, append([]string{"-sS", "--max-time", "8", "--proxy", "http://" + p.addr()}, args...)...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + workDir}
		start := time.Now()
		out, err := cmd.CombinedOutput()
		first := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
		return first, err, time.Since(start).Round(10 * time.Millisecond)
	}
	if v, err := exec.Command(curl, "--version").Output(); err == nil {
		t.Logf("OBSERVED: %s", strings.SplitN(string(v), "\n", 2)[0])
	}
	sub(true, "accepts the certificate", func(t *testing.T) {
		out, err, _ := run("--cacert", ca, base+"/echo")
		t.Logf("OBSERVED: %q %v", out, err)
		if err != nil || out != "GET /echo|" {
			t.Errorf("curl, told to trust the proxy's authority, refuses the connection")
		}
	})
	// The rest runs with certificate checks off, to see what else happens.
	sub(false, "GET", func(t *testing.T) {
		out, err, took := run("--insecure", base+"/echo")
		t.Logf("OBSERVED: %q %v after %s", out, err, took)
		if err != nil || out != "GET /echo|" {
			t.Errorf("curl GET through the proxy failed")
		}
	})
	sub(false, "GET, HTTP/2 wanted", func(t *testing.T) {
		out, err, took := run("--insecure", "--http2", "-w", " [HTTP/%{http_version}]", base+"/echo")
		t.Logf("OBSERVED: %q %v after %s", out, err, took)
		if err != nil || !strings.HasPrefix(out, "GET /echo|") {
			t.Errorf("curl --http2 through the proxy failed")
		}
	})
	sub(false, "POST of 100 bytes", func(t *testing.T) {
		out, err, took := run("--insecure", "-o", os.DevNull, "-w", "%{http_code}", "--data-binary", strings.Repeat("p", 100), base+"/echo")
		t.Logf("OBSERVED: %q %v after %s", out, err, took)
		if err != nil || out != "200" {
			t.Errorf("curl POST through the proxy failed")
		}
	})
	sub(true, "POST of 2 MiB", func(t *testing.T) { // curl adds "Expect: 100-continue" by itself for a body this size
		big := filepath.Join(t.TempDir(), "body")
		must(os.WriteFile(big, bytes.Repeat([]byte("p"), 2<<20), 0o600))
		out, err, took := run("--insecure", "-o", os.DevNull, "-w", "%{http_code} sent=%{size_upload}", "--data-binary", "@"+big, base+"/echo")
		t.Logf("OBSERVED: %q %v after %s", out, err, took)
		if err != nil || !strings.HasPrefix(out, "200") {
			t.Errorf("curl POST of 2 MiB through the proxy failed")
		}
	})
}

// recordSpy notes the type of every TLS record that arrives on a connection.
// With TLS 1.2 the goodbye (close_notify) is a record of type 21 that can be
// seen from outside; in TLS 1.3 it is hidden among the data records.
type recordSpy struct {
	net.Conn
	mu      sync.Mutex
	pending []byte
	types   []byte
}

func (c *recordSpy) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.pending = append(c.pending, p[:n]...)
	for len(c.pending) >= 5 {
		size := 5 + int(c.pending[3])<<8 + int(c.pending[4])
		if len(c.pending) < size {
			break
		}
		c.types = append(c.types, c.pending[0])
		c.pending = c.pending[size:]
	}
	c.mu.Unlock()
	return n, err
}

func (c *recordSpy) endedWithGoodbye() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.types) > 0 && c.types[len(c.types)-1] == 21
}

// mitmproxy issue 5575 (git with GnuTLS): some TLS programs treat a connection
// that ends without the TLS goodbye as an error, and a body that ends with the
// connection is only known to be complete when the goodbye came.
//
// Go's own TLS client does not tell the two ends apart, so the test looks at
// the records on the wire, and compares with the same origin reached directly.
// (Before 25 December 2026 the second part asked for an error in a Go client. That
// cannot be had without the proxy either; what can be asked is that the client
// sees the same end with the proxy as without it.)
func TestFinding_Edge_BodyThatEndsWithTheConnection(t *testing.T) {
	fetch := func(t *testing.T, p *proxyProcess, target string) (data []byte, err error, goodbye bool) {
		var conn net.Conn
		pool := poolOf(originCA)
		if p == nil {
			conn, err = net.DialTimeout("tcp", target, 5*time.Second)
			must(err)
			t.Cleanup(func() { conn.Close() })
		} else {
			var code int
			conn, code = p.connectRaw(t, target)
			if code != http.StatusOK {
				t.Fatalf("CONNECT answered %d", code)
			}
			pool = poolOf(mitmCA)
		}
		spy := &recordSpy{Conn: conn}
		tc := tls.Client(spy, &tls.Config{RootCAs: pool, ServerName: "localhost", MaxVersion: tls.VersionTLS12})
		tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Fatalf("TLS handshake: %v", err)
		}
		fmt.Fprintf(tc, "GET /a HTTP/1.1\r\nHost: %s\r\n\r\n", target)
		data, err = io.ReadAll(tc)
		return data, err, spy.endedWithGoodbye()
	}
	t.Run("origin ends cleanly after a body without a length", func(t *testing.T) {
		target := rawTLSOrigin(t, func(c net.Conn) {
			readUntil(c, "\r\n\r\n", 5*time.Second)
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\ncomplete body")
		})
		data, err, goodbye := fetch(t, nil, target)
		t.Logf("OBSERVED without the proxy: client read %q, error %v, TLS goodbye received: %v", data, err, goodbye)
		if !goodbye {
			t.Skip("the origin of this test did not say goodbye when reached directly")
		}
		data, err, goodbye = fetch(t, startProxy(t, proxyOptions{}), target)
		t.Logf("OBSERVED through the proxy: client read %q, error %v, TLS goodbye received: %v", data, err, goodbye)
		if err != nil || !bytes.Contains(data, []byte("complete body")) || !goodbye {
			t.Errorf("want the body, a clean end and the TLS goodbye, got %q, %v, goodbye=%v", data, err, goodbye)
		}
	})
	t.Run("origin is cut off in such a body: the client must not get a goodbye", func(t *testing.T) {
		target := rawTLSOrigin(t, func(c net.Conn) {
			readUntil(c, "\r\n\r\n", 5*time.Second)
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nfirst half of the bo")
			time.Sleep(200 * time.Millisecond)
			c.(*tls.Conn).NetConn().Close() // the line drops: no TLS goodbye
		})
		data, err, goodbye := fetch(t, nil, target)
		t.Logf("OBSERVED without the proxy: client read %q, error %v, TLS goodbye received: %v", data, err, goodbye)
		if goodbye {
			t.Skip("the origin of this test said goodbye when reached directly")
		}
		data, err, goodbye = fetch(t, startProxy(t, proxyOptions{}), target)
		t.Logf("OBSERVED through the proxy: client read %q, error %v, TLS goodbye received: %v", data, err, goodbye)
		if goodbye {
			t.Errorf("the client got a cut-off body with a TLS goodbye and cannot tell that it is incomplete")
		}
		if !bytes.Contains(data, []byte("first half")) {
			t.Errorf("what the origin sent before it was cut off did not arrive: %q", data)
		}
		if isTimeout(err) {
			t.Errorf("the client was not told at all within 5 s")
		}
	})
}

func TestWorks_Edge_ClientGoodbyeReachesTheOrigin(t *testing.T) {
	{
		end := make(chan error, 1)
		target := rawTLSOrigin(t, func(c net.Conn) {
			readUntil(c, "\r\n\r\n", 5*time.Second)
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			c.SetReadDeadline(time.Now().Add(6 * time.Second))
			_, err := c.Read(make([]byte, 1))
			end <- err
		})
		p := startProxy(t, proxyOptions{})
		tc := p.tlsThroughProxy(t, target)
		fmt.Fprintf(tc, "GET /a HTTP/1.1\r\nHost: %s\r\n\r\n", target)
		tc.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := http.ReadResponse(bufio.NewReader(tc), nil); err != nil {
			t.Fatalf("no answer: %v", err)
		}
		start := time.Now()
		tc.Close()
		err := <-end
		t.Logf("OBSERVED: origin saw %v after %s", err, time.Since(start).Round(10*time.Millisecond))
		if err != io.EOF {
			t.Errorf("want a clean end at the origin, got %v", err)
		}
	}
}

// Messages that are legal but unusual; each has been a bug in mitmproxy
// (issues 5865, 848, 4799; changelog 9.0 "excess empty chunk for chunked HEAD").
// After each one, a normal request on the same connection must still work.
func TestWorks_Edge_UnusualButLegalResponses(t *testing.T) { unusualMessages(t, false) }
func TestFinding_Edge_FullURLInsideTheTunnel(t *testing.T) { unusualMessages(t, true) }

func unusualMessages(t *testing.T, fullURL bool) {
	var mu sync.Mutex
	var seen []string
	target := rawTLSOrigin(t, func(c net.Conn) {
		for {
			head := readUntil(c, "\r\n\r\n", 10*time.Second)
			if !bytes.HasSuffix(head, []byte("\r\n\r\n")) {
				return
			}
			line := string(head[:bytes.Index(head, []byte("\r\n"))])
			mu.Lock()
			seen = append(seen, line)
			mu.Unlock()
			out := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
			switch {
			case strings.Contains(line, "/304"):
				out = "HTTP/1.1 304 Not Modified\r\nContent-Length: 1234\r\nETag: \"v1\"\r\n\r\n"
			case strings.Contains(line, "/204"):
				out = "HTTP/1.1 204 No Content\r\n\r\n"
			case strings.HasPrefix(line, "HEAD "):
				out = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
			case strings.Contains(line, "/both"):
				out = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
			}
			io.WriteString(c, out)
		}
	})
	p := startProxy(t, proxyOptions{})
	for _, c := range []struct {
		name, method, uri string
		status            int
		body, wantLine    string
	}{
		{"304 that carries a Content-Length", "GET", "/304", 304, "", ""},
		{"204", "GET", "/204", 204, "", ""},
		{"HEAD answered with Transfer-Encoding chunked", "HEAD", "/head", 200, "", ""},
		{"response with both Content-Length and Transfer-Encoding", "GET", "/both", 200, "hello", ""},
		{"full URL in the request line inside the tunnel", "GET", "https://" + target + "/absolute", 200, "ok", "GET https://" + target + "/absolute HTTP/1.1"},
	} {
		if (c.wantLine != "") != fullURL {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			tc := p.tlsThroughProxy(t, target)
			br := bufio.NewReader(tc)
			do := func(method, uri string) (int, string, http.Header, error) {
				tc.SetDeadline(time.Now().Add(4 * time.Second))
				fmt.Fprintf(tc, "%s %s HTTP/1.1\r\nHost: %s\r\n\r\n", method, uri, target)
				resp, err := http.ReadResponse(br, &http.Request{Method: method})
				if err != nil {
					return 0, "", nil, err
				}
				body, err := io.ReadAll(resp.Body)
				return resp.StatusCode, string(body), resp.Header, err
			}
			status, body, header, err := do(c.method, c.uri)
			t.Logf("OBSERVED: %d %q %v, headers %v", status, body, err, header)
			if err != nil || status != c.status || body != c.body {
				t.Errorf("want %d %q, got %d %q, %v", c.status, c.body, status, body, err)
			}
			if c.wantLine != "" {
				mu.Lock()
				got := seen[len(seen)-1]
				mu.Unlock()
				if got != c.wantLine {
					t.Errorf("the origin received %q, the client sent %q", got, c.wantLine)
				}
			}
			status, body, _, err = do("GET", "/after")
			if err != nil || status != 200 || body != "ok" {
				t.Errorf("the next request on the same connection: %d %q, %v", status, body, err)
			}
		})
	}
}

// mitmproxy issue 6620 (open): memory grows with all data ever sent through a WebSocket.
func TestWorks_Edge_WSS_MemoryStaysFlatOverManyMessages(t *testing.T) {
	needProc(t)
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	p.discard.Store(true)
	c := p.dialWS(t, origin)
	msg := bytes.Repeat([]byte{0xA5}, 1<<20)
	send := func(n int) {
		for i := 0; i < n; i++ {
			c.SetWriteDeadline(time.Now().Add(20 * time.Second))
			c.SetReadDeadline(time.Now().Add(20 * time.Second))
			if err := c.WriteMessage(websocket.BinaryMessage, msg); err != nil {
				t.Fatalf("message %d: write: %v", i, err)
			}
			if _, got, err := c.ReadMessage(); err != nil || len(got) != len(msg) {
				t.Fatalf("message %d: read %d bytes, %v", i, len(got), err)
			}
		}
	}
	send(8)
	early := p.stats()
	start := time.Now()
	send(120)
	late := p.stats()
	t.Logf("OBSERVED: after 8 MiB: %s; after 128 MiB on the same connection: %s (%s)", early, late, time.Since(start).Round(100*time.Millisecond))
	if grown := (late.rssKB - early.rssKB) / 1024; grown > 32 {
		t.Errorf("memory grew by %d MiB while 120 MiB passed through one WebSocket", grown)
	}
}

// mitmproxy has fixed IPv6 handling several times (changelog 4.0, 10.2, 12.x).
func TestFinding_Edge_IPv6Address(t *testing.T) {
	listen := func() net.Listener {
		l, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("no IPv6 loopback here: %v", err)
		}
		return l
	}
	plain := httptest.NewUnstartedServer(originHandler())
	plain.Listener.Close()
	plain.Listener = listen()
	plain.Start()
	t.Cleanup(plain.Close)
	secure := httptest.NewUnstartedServer(originHandler())
	secure.Listener.Close()
	secure.Listener = listen()
	secure.TLS = &tls.Config{Certificates: []tls.Certificate{goodOriginCert()}}
	secure.StartTLS()
	t.Cleanup(secure.Close)
	p := startProxy(t, proxyOptions{})
	t.Run("plain HTTP", func(t *testing.T) {
		c := p.client()
		c.Timeout = 5 * time.Second
		resp, err := c.Get(plain.URL + "/echo")
		if err != nil {
			t.Fatalf("%s: %v", plain.URL, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "GET /echo|" {
			t.Errorf("%s: %d %q", plain.URL, resp.StatusCode, body)
		}
	})
	t.Run("tunnel", func(t *testing.T) {
		target := hostPort(secure.URL)
		conn, code := p.connectRaw(t, target)
		if code != 200 {
			t.Fatalf("CONNECT %s answered %d", target, code)
		}
		tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
		tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Fatalf("TLS handshake: %v", err)
		}
		leaf := tc.ConnectionState().PeerCertificates[0]
		t.Logf("OBSERVED: certificate for names %q, addresses %v", leaf.DNSNames, leaf.IPAddresses)
		fmt.Fprintf(tc, "GET /echo HTTP/1.1\r\nHost: %s\r\n\r\n", target)
		resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
		if err != nil {
			t.Fatalf("no answer through the tunnel: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || string(body) != "GET /echo|" {
			t.Errorf("got %d %q", resp.StatusCode, body)
		}
		if err := leaf.VerifyHostname("::1"); err != nil {
			t.Errorf("a client that checks would refuse the certificate: %v", err)
		}
	})
}

// Second half of the case "tunnel to an address, name in the TLS hello": the
// origin has to be asked for the name the client asked for, or a server that
// hosts several sites answers with the wrong one.
func TestFinding_Edge_TunnelToAddress_OriginIsAskedForTheName(t *testing.T) {
	asked := make(chan string, 4)
	cert := goodOriginCert()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		asked <- h.ServerName
		return &cert, nil
	}})
	must(err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				readUntil(c, "\r\n\r\n", 5*time.Second)
				io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			}()
		}
	}()
	p := startProxy(t, proxyOptions{})
	conn, code := p.connectRaw(t, l.Addr().String())
	if code != 200 {
		t.Fatalf("CONNECT answered %d", code)
	}
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	fmt.Fprintf(tc, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	select {
	case name := <-asked:
		t.Logf("OBSERVED: the client asked for %q, the origin was asked for %q", "localhost", name)
		if name != "localhost" {
			t.Errorf("the origin was asked for %q instead of %q", name, "localhost")
		}
	case <-time.After(5 * time.Second):
		t.Error("the origin was never contacted")
	}
}

// ---------------------------------------------------------------------------
// Long run
// ---------------------------------------------------------------------------

// A mixed load for a set time (E2E_SOAK=10m, 8h, ...), with the failures a proxy
// meets in real use mixed in. Requests that have to work must all work, one
// WebSocket has to stay up for the whole time, and at the end the proxy must not
// hold more connections or noticeably more memory than at the start.
func TestFinding_LongRun_NothingAccumulates(t *testing.T) {
	d, err := time.ParseDuration(os.Getenv("E2E_SOAK"))
	if err != nil || d <= 0 {
		t.Skip("set E2E_SOAK to a duration (for example 10m) to run")
	}
	needProc(t)
	mux := http.NewServeMux()
	mux.Handle("/", originHandler())
	mux.HandleFunc("/break", breakOffMidBody)
	origin := tlsOriginWith(t, mux)
	plain := plainOrigin(t)
	base := viaLocalhost(origin.URL)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_, deadPort, _ := net.SplitHostPort(l.Addr().String())
	l.Close()

	p := startProxy(t, proxyOptions{})
	p.discard.Store(true)
	keep := p.client() // keeps its connections
	fresh := func() *http.Client {
		c := p.client()
		c.Transport.(*http.Transport).DisableKeepAlives = true
		return c
	}

	var failures []string
	var failed int
	fail := func(what string, err error) {
		failed++
		if len(failures) < 8 {
			failures = append(failures, fmt.Sprintf("%s: %v", what, err))
		}
	}
	fetch := func(c *http.Client, method, target string) error {
		req, _ := http.NewRequest(method, target, strings.NewReader("soak"))
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status %d", resp.StatusCode)
		}
		return nil
	}
	wsSession := func(drop bool) error {
		c, _, err := p.wsDialer(false).Dial(wsURL(base, "/ws"), nil)
		if err != nil {
			return err
		}
		defer c.Close()
		for i := 0; i < 5; i++ {
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := c.WriteMessage(websocket.TextMessage, []byte("soak")); err != nil {
				return err
			}
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, _, err := c.ReadMessage(); err != nil {
				return err
			}
		}
		if drop {
			dropTCP(c)
			return nil
		}
		c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(2*time.Second))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		c.ReadMessage() // wait for the close to come back
		return nil
	}
	cycle := func() {
		if err := fetch(fresh(), http.MethodGet, base+"/echo"); err != nil {
			fail("https, new connection", err)
		}
		if err := fetch(keep, http.MethodPost, base+"/echo"); err != nil {
			fail("https, kept connection", err)
		}
		if err := fetch(keep, http.MethodGet, plain.URL+"/echo"); err != nil {
			fail("http", err)
		}
		if err := wsSession(false); err != nil {
			fail("websocket session", err)
		}
		// From here on: things that go wrong in real use. Their outcome is not judged, only what they leave behind.
		wsSession(true)                                                   // client vanishes mid-session
		fetch(fresh(), http.MethodGet, "https://localhost:"+deadPort+"/") // origin down
		fetch(fresh(), http.MethodGet, base+"/break")                     // origin breaks off mid-body
		if conn, err := net.DialTimeout("tcp", p.addr(), 2*time.Second); err == nil {
			fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hostPort(base), hostPort(base))
			conn.Close() // client asks for a tunnel and leaves
		}
	}

	for i := 0; i < 3; i++ { // warm-up, so that one-time costs are not counted as growth
		cycle()
	}
	failures, failed = nil, 0
	time.Sleep(2 * time.Second)
	start := p.stats()
	t.Logf("OBSERVED: start:  %s", start)

	// One WebSocket that stays for the whole run, like a notification channel.
	var longOK atomic.Int64
	longErr := make(chan error, 1)
	stopLong := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, _, err := p.wsDialer(false).Dial(wsURL(base, "/ws"), nil)
		if err != nil {
			longErr <- err
			return
		}
		defer c.Close()
		for i := 0; ; i++ {
			select {
			case <-stopLong:
				c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(2*time.Second))
				return
			case <-time.After(2 * time.Second):
			}
			c.WriteControl(websocket.PingMessage, []byte("k"), time.Now().Add(2*time.Second))
			msg := fmt.Sprintf("long-lived %d", i)
			c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := c.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
				longErr <- fmt.Errorf("after %d messages: %w", i, err)
				return
			}
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, got, err := c.ReadMessage(); err != nil || string(got) != msg {
				longErr <- fmt.Errorf("after %d messages: %q %v", i, got, err)
				return
			}
			longOK.Add(1)
		}
	}()

	deadline := time.Now().Add(d)
	nextSample := time.Now().Add(d / 10)
	cycles := 0
	for time.Now().Before(deadline) {
		cycle()
		cycles++
		if time.Now().After(nextSample) {
			t.Logf("OBSERVED: %5.0f s: %s, %d cycles", time.Since(deadline.Add(-d)).Seconds(), p.stats(), cycles)
			nextSample = nextSample.Add(d / 10)
		}
		time.Sleep(50 * time.Millisecond)
	}
	close(stopLong)
	wg.Wait()
	keep.CloseIdleConnections()
	time.Sleep(3 * time.Second) // let everything that is going to close, close
	end := p.stats()
	t.Logf("OBSERVED: end:    %s", end)
	t.Logf("OBSERVED: %d cycles in %s, %d lines of proxy output, long-lived WebSocket: %d messages", cycles, d, p.lines.Load(), longOK.Load())

	if failed > 0 {
		t.Errorf("%d requests that have to work failed, the first ones: %s", failed, strings.Join(failures, "; "))
	}
	select {
	case err := <-longErr:
		t.Errorf("the long-lived WebSocket did not survive the run: %v", err)
	default:
	}
	if end.fds > start.fds+8 {
		t.Errorf("open descriptors grew from %d to %d over %d cycles: connections are left behind", start.fds, end.fds, cycles)
	}
	if end.rssKB > start.rssKB+(64<<10) {
		t.Errorf("memory grew from %d to %d MiB", start.rssKB/1024, end.rssKB/1024)
	}
}

// ---------------------------------------------------------------------------
// Found by reading the code again before the release of 2.0.0
// ---------------------------------------------------------------------------

// rawOrigin is a plain TCP server whose every byte the test decides.
func rawOrigin(t *testing.T, serve func(c net.Conn)) (hostPort string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); serve(c) }()
		}
	}()
	return l.Addr().String()
}

// A line of a head that is exactly as long as the proxy's read buffer, or one
// byte shorter, so that the line's own end arrives alone in the next read. It
// must not be taken for the empty line that ends the head. Plain HTTP, where
// the proxy reads the heads itself; both directions.
func TestFinding_Plain_HeadLineAsLongAsTheReadBuffer(t *testing.T) {
	for _, length := range []int{16383, 16384, 32768} {
		t.Run(strconv.Itoa(length), func(t *testing.T) {
			gotRequest := make(chan []byte, 1)
			responseLine := "X-Long: " + strings.Repeat("r", length-len("X-Long: "))
			target := rawOrigin(t, func(c net.Conn) {
				gotRequest <- readUntil(c, "\r\n\r\n", 5*time.Second)
				io.WriteString(c, "HTTP/1.1 200 OK\r\n"+responseLine+"\r\nContent-Length: 2\r\n\r\nok")
				readUntil(c, "never", 2*time.Second)
			})
			p := startProxy(t, proxyOptions{})
			conn, err := net.DialTimeout("tcp", p.addr(), 5*time.Second)
			must(err)
			defer conn.Close()
			start := "GET http://" + target + "/long?"
			end := " HTTP/1.1"
			requestLine := start + strings.Repeat("q", length-len(start)-len(end)) + end
			_, err = io.WriteString(conn, requestLine+"\r\nHost: "+target+"\r\nX-After: the long line\r\n\r\n")
			must(err)
			select {
			case got := <-gotRequest:
				if !bytes.Contains(got, []byte("X-After: the long line\r\n\r\n")) {
					t.Errorf("the origin did not get the whole head: %d bytes, ending %q", len(got), got[max(0, len(got)-60):])
				}
			case <-time.After(6 * time.Second):
				t.Fatalf("a request line of %d bytes did not reach the origin", length)
			}
			answer := readUntil(conn, "ok", 5*time.Second)
			if !bytes.HasPrefix(answer, []byte("HTTP/1.1 200 OK\r\n"+responseLine+"\r\nContent-Length: 2\r\n\r\nok")) {
				t.Errorf("the client did not get the response with a header line of %d bytes: %d bytes, starting %q", length, len(answer), answer[:min(len(answer), 40)])
			}
		})
	}
}

// An origin answers with a head that the proxy cannot read (a line without a
// colon, which browsers put up with). The proxy cannot tell where that answer
// ends, so it must not go on using the connection: the client's next request,
// meant for another origin, must not reach the first one.
func TestFinding_Plain_AfterAnAnswerItCannotRead_NothingMoreGoesToThatOrigin(t *testing.T) {
	strayed := make(chan []byte, 1)
	first := rawOrigin(t, func(c net.Conn) {
		readUntil(c, "\r\n\r\n", 5*time.Second)
		io.WriteString(c, "HTTP/1.1 200 OK\r\nthis line has no colon\r\nContent-Length: 2\r\n\r\nhi")
		strayed <- readUntil(c, "\r\n\r\n", 3*time.Second)
	})
	second := plainOrigin(t)
	p := startProxy(t, proxyOptions{})
	conn, err := net.DialTimeout("tcp", p.addr(), 5*time.Second)
	must(err)
	defer conn.Close()
	fmt.Fprintf(conn, "GET http://%[1]s/one HTTP/1.1\r\nHost: %[1]s\r\n\r\n", first)
	if got := readUntil(conn, "hi", 5*time.Second); !bytes.HasSuffix(got, []byte("\r\n\r\nhi")) {
		t.Fatalf("the client did not get the first answer: %q", got)
	}
	fmt.Fprintf(conn, "GET http://%[1]s/hello HTTP/1.1\r\nHost: %[1]s\r\nCookie: for-the-second-origin\r\n\r\n", hostPort(second.URL))
	rest := readUntil(conn, "never", 4*time.Second)
	if got := <-strayed; len(got) > 0 {
		t.Errorf("the first origin received the request for the second one: %q", got)
	}
	t.Logf("OBSERVED: after the second request the client read %q", rest)
	conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); isTimeout(err) {
		t.Errorf("the client's connection is still open and silent; it should be ended, so that the client sends the request again")
	}
}

// A compressed body is unpacked for the log up to the limit. When more would
// have followed, the entry has to say that it is cut; and a cut in the middle
// of a character must not turn the whole body into hex.
func TestFinding_Log_BodyCutAfterUnpackingOrInsideACharacter(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/packed", func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Write(bytes.Repeat([]byte("0123456789"), 300)) // 3000 bytes, a few dozen when packed
		zw.Close()
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(buf.Bytes())
	})
	mux.HandleFunc("/umlauts", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "x"+strings.Repeat("ä", 1000)) // every limit of even size falls inside an "ä"
	})
	mux.HandleFunc("/binary", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte{0xde, 0xad, 0xbe, 0xef})
	})
	mux.HandleFunc("/text", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "deadbeef")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	p := startProxy(t, proxyOptions{args: []string{"-log-body-limit", "1000"}})
	entry := func(path string) map[string]any {
		t.Helper()
		_, _ = get(t, p.client(), srv.URL+path)
		evs := p.waitEvents(1, byTypeAndURL("http_response", path))
		if len(evs) != 1 {
			t.Fatalf("%s: %d response entries", path, len(evs))
		}
		return evs[0]
	}

	packed := entry("/packed")
	if body := fmt.Sprint(packed["body"]); len(body) != 1000 || !strings.HasPrefix(body, "0123456789") {
		t.Errorf("/packed: logged body has %d characters, want the first 1000 of the unpacked text", len(body))
	}
	if packed["bodyTruncated"] != true {
		t.Errorf("/packed: 3000 bytes were unpacked and 1000 logged, and the entry does not say that it is cut: %v", keysOf(packed))
	}

	umlauts := entry("/umlauts")
	body := fmt.Sprint(umlauts["body"])
	if !strings.HasPrefix(body, "xää") || umlauts["bodyHex"] == true {
		t.Errorf("/umlauts: a cut inside a character turned the text into something else: %q...", body[:min(len(body), 20)])
	}
	if umlauts["bodyTruncated"] != true {
		t.Errorf("/umlauts: the entry does not say that it is cut")
	}

	binary, text := entry("/binary"), entry("/text")
	if binary["body"] != "deadbeef" || binary["bodyHex"] != true {
		t.Errorf("/binary: body %q, bodyHex %v; want hex and the entry saying so", binary["body"], binary["bodyHex"])
	}
	if text["body"] != "deadbeef" || text["bodyHex"] != nil {
		t.Errorf("/text: body %q, bodyHex %v; want the text and no bodyHex", text["body"], text["bodyHex"])
	}
}

// Plain HTTP: the origin takes the request and never answers, and it does not
// react when the client leaves either. The proxy must not hold that connection
// for ever. Its limit for a side that stays silent after the other one has
// ended is two minutes, so this test takes that long; it runs when E2E_SOAK is set.
// What is measured is the number of descriptors the proxy has open.
func TestFinding_Plain_OriginSilentForEver_ClientGone_IsReleasedInTheEnd(t *testing.T) {
	if os.Getenv("E2E_SOAK") == "" {
		t.Skip("takes two minutes; set E2E_SOAK to run it")
	}
	needProc(t)
	target := rawOrigin(t, func(c net.Conn) {
		io.Copy(io.Discard, c) // takes everything, says nothing, and stays when the other side has finished sending
		time.Sleep(4 * time.Minute)
	})
	p := startProxy(t, proxyOptions{})
	atRest := p.stats().fds
	conn, err := net.DialTimeout("tcp", p.addr(), 5*time.Second)
	must(err)
	fmt.Fprintf(conn, "GET http://%[1]s/silent HTTP/1.1\r\nHost: %[1]s\r\n\r\n", target)
	time.Sleep(300 * time.Millisecond)
	during := p.stats().fds
	conn.Close()
	left := time.Now()
	for time.Since(left) < 150*time.Second {
		time.Sleep(time.Second)
		if p.stats().fds <= atRest {
			after := time.Since(left).Round(time.Second)
			t.Logf("OBSERVED: descriptors %d at rest, %d during the request, %d again %s after the client left", atRest, during, atRest, after)
			if after < 100*time.Second {
				t.Errorf("released after %s; the limit for a silent side is two minutes, and a slow origin must have that time", after)
			}
			return
		}
	}
	t.Errorf("150 s after the client left the proxy still holds its connection to the origin: descriptors %d at rest, %d now", atRest, p.stats().fds)
}
