// Black-box tests: they build the proxy, start it as a child process the way a
// parent program would, and talk to it over real sockets. Nothing in here calls
// into the proxy's code, so the same tests hold before and after any refactoring.
//
// Test names:
//
//	TestWorks_*    behaviour that works and must keep working
//	TestPin_*      behaviour that is a decision and not a fault, recorded as it is
//	TestFinding_*  behaviour the proxy should have; a failure is an open finding
package main_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// ---------------------------------------------------------------------------
// Fixtures created once per test run. No key material is stored in the repository.
// ---------------------------------------------------------------------------

type authority struct {
	cert    *x509.Certificate
	key     *rsa.PrivateKey
	certPEM []byte
	keyPEM  []byte
}

var (
	proxyBinary  string     // the proxy, built from the working tree
	workDir      string     // temp dir for this run
	mitmCA       *authority // the authority the proxy signs leaf certificates with
	originCA     *authority // the authority that signs the "good" origin certificate
	strangerCA   *authority // an authority the proxy does not know
	mitmCADir    string     // directory holding ca.crt + ca.key for the proxy
	originBundle string     // PEM file handed to the proxy as its trust store
)

func TestMain(m *testing.M) {
	var err error
	workDir, err = os.MkdirTemp("", "micromitmproxy-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "temp dir:", err)
		os.Exit(2)
	}

	proxyBinary = filepath.Join(workDir, "proxy-under-test")
	if runtime.GOOS == "windows" {
		proxyBinary += ".exe"
	}
	if other := os.Getenv("E2E_PROXY_BINARY"); other != "" {
		// Another proxy stands in, behind an adapter that speaks our command line
		// and log format: the same tests then show how that one behaves.
		proxyBinary = other
	} else {
		buildArgs := []string{"build", "-o", proxyBinary}
		if os.Getenv("E2E_RACE") == "1" {
			buildArgs = append(buildArgs, "-race")
		}
		buildArgs = append(buildArgs, ".")
		if out, err := exec.Command("go", buildArgs...).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "building the proxy failed: %v\n%s\n", err, out)
			os.Exit(2)
		}
	}

	mitmCA = newAuthority("E2E MITM CA")
	originCA = newAuthority("E2E Origin CA")
	strangerCA = newAuthority("E2E Stranger CA")

	mitmCADir = filepath.Join(workDir, "ca")
	must(os.Mkdir(mitmCADir, 0o700))
	must(os.WriteFile(filepath.Join(mitmCADir, "ca.crt"), mitmCA.certPEM, 0o600))
	must(os.WriteFile(filepath.Join(mitmCADir, "ca.key"), mitmCA.keyPEM, 0o600))

	originBundle = filepath.Join(workDir, "origin-ca.pem")
	must(os.WriteFile(originBundle, originCA.certPEM, 0o600))

	code := m.Run()
	os.RemoveAll(workDir)
	os.Exit(code)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func newAuthority(commonName string) *authority {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{Organization: []string{"MicroMITMProxy tests"}, CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(err)
	cert, err := x509.ParseCertificate(der)
	must(err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	must(err)
	return &authority{
		cert:    cert,
		key:     key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
}

func randomSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	must(err)
	return n
}

// leaf issues a server certificate. dnsNames and ips go into the subject alternative names.
func (a *authority) leaf(dnsNames []string, ips []net.IP, notBefore, notAfter time.Time) tls.Certificate {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: "e2e origin"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	must(err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

var loopbackIPs = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}

func goodOriginCert() tls.Certificate {
	return originCA.leaf([]string{"localhost"}, loopbackIPs, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
}

// ---------------------------------------------------------------------------
// The proxy as a child process
// ---------------------------------------------------------------------------

type proxyProcess struct {
	t       *testing.T
	cmd     *exec.Cmd
	port    int
	mu      sync.Mutex
	events  []map[string]any // parsed JSON lines from stdout
	other   []string         // stdout lines that were not JSON
	stderr  bytes.Buffer
	exited  chan struct{}
	waitErr error
	discard atomic.Bool  // long runs: count stdout lines instead of keeping them
	lines   atomic.Int64 // lines counted while discard is set
}

type proxyOptions struct {
	dir  string   // working directory; default: the directory with the test authority
	args []string // command line
	env  []string // extra environment, KEY=value
}

// startProxy starts the proxy and waits for its "up" event.
func startProxy(t *testing.T, o proxyOptions) *proxyProcess {
	t.Helper()
	p, up := launchProxy(t, o)
	select {
	case <-up:
	case <-p.exited:
		t.Fatalf("proxy exited before reporting its port: %v\nstdout: %v\nstderr: %s", p.waitErr, p.snapshot(), p.stderrText())
	case <-time.After(15 * time.Second):
		t.Fatalf("proxy did not report its port within 15 s\nstdout: %v", p.snapshot())
	}
	return p
}

// launchProxy starts the proxy without waiting; the channel closes on the "up" event.
func launchProxy(t *testing.T, o proxyOptions) (*proxyProcess, <-chan struct{}) {
	t.Helper()
	if o.dir == "" {
		o.dir = mitmCADir
	}
	p := &proxyProcess{t: t, exited: make(chan struct{})}
	p.cmd = exec.Command(proxyBinary, o.args...)
	p.cmd.Dir = o.dir
	// A closed environment: the proxy trusts only the origin authority of this test run.
	p.cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + workDir,
		"SSL_CERT_FILE=" + originBundle,
		"SSL_CERT_DIR=" + filepath.Join(workDir, "no-such-dir"),
	}, o.env...)
	stdout, err := p.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	p.cmd.Stderr = &lockedWriter{mu: &p.mu, w: &p.stderr}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}

	up := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 1024*1024), 256*1024*1024)
		seenUp := false
		for sc.Scan() {
			line := sc.Text()
			if p.discard.Load() {
				p.lines.Add(1)
				continue
			}
			var ev map[string]any
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				p.mu.Lock()
				p.other = append(p.other, line)
				p.mu.Unlock()
				continue
			}
			p.mu.Lock()
			p.events = append(p.events, ev)
			if !seenUp && ev["type"] == "up" {
				if n, err := strconv.Atoi(fmt.Sprint(ev["body"])); err == nil {
					p.port = n
					seenUp = true
					close(up)
				}
			}
			p.mu.Unlock()
		}
	}()
	go func() {
		<-readerDone
		p.waitErr = p.cmd.Wait()
		close(p.exited)
	}()
	t.Cleanup(func() {
		if p.cmd.Process != nil {
			p.cmd.Process.Kill()
		}
		select {
		case <-p.exited:
		case <-time.After(5 * time.Second):
		}
		if s := p.stderrText(); strings.Contains(s, "DATA RACE") || strings.Contains(s, "panic:") {
			t.Errorf("proxy wrote a race report or panic to stderr:\n%s", s)
		}
	})
	return p, up
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

func (p *proxyProcess) stderrText() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stderr.String()
}

func (p *proxyProcess) snapshot() []map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]map[string]any(nil), p.events...)
}

func (p *proxyProcess) addr() string { return "127.0.0.1:" + strconv.Itoa(p.port) }

func (p *proxyProcess) url() *url.URL {
	return &url.URL{Scheme: "http", Host: p.addr()}
}

// waitEvents waits until at least n events match and returns them.
func (p *proxyProcess) waitEvents(n int, match func(map[string]any) bool) []map[string]any {
	p.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var got []map[string]any
		for _, ev := range p.snapshot() {
			if match(ev) {
				got = append(got, ev)
			}
		}
		if len(got) >= n || time.Now().After(deadline) {
			return got
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func byTypeAndURL(typ, urlPart string) func(map[string]any) bool {
	return func(ev map[string]any) bool {
		return ev["type"] == typ && strings.Contains(fmt.Sprint(ev["url"]), urlPart)
	}
}

// client returns an HTTP client that goes through the proxy and trusts only the proxy's authority.
func (p *proxyProcess) client() *http.Client {
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(p.url()),
			TLSClientConfig:   &tls.Config{RootCAs: poolOf(mitmCA)},
			ForceAttemptHTTP2: true,
		},
	}
}

func poolOf(a *authority) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(a.cert)
	return pool
}

// wsDialer returns a WebSocket dialer that goes through the proxy with CONNECT, as browsers do.
func (p *proxyProcess) wsDialer(compression bool) *websocket.Dialer {
	return &websocket.Dialer{
		Proxy:             http.ProxyURL(p.url()),
		TLSClientConfig:   &tls.Config{RootCAs: poolOf(mitmCA)},
		HandshakeTimeout:  10 * time.Second,
		EnableCompression: compression,
	}
}

// ---------------------------------------------------------------------------
// Origin servers
// ---------------------------------------------------------------------------

func originHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Origin", "e2e")
		w.Header().Set("X-Seen-Method", r.Method)
		w.Header().Set("X-Seen-Proto", r.Proto)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "%s %s|%s", r.Method, r.URL.RequestURI(), body)
	})

	mux.HandleFunc("/gzip", func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Write([]byte(strings.Repeat("plain text that was gzip-compressed by the origin. ", 20)))
		zw.Close()
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write(buf.Bytes())
	})

	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(1500 * time.Millisecond)
		fmt.Fprint(w, "data: second\n\n")
	})

	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
		w.Header().Set("Content-Type", "application/octet-stream")
		chunk := bytes.Repeat([]byte("x"), 64*1024)
		for n > 0 {
			if n < len(chunk) {
				chunk = chunk[:n]
			}
			w.Write(chunk)
			n -= len(chunk)
		}
	})

	echoLoop := func(c *websocket.Conn) {
		defer c.Close()
		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			if err := c.WriteMessage(mt, msg); err != nil {
				return
			}
		}
	}
	plain := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	compressed := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }, EnableCompression: true}

	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if c, err := plain.Upgrade(w, r, nil); err == nil {
			echoLoop(c)
		}
	})
	mux.HandleFunc("/ws-compressed", func(w http.ResponseWriter, r *http.Request) {
		if c, err := compressed.Upgrade(w, r, nil); err == nil {
			echoLoop(c)
		}
	})
	// The server speaks first, immediately after the handshake.
	mux.HandleFunc("/ws-hello", func(w http.ResponseWriter, r *http.Request) {
		if c, err := plain.Upgrade(w, r, nil); err == nil {
			c.WriteMessage(websocket.TextMessage, []byte("hello from the server"))
			echoLoop(c)
		}
	})
	// The same, but the handshake answer and the first frame leave in one write,
	// so they can reach the proxy in a single read.
	mux.HandleFunc("/ws-hello-one-write", func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		const msg = "hello from the server"
		out := []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n")
		out = append(out, 0x81, byte(len(msg))) // one unmasked text frame
		out = append(out, msg...)
		conn.Write(out)
		io.Copy(io.Discard, conn) // stay until the client leaves
	})
	return mux
}

func plainOrigin(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(originHandler())
	t.Cleanup(srv.Close)
	return srv
}

func tlsOrigin(t *testing.T, cert tls.Certificate) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(originHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// viaLocalhost rewrites http(s)://127.0.0.1:port to the host name "localhost".
func viaLocalhost(serverURL string) string {
	return strings.Replace(serverURL, "127.0.0.1", "localhost", 1)
}

func hostPort(serverURL string) string {
	u, err := url.Parse(serverURL)
	must(err)
	return u.Host
}

func get(t *testing.T, c *http.Client, target string) (*http.Response, string) {
	t.Helper()
	resp, err := c.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading %s: %v", target, err)
	}
	return resp, string(body)
}

// ---------------------------------------------------------------------------
// Start-up
// ---------------------------------------------------------------------------

func TestWorks_ReportsPortAndListensOnLoopbackOnly(t *testing.T) {
	p := startProxy(t, proxyOptions{})
	if p.port < 1 || p.port > 65535 {
		t.Fatalf("port from the up event = %d", p.port)
	}
	c, err := net.DialTimeout("tcp", p.addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("loopback connect: %v", err)
	}
	c.Close()

	addrs, _ := net.InterfaceAddrs()
	tried := 0
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.IsLoopback() || ipn.IP.To4() == nil {
			continue
		}
		tried++
		target := net.JoinHostPort(ipn.IP.String(), strconv.Itoa(p.port))
		if c, err := net.DialTimeout("tcp", target, time.Second); err == nil {
			c.Close()
			t.Errorf("proxy is reachable on a non-loopback address: %s", target)
		}
	}
	if tried == 0 {
		t.Log("no non-loopback IPv4 address on this machine; only the loopback connect was checked")
	}
}

func TestWorks_PortFlag(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	p := startProxy(t, proxyOptions{args: []string{"-port", strconv.Itoa(port)}})
	if p.port != port {
		t.Fatalf("asked for port %d, up event says %d", port, p.port)
	}
}

func TestPin_InvalidPortExitsWithCode1(t *testing.T) {
	p, _ := launchProxy(t, proxyOptions{args: []string{"-port", "70000"}})
	select {
	case <-p.exited:
	case <-time.After(10 * time.Second):
		t.Fatal("proxy kept running with an invalid port")
	}
	if code := p.cmd.ProcessState.ExitCode(); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
}

// Without ca.crt and ca.key in the working directory, and with nothing compiled
// in, the proxy creates an authority of its own there and works with it.
func TestWorks_Authority_CreatedWhenMissing(t *testing.T) {
	dir := filepath.Join(workDir, "own-ca-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	must(os.Mkdir(dir, 0o700))
	p := startProxy(t, proxyOptions{dir: dir})

	certPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatalf("no certificate was written: %v", err)
	}
	keyInfo, err := os.Stat(filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatalf("no private key was written: %v", err)
	}
	if runtime.GOOS != "windows" && keyInfo.Mode().Perm() != 0o600 {
		t.Errorf("ca.key has mode %04o, want 0600: the private key is for its owner only", keyInfo.Mode().Perm())
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("ca.crt is not PEM")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	must(err)
	if !ca.IsCA || ca.KeyUsage != x509.KeyUsageCertSign {
		t.Errorf("IsCA=%v KeyUsage=%v, want an authority that can sign certificates and nothing else", ca.IsCA, ca.KeyUsage)
	}
	if !ca.MaxPathLenZero {
		t.Error("the authority may sign further authorities; want path length 0")
	}
	if left := time.Until(ca.NotAfter); left < 700*24*time.Hour || left > 740*24*time.Hour {
		t.Errorf("valid for %v, want about two years", left)
	}
	said := p.waitEvents(1, func(ev map[string]any) bool {
		return ev["type"] == "info" && strings.Contains(fmt.Sprint(ev["body"]), "Created a certificate authority")
	})
	if len(said) != 1 {
		t.Errorf("want one info entry about the new authority, got %d", len(said))
	}

	// A client that trusts the new certificate, and only that, reaches an HTTPS origin.
	origin := tlsOrigin(t, goodOriginCert())
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	client := func(p *proxyProcess) *http.Client {
		return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
			Proxy: http.ProxyURL(p.url()), TLSClientConfig: &tls.Config{RootCAs: pool}}}
	}
	if resp, body := get(t, client(p), viaLocalhost(origin.URL)+"/echo?own=1"); resp.StatusCode != 200 || body != "GET /echo?own=1|" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}

	// A second start in the same directory uses the pair that is there.
	p.cmd.Process.Kill()
	<-p.exited
	again := startProxy(t, proxyOptions{dir: dir})
	if now, _ := os.ReadFile(filepath.Join(dir, "ca.crt")); !bytes.Equal(now, certPEM) {
		t.Error("the second start replaced ca.crt")
	}
	if resp, body := get(t, client(again), viaLocalhost(origin.URL)+"/echo?own=2"); resp.StatusCode != 200 || body != "GET /echo?own=2|" {
		t.Fatalf("second start: status=%d body=%q", resp.StatusCode, body)
	}
	for _, ev := range again.snapshot() {
		if strings.Contains(fmt.Sprint(ev["body"]), "Created a certificate authority") {
			t.Error("the second start says it created an authority")
		}
	}
}

// Half a pair is a mistake of whoever set the directory up. The proxy does not
// guess: it refuses to start and leaves the file as it is.
func TestWorks_Authority_HalfPairRefused(t *testing.T) {
	for _, present := range []string{"ca.crt", "ca.key"} {
		t.Run("only_"+present, func(t *testing.T) {
			dir := filepath.Join(workDir, "half-ca-"+strconv.FormatInt(time.Now().UnixNano(), 36))
			must(os.Mkdir(dir, 0o700))
			content := mitmCA.certPEM
			if present == "ca.key" {
				content = mitmCA.keyPEM
			}
			must(os.WriteFile(filepath.Join(dir, present), content, 0o600))

			p, up := launchProxy(t, proxyOptions{dir: dir})
			select {
			case <-up:
				t.Fatal("the proxy started with half a pair")
			case <-p.exited:
			case <-time.After(10 * time.Second):
				t.Fatal("neither started nor exited within 10 s")
			}
			if code := p.cmd.ProcessState.ExitCode(); code != 1 {
				t.Errorf("exit code = %d, want 1", code)
			}
			said := false
			for _, ev := range p.snapshot() {
				said = said || (ev["type"] == "error" && strings.Contains(fmt.Sprint(ev["body"]), "only one of ca.crt and ca.key"))
			}
			if !said {
				t.Errorf("no error entry that names the reason: %v", p.snapshot())
			}
			files, _ := os.ReadDir(dir)
			if len(files) != 1 {
				t.Errorf("the proxy wrote into the directory: %d files, want 1", len(files))
			}
			if now, _ := os.ReadFile(filepath.Join(dir, present)); !bytes.Equal(now, content) {
				t.Errorf("%s was changed", present)
			}
		})
	}
}

// A certificate and a key that do not belong together, or a certificate that is
// no authority: the proxy says so at its start. Without the check the fault
// would only show as a failed handshake on every connection.
func TestWorks_Authority_PairThatCannotWorkIsRefused(t *testing.T) {
	other := newAuthority("Another authority")
	leaf := mitmCA.leaf([]string{"not-an-authority.test"}, nil, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	leafKey, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	must(err)
	cases := map[string]struct {
		cert, key []byte
		reason    string
	}{
		"key of another authority": {mitmCA.certPEM, other.keyPEM, "does not belong to the CA certificate"},
		"certificate of a host": {
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKey}),
			"is not a certificate authority",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(workDir, "bad-ca-"+strconv.FormatInt(time.Now().UnixNano(), 36))
			must(os.Mkdir(dir, 0o700))
			must(os.WriteFile(filepath.Join(dir, "ca.crt"), c.cert, 0o600))
			must(os.WriteFile(filepath.Join(dir, "ca.key"), c.key, 0o600))
			p, up := launchProxy(t, proxyOptions{dir: dir})
			select {
			case <-up:
				t.Fatal("the proxy started with a pair that cannot work")
			case <-p.exited:
			case <-time.After(10 * time.Second):
				t.Fatal("neither started nor exited within 10 s")
			}
			if code := p.cmd.ProcessState.ExitCode(); code != 1 {
				t.Errorf("exit code = %d, want 1", code)
			}
			said := false
			for _, ev := range p.snapshot() {
				said = said || (ev["type"] == "error" && strings.Contains(fmt.Sprint(ev["body"]), c.reason))
			}
			if !said {
				t.Errorf("no error entry that names the reason %q: %v", c.reason, p.snapshot())
			}
		})
	}
}

// A private key that other users of the machine can read is reported at start.
func TestWorks_Authority_KeyReadableByOthersIsReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no file mode for this")
	}
	dir := filepath.Join(workDir, "open-key-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	must(os.Mkdir(dir, 0o700))
	must(os.WriteFile(filepath.Join(dir, "ca.crt"), mitmCA.certPEM, 0o644))
	must(os.WriteFile(filepath.Join(dir, "ca.key"), mitmCA.keyPEM, 0o644))
	must(os.Chmod(filepath.Join(dir, "ca.key"), 0o644))
	p := startProxy(t, proxyOptions{dir: dir})
	said := p.waitEvents(1, func(ev map[string]any) bool {
		return ev["type"] == "info" && strings.Contains(fmt.Sprint(ev["body"]), "can be read by other users")
	})
	if len(said) != 1 {
		t.Errorf("want one info entry about the readable key, got %d", len(said))
	}
}

// ---------------------------------------------------------------------------
// Plain HTTP
// ---------------------------------------------------------------------------

func TestWorks_HTTP_GetAndPost(t *testing.T) {
	origin := plainOrigin(t)
	p := startProxy(t, proxyOptions{})
	c := p.client()

	resp, body := get(t, c, origin.URL+"/echo?a=1")
	if resp.StatusCode != 200 || body != "GET /echo?a=1|" || resp.Header.Get("X-Origin") != "e2e" {
		t.Fatalf("GET: status=%d body=%q headers=%v", resp.StatusCode, body, resp.Header)
	}

	post, err := c.Post(origin.URL+"/echo", "text/plain", strings.NewReader("payload-123"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(post.Body)
	post.Body.Close()
	if string(b) != "POST /echo|payload-123" {
		t.Fatalf("POST body = %q", b)
	}
}

func TestWorks_HTTP_LogEntries(t *testing.T) {
	origin := plainOrigin(t)
	p := startProxy(t, proxyOptions{})
	c := p.client()
	post, err := c.Post(origin.URL+"/echo?log=1", "text/plain", strings.NewReader("logged-body"))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, post.Body)
	post.Body.Close()

	reqs := p.waitEvents(1, byTypeAndURL("http_request", "log=1"))
	resps := p.waitEvents(1, byTypeAndURL("http_response", "log=1"))
	if len(reqs) != 1 || len(resps) != 1 {
		t.Fatalf("want 1 request and 1 response event, got %d and %d", len(reqs), len(resps))
	}
	req, resp := reqs[0], resps[0]
	if req["corrID"] != resp["corrID"] || len(fmt.Sprint(req["corrID"])) != 6 {
		t.Errorf("correlation ids: request %v, response %v", req["corrID"], resp["corrID"])
	}
	if req["direction"] != "request" || resp["direction"] != "response" {
		t.Errorf("direction: %v / %v", req["direction"], resp["direction"])
	}
	if req["method"] != "POST" || req["body"] != "logged-body" {
		t.Errorf("request event: method=%v body=%v", req["method"], req["body"])
	}
	if resp["statusCode"] != float64(200) || resp["body"] != "POST /echo?log=1|logged-body" {
		t.Errorf("response event: statusCode=%v body=%v", resp["statusCode"], resp["body"])
	}
	if got, want := keysOf(req), "body clientAddr corrID direction header method type url"; got != want {
		t.Errorf("request event keys = %q, want %q", got, want)
	}
	if got, want := keysOf(resp), "body clientAddr corrID direction header method status statusCode type url"; got != want {
		t.Errorf("response event keys = %q, want %q", got, want)
	}
}

func keysOf(m map[string]any) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, " ")
}

func TestPin_HTTP_OriginDown(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	dead := l.Addr().String()
	l.Close()
	p := startProxy(t, proxyOptions{})
	resp, err := p.client().Get("http://" + dead + "/echo")
	if err != nil {
		t.Fatalf("client error instead of an HTTP status: %v", err)
	}
	resp.Body.Close()
	t.Logf("OBSERVED: status %d when the origin refuses the connection", resp.StatusCode)
	if resp.StatusCode < 500 {
		t.Errorf("status = %d, want a 5xx", resp.StatusCode)
	}
}

// ---------------------------------------------------------------------------
// HTTPS
// ---------------------------------------------------------------------------

func TestWorks_HTTPS_GetAndPost(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	c := p.client()
	base := viaLocalhost(origin.URL)

	resp, body := get(t, c, base+"/echo?tls=1")
	if resp.StatusCode != 200 || body != "GET /echo?tls=1|" {
		t.Fatalf("GET: status=%d body=%q", resp.StatusCode, body)
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("no TLS state on the response")
	}
	leaf := resp.TLS.PeerCertificates[0]
	if err := leaf.CheckSignatureFrom(mitmCA.cert); err != nil {
		t.Errorf("leaf is not signed by the proxy's authority: %v", err)
	}

	post, err := c.Post(base+"/echo", "application/json", strings.NewReader(`{"k":"v"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(post.Body)
	post.Body.Close()
	if string(b) != `POST /echo|{"k":"v"}` {
		t.Fatalf("POST body = %q", b)
	}

	reqs := p.waitEvents(1, byTypeAndURL("http_request", "tls=1"))
	resps := p.waitEvents(1, byTypeAndURL("http_response", "tls=1"))
	if len(reqs) != 1 || len(resps) != 1 {
		t.Fatalf("want 1 request and 1 response event, got %d and %d", len(reqs), len(resps))
	}
	if reqs[0]["corrID"] != resps[0]["corrID"] {
		t.Errorf("correlation ids differ: %v / %v", reqs[0]["corrID"], resps[0]["corrID"])
	}
	if !strings.HasPrefix(fmt.Sprint(reqs[0]["url"]), "https://localhost:") {
		t.Errorf("logged url = %v", reqs[0]["url"])
	}
	if _, ok := reqs[0]["serverAddr"]; !ok {
		t.Error("https request event has no serverAddr")
	}
}

func TestWorks_HTTPS_SeveralRequestsOnOneConnection(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	c := p.client()
	base := viaLocalhost(origin.URL)
	for i := 0; i < 5; i++ {
		_, body := get(t, c, fmt.Sprintf("%s/echo?seq=%d", base, i))
		if body != fmt.Sprintf("GET /echo?seq=%d|", i) {
			t.Fatalf("request %d: body %q", i, body)
		}
	}
	ids := map[string]bool{}
	for _, ev := range p.waitEvents(5, byTypeAndURL("http_request", "seq=")) {
		ids[fmt.Sprint(ev["corrID"])] = true
	}
	if len(ids) != 5 {
		t.Errorf("5 requests produced %d distinct correlation ids", len(ids))
	}
}

func TestWorks_HTTPS_ParallelRequestsToANewHost(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	base := viaLocalhost(origin.URL)
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c := p.client() // own connection each, so the leaf is requested 20 times at once
			resp, err := c.Get(fmt.Sprintf("%s/echo?par=%d", base, i))
			if err != nil {
				errs <- err
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestPin_HTTPS_NegotiatesHTTP11(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	resp, _ := get(t, p.client(), viaLocalhost(origin.URL)+"/echo")
	t.Logf("OBSERVED: client side %s, origin saw %s", resp.Proto, resp.Header.Get("X-Seen-Proto"))
	if resp.Proto != "HTTP/1.1" {
		t.Errorf("client-side protocol = %s, pinned value is HTTP/1.1", resp.Proto)
	}
}

func TestPin_HTTPS_LeafCertificate(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	resp, _ := get(t, p.client(), viaLocalhost(origin.URL)+"/echo")
	leaf := resp.TLS.PeerCertificates[0]
	pub, _ := leaf.PublicKey.(*rsa.PublicKey)
	bits := 0
	if pub != nil {
		bits = pub.N.BitLen()
	}
	t.Logf("OBSERVED: subject=%q issuer=%q dns=%v ips=%v keyBits=%d validity=%s notBefore-now=%s",
		leaf.Subject.String(), leaf.Issuer.String(), leaf.DNSNames, leaf.IPAddresses, bits,
		leaf.NotAfter.Sub(leaf.NotBefore).Round(time.Hour), time.Until(leaf.NotBefore).Round(time.Second))
}

// Two connections to the same host are answered with the same certificate: it
// is made once and kept. The authority of these tests ends within a day; with
// such an authority the proxy made a new certificate for every connection
// (found by the benchmark, where it cost a quarter of the processor time of a
// new connection).
func TestFinding_HTTPS_LeafIsMadeOncePerHost(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	serial := func() string {
		resp, _ := get(t, p.client(), viaLocalhost(origin.URL)+"/echo") // a new client, so a new connection
		return resp.TLS.PeerCertificates[0].SerialNumber.String()
	}
	if first, second := serial(), serial(); first != second {
		t.Errorf("two connections to one host got two certificates (serial numbers %s and %s)", first, second)
	}
}

func TestFinding_HTTPS_LeafSubjectIsTheHost(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	resp, _ := get(t, p.client(), viaLocalhost(origin.URL)+"/echo")
	leaf := resp.TLS.PeerCertificates[0]
	if leaf.Subject.CommonName != "localhost" {
		t.Errorf("leaf subject = %q; it copies the authority's subject instead of naming the host", leaf.Subject.String())
	}
}

func TestFinding_HTTPS_HostGivenAsIPAddress(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	resp, err := p.client().Get(origin.URL + "/echo") // https://127.0.0.1:port
	if err != nil {
		t.Fatalf("https to an IP address through the proxy fails: %v", err)
	}
	resp.Body.Close()
}

// The proxy must not accept an origin certificate it cannot verify, unless told to.
func TestFinding_HTTPS_UpstreamCertificateIsVerified(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		cert tls.Certificate
	}{
		{"unknown authority", strangerCA.leaf([]string{"localhost"}, loopbackIPs, now.Add(-time.Hour), now.Add(time.Hour))},
		{"expired", originCA.leaf([]string{"localhost"}, loopbackIPs, now.Add(-48*time.Hour), now.Add(-24*time.Hour))},
		{"wrong host", originCA.leaf([]string{"other.example"}, nil, now.Add(-time.Hour), now.Add(time.Hour))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origin := tlsOrigin(t, tc.cert)
			p := startProxy(t, proxyOptions{})
			resp, err := p.client().Get(viaLocalhost(origin.URL) + "/echo?secret=1")
			if err == nil {
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode == 200 && strings.Contains(string(body), "secret=1") {
					t.Errorf("request reached an origin with a bad certificate (%s) and was answered", tc.name)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Bodies
// ---------------------------------------------------------------------------

func TestFinding_CompressedBodyIsReadableInTheLog(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			var base string
			if scheme == "http" {
				base = plainOrigin(t).URL
			} else {
				base = viaLocalhost(tlsOrigin(t, goodOriginCert()).URL)
			}
			p := startProxy(t, proxyOptions{})
			_, body := get(t, p.client(), base+"/gzip?z=1")
			if !strings.Contains(body, "gzip-compressed by the origin") {
				t.Fatalf("client did not get the text: %q", body)
			}
			evs := p.waitEvents(1, byTypeAndURL("http_response", "z=1"))
			if len(evs) != 1 {
				t.Fatalf("response events: %d", len(evs))
			}
			logged := fmt.Sprint(evs[0]["body"])
			if !strings.Contains(logged, "gzip-compressed by the origin") {
				t.Errorf("logged body is not readable; it starts with %q", logged[:min(40, len(logged))])
			}
		})
	}
}

func TestFinding_StreamedResponseArrivesBeforeItEnds(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			var base string
			if scheme == "http" {
				base = plainOrigin(t).URL
			} else {
				base = viaLocalhost(tlsOrigin(t, goodOriginCert()).URL)
			}
			p := startProxy(t, proxyOptions{})
			start := time.Now()
			resp, err := p.client().Get(base + "/stream")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			buf := make([]byte, 64)
			n, _ := resp.Body.Read(buf)
			first := time.Since(start)
			rest, _ := io.ReadAll(resp.Body)
			total := time.Since(start)
			t.Logf("OBSERVED: first bytes %q after %s, complete after %s", buf[:n], first.Round(10*time.Millisecond), total.Round(10*time.Millisecond))
			if !strings.Contains(string(buf[:n])+string(rest), "second") {
				t.Fatalf("stream incomplete: %q + %q", buf[:n], rest)
			}
			if first > time.Second {
				t.Errorf("first event arrived after %s: the proxy holds the response until the origin has finished", first.Round(10*time.Millisecond))
			}
		})
	}
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

func wsURL(serverURL, path string) string {
	u, err := url.Parse(serverURL)
	must(err)
	if u.Scheme == "https" {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}
	u.Path = path
	return u.String()
}

func echoOnce(t *testing.T, c *websocket.Conn, messageType int, payload []byte) {
	t.Helper()
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := c.WriteMessage(messageType, payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	mt, got, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if mt != messageType || !bytes.Equal(got, payload) {
		t.Fatalf("echo differs: type %d/%d, %d/%d bytes", mt, messageType, len(got), len(payload))
	}
}

func TestWorks_WSS_Echo(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	c, _, err := p.wsDialer(false).Dial(wsURL(viaLocalhost(origin.URL), "/ws"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	echoOnce(t, c, websocket.TextMessage, []byte("text through the proxy"))
	echoOnce(t, c, websocket.BinaryMessage, []byte{0, 1, 2, 250, 251, 252})

	msgs := p.waitEvents(4, func(ev map[string]any) bool { return ev["type"] == "websocket_message" })
	if len(msgs) < 4 {
		t.Fatalf("want 4 websocket_message events (2 sent, 2 echoed), got %d", len(msgs))
	}
	if msgs[0]["direction"] != "request" || msgs[0]["body"] != "text through the proxy" {
		t.Errorf("first event: direction=%v body=%v", msgs[0]["direction"], msgs[0]["body"])
	}
	if !strings.HasPrefix(fmt.Sprint(msgs[0]["url"]), "wss://localhost:") {
		t.Errorf("logged url = %v", msgs[0]["url"])
	}
}

func TestFinding_WSS_WithCompression(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	c, resp, err := p.wsDialer(true).Dial(wsURL(viaLocalhost(origin.URL), "/ws-compressed"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	t.Logf("OBSERVED: negotiated extensions: %q", resp.Header.Get("Sec-Websocket-Extensions"))
	payload := []byte(strings.Repeat("compressible text ", 50))
	echoOnce(t, c, websocket.TextMessage, payload)
	evs := p.waitEvents(1, func(ev map[string]any) bool { return ev["type"] == "websocket_message" })
	if len(evs) == 0 || !strings.Contains(fmt.Sprint(evs[0]["body"]), "compressible text") {
		t.Errorf("the logged message is not the readable text")
	}
}

func TestFinding_WSS_ServerSpeaksFirst(t *testing.T) {
	cases := []struct{ name, path string }{
		{"handshake and first message in separate writes", "/ws-hello"},
		{"handshake and first message in one write", "/ws-hello-one-write"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origin := tlsOrigin(t, goodOriginCert())

			// Control: without the proxy the message must arrive, or the test proves nothing.
			direct := &websocket.Dialer{TLSClientConfig: &tls.Config{RootCAs: poolOf(originCA)}, HandshakeTimeout: 5 * time.Second}
			dc, _, err := direct.Dial(wsURL(viaLocalhost(origin.URL), tc.path), nil)
			if err != nil {
				t.Fatalf("control without proxy, dial: %v", err)
			}
			dc.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, msg, err := dc.ReadMessage(); err != nil || string(msg) != "hello from the server" {
				t.Fatalf("control without proxy: message %q, error %v", msg, err)
			}
			dc.Close()

			p := startProxy(t, proxyOptions{})
			const rounds = 30
			lost := 0
			for i := 0; i < rounds; i++ {
				c, _, err := p.wsDialer(false).Dial(wsURL(viaLocalhost(origin.URL), tc.path), nil)
				if err != nil {
					t.Fatalf("round %d dial: %v", i, err)
				}
				c.SetReadDeadline(time.Now().Add(2 * time.Second)) // as in the control run above
				_, msg, err := c.ReadMessage()
				if err != nil || string(msg) != "hello from the server" {
					lost++
				}
				c.Close()
			}
			t.Logf("OBSERVED: first server message missing in %d of %d connections", lost, rounds)
			if lost > 0 {
				t.Errorf("the message a server sends with its handshake answer was lost in %d of %d connections", lost, rounds)
			}
		})
	}
}

func TestFinding_WSS_FragmentedMessage(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	d := p.wsDialer(false)
	d.WriteBufferSize = 512 // forces the client to split a large message into continuation frames
	c, _, err := d.Dial(wsURL(viaLocalhost(origin.URL), "/ws"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	payload := []byte(strings.Repeat("0123456789abcdef", 1024)) // 16 KiB
	w, err := c.NextWriter(websocket.TextMessage)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(payload); off += 1000 {
		w.Write(payload[off:min(off+1000, len(payload))])
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, got, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("a message sent in fragments does not come back: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("fragmented message came back changed: %d bytes instead of %d", len(got), len(payload))
	}
}

func TestWorks_WSS_PingPongAndClose(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	c, _, err := p.wsDialer(false).Dial(wsURL(viaLocalhost(origin.URL), "/ws"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	pong := make(chan string, 1)
	c.SetPongHandler(func(data string) error { pong <- data; return nil })
	if err := c.WriteControl(websocket.PingMessage, []byte("ping-1"), time.Now().Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	go func() { // the read loop drives the pong handler
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}()
	select {
	case data := <-pong:
		if data != "ping-1" {
			t.Errorf("pong payload = %q", data)
		}
	case <-time.After(3 * time.Second):
		t.Error("no pong within 3 s")
	}
	c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"), time.Now().Add(2*time.Second))
}

// Browsers open ws:// through a proxy with CONNECT, exactly like wss://.
func TestFinding_WS_PlainThroughConnect(t *testing.T) {
	origin := plainOrigin(t)
	p := startProxy(t, proxyOptions{})
	c, _, err := p.wsDialer(false).Dial(wsURL(viaLocalhost(origin.URL), "/ws"), nil)
	if err != nil {
		t.Fatalf("ws:// through CONNECT fails: %v", err)
	}
	defer c.Close()
	t.Cleanup(func() {
		if t.Failed() {
			for _, ev := range p.waitEvents(1, func(ev map[string]any) bool { return ev["type"] == "error" }) {
				t.Logf("OBSERVED: proxy error event: %v", ev["body"])
			}
		}
	})
	echoOnce(t, c, websocket.TextMessage, []byte("plain websocket"))
}

// Other clients send the upgrade request to the proxy directly, like a plain HTTP request.
func TestFinding_WS_PlainUpgradeRequestToTheProxy(t *testing.T) {
	origin := plainOrigin(t)
	p := startProxy(t, proxyOptions{})
	d := &websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		NetDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var nd net.Dialer
			return nd.DialContext(ctx, network, p.addr()) // every connection goes to the proxy
		},
	}
	c, _, err := d.Dial(wsURL(viaLocalhost(origin.URL), "/ws"), nil)
	if err != nil {
		for _, ev := range p.waitEvents(1, func(ev map[string]any) bool { return ev["type"] == "error" }) {
			t.Logf("OBSERVED: proxy error event: %v", ev["body"])
		}
		t.Fatalf("upgrade request sent to the proxy fails: %v", err)
	}
	defer c.Close()
	t.Cleanup(func() {
		if t.Failed() {
			for _, ev := range p.waitEvents(1, func(ev map[string]any) bool { return ev["type"] == "error" }) {
				t.Logf("OBSERVED: proxy error event: %v", ev["body"])
			}
		}
	})
	echoOnce(t, c, websocket.TextMessage, []byte("plain websocket"))
}
