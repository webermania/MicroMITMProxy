package main_test

// Tests for what the design "carry, and read a copy" added: the log follows the
// order of the traffic, the log has limits and the traffic has none, what the
// reader does not understand is carried and reported, and the proxy ends with
// its parent.

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func eventsOfType(p *proxyProcess, typ string) []map[string]any {
	var out []map[string]any
	for _, ev := range p.snapshot() {
		if ev["type"] == typ {
			out = append(out, ev)
		}
	}
	return out
}

// The two directions of a connection are read by the proxy at the same time.
// The log must still have a message before its answer.
func TestWorks_Log_OrderFollowsTheTraffic(t *testing.T) {
	origin := tlsOrigin(t, goodOriginCert())
	p := startProxy(t, proxyOptions{})
	c, _, err := p.wsDialer(false).Dial(wsURL(viaLocalhost(origin.URL), "/ws"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	const n = 200
	for i := 0; i < n; i++ {
		echoOnce(t, c, websocket.TextMessage, []byte(fmt.Sprintf("message %04d", i)))
	}
	evs := p.waitEvents(2*n, func(ev map[string]any) bool { return ev["type"] == "websocket_message" })
	if len(evs) != 2*n {
		t.Fatalf("%d messages each way gave %d log entries, want %d", n, len(evs), 2*n)
	}
	for i := 0; i < n; i++ {
		want := fmt.Sprintf("message %04d", i)
		out, back := evs[2*i], evs[2*i+1]
		if out["body"] != want || out["direction"] != "request" || back["body"] != want || back["direction"] != "response" {
			t.Fatalf("entries %d and %d are %v %q and %v %q, want request and response %q",
				2*i, 2*i+1, out["direction"], out["body"], back["direction"], back["body"], want)
		}
	}

	hc := p.client()
	for i := 0; i < 50; i++ {
		get(t, hc, fmt.Sprintf("%s/echo?order=%d", viaLocalhost(origin.URL), i))
	}
	p.waitEvents(50, byTypeAndURL("http_response", "order="))
	var open string
	seen := 0
	for _, ev := range p.snapshot() {
		if !strings.Contains(fmt.Sprint(ev["url"]), "order=") {
			continue
		}
		switch ev["type"] {
		case "http_request":
			if open != "" {
				t.Fatalf("a second request is logged before the response to %s", open)
			}
			open = fmt.Sprint(ev["corrID"])
		case "http_response":
			if fmt.Sprint(ev["corrID"]) != open {
				t.Fatalf("response %v is logged while request %q is the open one", ev["corrID"], open)
			}
			open = ""
			seen++
		}
	}
	if seen != 50 {
		t.Errorf("%d of 50 request and response pairs found in the log", seen)
	}
}

// The log keeps the first part of a large body and says so. The traffic is not cut.
func TestWorks_Log_BodyLimitCutsTheLogOnly(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			var base string
			if scheme == "http" {
				base = plainOrigin(t).URL
			} else {
				base = viaLocalhost(tlsOrigin(t, goodOriginCert()).URL)
			}
			p := startProxy(t, proxyOptions{args: []string{"-log-body-limit", "1000"}})
			sent := strings.Repeat("0123456789", 500) // 5000 bytes
			resp, err := p.client().Post(base+"/echo?limit=1", "text/plain", strings.NewReader(sent))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if want := "POST /echo?limit=1|" + sent; string(body) != want {
				t.Fatalf("the traffic was changed: got %d bytes back, want %d", len(body), len(want))
			}
			for _, typ := range []string{"http_request", "http_response"} {
				evs := p.waitEvents(1, byTypeAndURL(typ, "limit=1"))
				if len(evs) != 1 {
					t.Fatalf("%s: %d entries", typ, len(evs))
				}
				ev := evs[0]
				wantBytes := float64(5000)
				if typ == "http_response" {
					wantBytes = float64(len(body))
				}
				if len(fmt.Sprint(ev["body"])) != 1000 || ev["bodyTruncated"] != true || ev["bodyBytes"] != wantBytes {
					t.Errorf("%s: logged body %d bytes, bodyTruncated=%v, bodyBytes=%v; want 1000, true, %v",
						typ, len(fmt.Sprint(ev["body"])), ev["bodyTruncated"], ev["bodyBytes"], wantBytes)
				}
			}
		})
	}
}

// What is not HTTP is carried, and the log says once that it is not read, and
// at the end how much went through.
func TestWorks_Log_TunnelEntryForWhatIsNotRead(t *testing.T) {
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
	_, port, _ := net.SplitHostPort(l.Addr().String())
	p := startProxy(t, proxyOptions{})
	conn, code := p.connectRaw(t, "localhost:"+port)
	if code != http.StatusOK {
		t.Fatalf("CONNECT answered %d", code)
	}
	message := append([]byte{0x05, 0x01, 0x00}, bytes.Repeat([]byte("binary"), 1000)...)
	_, err = conn.Write(message)
	must(err)
	back := make([]byte, len(message))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, back); err != nil || !bytes.Equal(back, message) {
		t.Fatalf("echo through the tunnel: %v", err)
	}
	conn.Close()
	evs := p.waitEvents(2, func(ev map[string]any) bool { return ev["type"] == "tunnel" })
	if len(evs) != 2 {
		t.Fatalf("want a tunnel entry at the start and one at the end, got %v", evs)
	}
	t.Logf("OBSERVED: %v", evs)
	last := evs[1]
	if evs[0]["event"] != "open" || last["event"] != "close" || evs[0]["corrID"] != last["corrID"] ||
		last["bytesFromClient"] != float64(len(message)) || last["bytesFromServer"] != float64(len(message)) ||
		last["url"] != "localhost:"+port {
		t.Errorf("tunnel entries are not as expected")
	}
	if n := len(eventsOfType(p, "http_request")); n != 0 {
		t.Errorf("%d request entries for a tunnel without HTTP", n)
	}
}

// 103 Early Hints is passed on at once and logged as what it is; the final
// response of the same request follows under the same id.
func TestWorks_Log_InterimResponse(t *testing.T) {
	target := rawTLSOrigin(t, func(c net.Conn) {
		readUntil(c, "\r\n\r\n", 5*time.Second)
		io.WriteString(c, "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n")
		time.Sleep(1500 * time.Millisecond)
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal")
		readUntil(c, "never", 2*time.Second)
	})
	p := startProxy(t, proxyOptions{})
	tc := p.tlsThroughProxy(t, target)
	fmt.Fprintf(tc, "GET /hints HTTP/1.1\r\nHost: %s\r\n\r\n", target)
	start := time.Now()
	early := readUntil(tc, "\r\n\r\n", 5*time.Second)
	took := time.Since(start)
	if !bytes.Contains(early, []byte("103 Early Hints")) || took > time.Second { // the final response follows after 1.5 s
		t.Errorf("the interim response did not arrive ahead of the final one: %q after %s", early, took)
	}
	readUntil(tc, "final", 5*time.Second)
	final := p.waitEvents(1, byTypeAndURL("http_response", "/hints"))
	interim := p.waitEvents(1, byTypeAndURL("http_interim_response", "/hints"))
	if len(final) != 1 || len(interim) != 1 {
		t.Fatalf("want one interim and one final entry, got %d and %d", len(interim), len(final))
	}
	if interim[0]["statusCode"] != float64(103) || final[0]["statusCode"] != float64(200) || interim[0]["corrID"] != final[0]["corrID"] || final[0]["body"] != "final" {
		t.Errorf("entries: %v / %v", interim[0], final[0])
	}
}

// Compressed WebSocket messages may refer to earlier messages of the same
// direction ("context takeover", the default of the extension). The reader has
// to remember what came before to unpack them. gorilla never does this, so the
// frames are written by hand.
func TestWorks_Log_WSS_CompressedMessagesThatBuildOnEachOther(t *testing.T) {
	texts := []string{
		`{"kind":"presence","user":"anna","state":"available","since":"2026-12-25T10:00:00Z"}`,
		`{"kind":"presence","user":"bert","state":"available","since":"2026-12-25T10:00:01Z"}`,
		`{"kind":"presence","user":"anna","state":"in a call","since":"2026-12-25T10:00:02Z"}`,
		strings.Repeat(`{"kind":"typing","user":"bert"}`, 3000), // 93 KiB: larger than the 32 KiB the next message may look back
		`{"kind":"typing","user":"bert"}{"kind":"presence","user":"anna","state":"available"}`,
	}
	sizesOut := make(chan []int, 1)
	target := rawTLSOrigin(t, func(c net.Conn) {
		var sizes []int
		readUntil(c, "\r\n\r\n", 5*time.Second)
		io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: unchecked\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
		var packed bytes.Buffer
		zw, _ := flate.NewWriter(&packed, flate.BestCompression) // one compressor for all messages
		for _, text := range texts {
			packed.Reset()
			zw.Write([]byte(text))
			zw.Flush()
			payload := bytes.TrimSuffix(packed.Bytes(), []byte{0x00, 0x00, 0xff, 0xff})
			sizes = append(sizes, len(payload))
			frame := []byte{0xC1} // final frame, compressed, text
			switch {
			case len(payload) < 126:
				frame = append(frame, byte(len(payload)))
			default:
				frame = append(frame, 126, byte(len(payload)>>8), byte(len(payload)))
			}
			c.Write(append(frame, payload...))
		}
		sizesOut <- sizes
		c.Write([]byte{0x88, 0x02, 0x03, 0xE8}) // close, 1000
		readUntil(c, "never", 2*time.Second)
	})
	p := startProxy(t, proxyOptions{})
	tc := p.tlsThroughProxy(t, target)
	fmt.Fprintf(tc, "GET /takeover HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", target)
	readUntil(tc, "\x88\x02\x03\xe8", 5*time.Second)
	var sizes []int
	select {
	case sizes = <-sizesOut:
	case <-time.After(5 * time.Second):
		t.Fatal("the origin of this test did not send its messages")
	}
	evs := p.waitEvents(len(texts), func(ev map[string]any) bool { return ev["type"] == "websocket_message" && ev["messageType"] == "Text" })
	t.Logf("OBSERVED: compressed sizes on the wire %v for texts of %d, %d, %d, %d, %d bytes", sizes, len(texts[0]), len(texts[1]), len(texts[2]), len(texts[3]), len(texts[4]))
	if len(evs) != len(texts) {
		t.Fatalf("%d text messages in the log, want %d", len(evs), len(texts))
	}
	for i, ev := range evs {
		if ev["body"] != texts[i] {
			t.Errorf("message %d is not readable in the log: %.80q", i, ev["body"])
		}
	}
	if sizes[1] >= sizes[0] {
		t.Errorf("the test does not test what it says: message 2 (%d bytes) is not smaller than message 1 (%d bytes), so it does not build on it", sizes[1], sizes[0])
	}
}

// A plain connection through the proxy is tied to the origin's: when the origin
// closes its idle connection, the client's is closed too, as it would be
// without the proxy.
func TestWorks_Plain_IdleConnectionEndsWhenTheOriginEndsIt(t *testing.T) {
	srv := httptest.NewUnstartedServer(originHandler())
	srv.Config.IdleTimeout = 500 * time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)
	p := startProxy(t, proxyOptions{})
	conn, err := net.DialTimeout("tcp", p.addr(), 5*time.Second)
	must(err)
	defer conn.Close()
	fmt.Fprintf(conn, "GET %s/echo HTTP/1.1\r\nHost: %s\r\n\r\n", srv.URL, hostPort(srv.URL))
	rd := bufio.NewReader(conn)
	resp, err := http.ReadResponse(rd, nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	start := time.Now()
	conn.SetReadDeadline(start.Add(5 * time.Second))
	_, err = rd.ReadByte()
	if isTimeout(err) {
		t.Fatalf("5 s after the response the client's connection is still open; the origin closes idle connections after 0.5 s")
	}
	t.Logf("OBSERVED: client connection ended %s after the response (%v)", time.Since(start).Round(10*time.Millisecond), err)
}

// With -parent-pid the proxy ends when that process is gone, also when there is
// no traffic and so nothing that would make it notice a closed output.
func TestWorks_ParentPid_ProxyEndsWhenTheParentIsGone(t *testing.T) {
	stand := exec.Command("sleep", "120") // stands in for the parent program
	must(stand.Start())
	p := startProxy(t, proxyOptions{args: []string{"-parent-pid", strconv.Itoa(stand.Process.Pid)}})
	select {
	case <-p.exited:
		t.Fatal("the proxy ended while its parent was still running")
	case <-time.After(2500 * time.Millisecond):
	}
	stand.Process.Kill()
	stand.Wait()
	start := time.Now()
	select {
	case <-p.exited:
		t.Logf("OBSERVED: proxy ended %s after its parent", time.Since(start).Round(10*time.Millisecond))
	case <-time.After(5 * time.Second):
		t.Error("5 s after its parent was gone the proxy is still running")
	}
}

// A parent that does not read the proxy's output must not stop the traffic.
// The log is what gives: entries are dropped, and the proxy says how many as
// soon as it can.
func TestWorks_ParentDoesNotRead_TrafficGoesOnAndTheLossIsReported(t *testing.T) {
	needProc(t)
	origin := plainOrigin(t)
	cmd, _, rd, port := rawProxy(t)
	c := clientVia(port, 10*time.Second)
	body := strings.Repeat("p", 1<<20)
	const requests = 80 // each one is about 2 MiB of log; the queue holds 64 MiB
	for i := 0; i < requests; i++ {
		resp, err := c.Post(origin.URL+"/echo", "text/plain", strings.NewReader(body))
		if err != nil {
			t.Fatalf("request %d of %d with nobody reading the output: %v", i+1, requests, err)
		}
		n, _ := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if n < int64(len(body)) {
			t.Fatalf("request %d: %d bytes came back", i+1, n)
		}
	}
	status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", cmd.Process.Pid))
	peakKB := 0
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			peakKB, _ = strconv.Atoi(strings.Fields(line)[1])
		}
	}
	t.Logf("OBSERVED: %d requests of 1 MiB answered with nobody reading the output; peak memory of the proxy %d MiB", requests, peakKB/1024)
	if peakKB > 400*1024 && os.Getenv("E2E_RACE") != "1" { // the race detector multiplies memory use
		t.Errorf("peak memory %d MiB: the waiting log is not limited", peakKB/1024)
	}
	// The parent reads again.
	found := make(chan string, 1)
	go func() {
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			if strings.Contains(line, "log entries were dropped") {
				found <- strings.TrimSpace(line)
				return
			}
		}
	}()
	select {
	case line := <-found:
		t.Logf("OBSERVED: %s", line)
	case <-time.After(10 * time.Second):
		t.Error("the proxy did not report that it dropped log entries")
	}
}

// The reader's limits must not become limits of the traffic: a request line
// longer than the reader's buffer, and a head larger than what the reader takes.
func TestWorks_LongRequestLineAndLargeHead(t *testing.T) {
	seen := make(chan int, 2)
	target := rawTLSOrigin(t, func(c net.Conn) {
		for i := 0; i < 2; i++ {
			seen <- len(readUntil(c, "\r\n\r\n", 5*time.Second))
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		}
		readUntil(c, "never", 2*time.Second)
	})
	p := startProxy(t, proxyOptions{})
	tc := p.tlsThroughProxy(t, target)
	long := fmt.Sprintf("GET /long?%s HTTP/1.1\r\nHost: %s\r\n\r\n", strings.Repeat("q", 40000), target)
	huge := fmt.Sprintf("GET /huge HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, strings.Repeat("X-Filler: "+strings.Repeat("f", 1000)+"\r\n", 2000))
	for _, request := range []string{long, huge} {
		_, err := io.WriteString(tc, request)
		must(err)
		select {
		case n := <-seen:
			if n != len(request) {
				t.Errorf("the origin got %d bytes of a request of %d", n, len(request))
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("a request of %d bytes did not reach the origin", len(request))
		}
		if got := readUntil(tc, "ok", 5*time.Second); !bytes.HasSuffix(got, []byte("ok")) {
			t.Fatalf("no answer to a request of %d bytes: %q", len(request), got)
		}
	}
	if evs := p.waitEvents(1, byTypeAndURL("http_request", "/long")); len(evs) != 1 {
		t.Errorf("the request with the long line is not in the log")
	}
	evs := p.waitEvents(1, func(ev map[string]any) bool { return ev["type"] == "tunnel" })
	if len(evs) == 0 {
		t.Errorf("a head of %d bytes is beyond the reader; the log should say that it stopped reading", len(huge))
	} else {
		t.Logf("OBSERVED: %v", evs[0]["body"])
	}
}

// A response body the reader cannot follow (a chunk size that is no number).
// The traffic is not the reader's business and arrives as sent; the log has to
// say that the reading of this connection ended, and why.
func TestFinding_Log_ABodyTheReaderCannotFollowIsReported(t *testing.T) {
	answer := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nnot-a-size\r\nworld\r\n0\r\n\r\n"
	target := rawTLSOrigin(t, func(c net.Conn) {
		readUntil(c, "\r\n\r\n", 5*time.Second)
		io.WriteString(c, answer)
		readUntil(c, "never", 2*time.Second)
	})
	p := startProxy(t, proxyOptions{})
	tc := p.tlsThroughProxy(t, target)
	fmt.Fprintf(tc, "GET /odd HTTP/1.1\r\nHost: %s\r\n\r\n", target)
	if got := readUntil(tc, "0\r\n\r\n", 5*time.Second); string(got) != answer {
		t.Errorf("the client did not get the answer as the origin sent it: %q", got)
	}
	said := p.waitEvents(1, func(ev map[string]any) bool {
		return ev["type"] == "tunnel" && strings.Contains(fmt.Sprint(ev["body"]), "body not understood")
	})
	if len(said) == 0 {
		t.Errorf("the reader stopped reading this connection and the log does not say so")
	} else {
		t.Logf("OBSERVED: %v", said[0]["body"])
	}
}

// A client that sends request after request on one connection to an origin that
// never answers. The reader keeps a request until its response comes, so it must
// stop keeping them at some point, and say so.
func TestFinding_Log_RequestsWithoutResponsesDoNotPileUp(t *testing.T) {
	const sent = 1500
	target := rawTLSOrigin(t, func(c net.Conn) { io.Copy(io.Discard, c) })
	p := startProxy(t, proxyOptions{})
	tc := p.tlsThroughProxy(t, target)
	var requests strings.Builder
	for i := 0; i < sent; i++ {
		fmt.Fprintf(&requests, "GET /unanswered/%d HTTP/1.1\r\nHost: %s\r\n\r\n", i, target)
	}
	_, err := io.WriteString(tc, requests.String())
	must(err)
	said := p.waitEvents(1, func(ev map[string]any) bool {
		return ev["type"] == "tunnel" && strings.Contains(fmt.Sprint(ev["body"]), "requests without a response")
	})
	logged := len(p.waitEvents(1024, byTypeAndURL("http_request", "/unanswered/")))
	if len(said) == 0 {
		logged = len(p.waitEvents(sent, byTypeAndURL("http_request", "/unanswered/")))
	}
	t.Logf("OBSERVED: %d of %d requests are in the log", logged, sent)
	if len(said) == 0 {
		t.Errorf("%d requests without a response were kept, and the log does not say that the reader stopped", logged)
	}
	if logged >= sent {
		t.Errorf("all %d requests were kept for their responses", logged)
	}
}

// HTTP/1.0 without a Host header, inside a tunnel: the URL in the log names the
// host the tunnel was opened to.
func TestFinding_Log_RequestWithoutHostHeaderHasItsURL(t *testing.T) {
	target := rawTLSOrigin(t, func(c net.Conn) {
		readUntil(c, "\r\n\r\n", 5*time.Second)
		io.WriteString(c, "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
	})
	p := startProxy(t, proxyOptions{})
	tc := p.tlsThroughProxy(t, target)
	io.WriteString(tc, "GET /old-client HTTP/1.0\r\n\r\n")
	if got := readUntil(tc, "ok", 5*time.Second); !bytes.HasSuffix(got, []byte("ok")) {
		t.Fatalf("no answer: %q", got)
	}
	evs := p.waitEvents(1, byTypeAndURL("http_request", "/old-client"))
	if len(evs) != 1 {
		t.Fatalf("request entries: %d", len(evs))
	}
	if want := "https://" + target + "/old-client"; evs[0]["url"] != want {
		t.Errorf("url in the log = %q, want %q", evs[0]["url"], want)
	}
}

var _ = tls.VersionTLS12
