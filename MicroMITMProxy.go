package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	mathrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

// How this proxy works
//
// The proxy carries bytes and reads a copy of them.
//
// Carrying: what one side sends is forwarded to the other side as it arrives,
// unchanged, in both directions at once. Inside a CONNECT tunnel that holds
// TLS, the proxy ends the client's TLS session with a certificate of its own
// authority, opens a second TLS session to the origin, and carries the
// decrypted bytes between the two. When one side ends or fails, the other side
// is ended the same way. Nothing is stored and forwarded, nothing is rebuilt.
//
// Reading: a copy of the carried bytes goes to a reader that understands
// HTTP/1.1 and WebSocket and writes one JSON line per request, response and
// message to stdout. If the reader does not understand what it sees, it says so
// once and stops reading that connection; the traffic goes on. The reader can
// never hold the traffic back for long, and a parent that does not read stdout
// loses log lines, not connections.
//
// The one place where the proxy has to change something is a plain HTTP request
// sent to it directly (no CONNECT): the request line is turned into the form an
// origin expects and the headers meant for the proxy are removed.

const (
	// Optionally you can embed the Cert and Key directly here so that no 'ca.crt' and 'ca.key' files are needed
	// PEM-encoded CA Certificate and Private Key. Files in the working directory take precedence; with
	// neither, the proxy creates a pair of its own there.
	caCertificatePEM = `-----BEGIN CERTIFICATE-----
...
...INSERT YOUR CERTIFICATE HERE...
...
-----END CERTIFICATE-----`

	caPrivateKeyPEM = `-----BEGIN PRIVATE KEY-----
...
...INSERT YOUR PRIVATE KEY HERE...
...
-----END PRIVATE KEY-----`

	// Character set for generating correlation IDs
	correlationIDCharset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// Length of the correlation ID
	correlationIDLength = 6

	// Default ports for HTTP and HTTPS
	defaultHTTPSPort = "443"
	defaultHTTPPort  = "80"

	// Supported URL schemes
	schemeHTTPS = "https"
	schemeHTTP  = "http"
	schemeWS    = "ws"
	schemeWSS   = "wss"

	// Direction indicators for logging
	directionRequest  = "request"
	directionResponse = "response"

	// Log types
	logTypeHTTPRequest  = "http_request"
	logTypeHTTPResponse = "http_response"
	logTypeHTTPInterim  = "http_interim_response"
	logTypeWebSocketMsg = "websocket_message"
	logTypeTunnel       = "tunnel"
	logTypeError        = "error"
	logTypeInfo         = "info"
	logTypeStatusUp     = "up"

	// The authority's files in the working directory
	caCertFile = "ca.crt"
	caKeyFile  = "ca.key"

	// Port range for selecting random ports
	minPortNumber  = 49152
	maxPortNumber  = 65535
	maxPortRetries = 10000
)

// Limits. None of them applies to a connection that is in use: there is no
// idle limit, because a long-lived connection that is silent for an hour is
// normal (WebSocket, long polling).
const (
	firstRequestTimeout = 60 * time.Second // a new connection has to send a request head
	dialTimeout         = 30 * time.Second
	handshakeTimeout    = 30 * time.Second
	halfClosedIdleLimit = 2 * time.Minute // one side has ended, the other one is silent
	lingerTimeout       = 5 * time.Second

	maxHeadBytes     = 1 << 20  // request or response head
	copyBufferBytes  = 32 << 10 // per direction
	readerBufferSize = 16 << 10

	feedChunks           = 128             // copies waiting for the log reader, per connection
	feedStallLimit       = 5 * time.Second // the log reader may hold the traffic back this long, once
	maxPendingRequests   = 1024            // requests of one connection that wait for their response
	logQueueEntries      = 16384
	logQueueBytes        = 64 << 20
	leafValidity         = 180 * 24 * time.Hour
	ownAuthorityValidity = 2 * 365 * 24 * time.Hour // of an authority the proxy creates itself
	leafBackdate         = time.Hour
	leafRenewBefore      = 24 * time.Hour
	maxCachedLeaves      = 10000
	wsWindowBytes        = 32768
)

var (
	version    string // Set via build flags: go build -ldflags="-X main.version=<your_version>"
	seededRand *mathrand.Rand
	logs       = newLogQueue(os.Stdout)
)

// ProxyServer represents the proxy with CA details and certificate cache
type ProxyServer struct {
	caCertificate *x509.Certificate
	caPrivateKey  *rsa.PrivateKey
	leafKey       *rsa.PrivateKey // one key for all leaf certificates of this run
	certCache     map[string]*leafEntry
	cacheMutex    sync.Mutex

	insecureUpstream bool  // do not verify origin certificates
	bodyLimit        int64 // bytes of a body or message kept for the log
}

type leafEntry struct {
	once sync.Once
	done bool // the fields below are set; guarded by cacheMutex
	cert *tls.Certificate
	leaf *x509.Certificate
	err  error
}

// HTTPRequestLogEntry logs details of an HTTP request
type HTTPRequestLogEntry struct {
	Type          string      `json:"type"`
	CorrelationID string      `json:"corrID"`
	Direction     string      `json:"direction"`
	Method        string      `json:"method"`
	URL           string      `json:"url"`
	Header        http.Header `json:"header"`
	ClientAddr    string      `json:"clientAddr"`
	ServerAddr    string      `json:"serverAddr,omitempty"`
	Body          string      `json:"body"`
	BodyBytes     int64       `json:"bodyBytes,omitempty"`     // size on the wire, only when the logged body is cut
	BodyTruncated bool        `json:"bodyTruncated,omitempty"` // the logged body is the first part only
	BodyHex       bool        `json:"bodyHex,omitempty"`       // the body is not valid UTF-8 and is written as hex
	Incomplete    bool        `json:"incomplete,omitempty"`    // the connection ended before the message did
}

// HTTPResponseLogEntry logs details of an HTTP response
type HTTPResponseLogEntry struct {
	Type          string      `json:"type"`
	CorrelationID string      `json:"corrID"`
	Direction     string      `json:"direction"`
	Method        string      `json:"method"`
	URL           string      `json:"url"`
	Status        string      `json:"status"`
	StatusCode    int         `json:"statusCode"`
	Header        http.Header `json:"header"`
	ClientAddr    string      `json:"clientAddr"`
	ServerAddr    string      `json:"serverAddr,omitempty"`
	Body          string      `json:"body"`
	BodyBytes     int64       `json:"bodyBytes,omitempty"`
	BodyTruncated bool        `json:"bodyTruncated,omitempty"`
	BodyHex       bool        `json:"bodyHex,omitempty"`
	Incomplete    bool        `json:"incomplete,omitempty"`
}

// WebSocketMessageLogEntry logs details of a WebSocket message
type WebSocketMessageLogEntry struct {
	Type          string `json:"type"`
	CorrelationID string `json:"corrID"`
	Direction     string `json:"direction"`
	MessageType   string `json:"messageType"`
	URL           string `json:"url"`
	ClientAddr    string `json:"clientAddr"`
	ServerAddr    string `json:"serverAddr"`
	Body          string `json:"body"`
	BodyBytes     int64  `json:"bodyBytes,omitempty"`
	BodyTruncated bool   `json:"bodyTruncated,omitempty"`
	BodyHex       bool   `json:"bodyHex,omitempty"`
}

// TunnelLogEntry logs a connection that is carried without being read
type TunnelLogEntry struct {
	Type            string `json:"type"`
	CorrelationID   string `json:"corrID"`
	Event           string `json:"event"` // "open" or "close"
	URL             string `json:"url"`   // host:port the client asked for
	ClientAddr      string `json:"clientAddr"`
	ServerAddr      string `json:"serverAddr,omitempty"`
	Body            string `json:"body"` // why it is not read
	BytesFromClient int64  `json:"bytesFromClient"`
	BytesFromServer int64  `json:"bytesFromServer"`
	DurationMs      int64  `json:"durationMs"`
}

// LogMessage represents a generic log message
type LogMessage struct {
	Type          string `json:"type"`
	CorrelationID string `json:"corrID"`
	Body          string `json:"body"`
}

// ---------------------------------------------------------------------------
// Log output
// ---------------------------------------------------------------------------

// logQueue writes the log lines. Entries wait in a limited queue; when the
// parent does not read stdout, entries are dropped and counted instead of
// holding the traffic back.
type logQueue struct {
	out     io.Writer
	ch      chan []byte
	queued  atomic.Int64 // bytes waiting
	dropped atomic.Int64
}

func newLogQueue(out io.Writer) *logQueue {
	q := &logQueue{out: out, ch: make(chan []byte, logQueueEntries)}
	go q.run()
	return q
}

func (q *logQueue) run() {
	for line := range q.ch {
		if n := q.dropped.Swap(0); n > 0 {
			note, _ := json.Marshal(LogMessage{Type: logTypeInfo, CorrelationID: "-log-", Body: fmt.Sprintf("%d log entries were dropped because the output was not read fast enough", n)})
			q.write(append(note, '\n'))
		}
		q.write(line)
		q.queued.Add(-int64(len(line)))
	}
}

// write ends the proxy when nobody can read the log any more: the parent is gone.
func (q *logQueue) write(line []byte) {
	if _, err := q.out.Write(line); err != nil {
		os.Exit(0)
	}
}

func (q *logQueue) emit(line []byte) {
	if q.queued.Load()+int64(len(line)) > logQueueBytes {
		q.dropped.Add(1)
		return
	}
	q.queued.Add(int64(len(line)))
	select {
	case q.ch <- line:
	default:
		q.queued.Add(-int64(len(line)))
		q.dropped.Add(1)
	}
}

// flush gives the writer a moment to write what is waiting; used before the
// process exits on its own.
func (q *logQueue) flush() {
	for i := 0; i < 400 && q.queued.Load() > 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
}

// logAsJSON marshals the log data to JSON and queues it for stdout
func logAsJSON(data interface{}) {
	jsonData, err := json.Marshal(data)
	if err != nil {
		jsonData, _ = json.Marshal(LogMessage{Type: logTypeError, CorrelationID: "-error-", Body: fmt.Sprintf("JSON marshaling failed: %v", err)})
	}
	logs.emit(append(jsonData, '\n'))
}

func logError(message, correlationID string) {
	logAsJSON(LogMessage{Type: logTypeError, CorrelationID: correlationID, Body: message})
}

func logInfo(message, correlationID string) {
	logAsJSON(LogMessage{Type: logTypeInfo, CorrelationID: correlationID, Body: message})
}

func logStatusUp(message, correlationID string) {
	logAsJSON(LogMessage{Type: logTypeStatusUp, CorrelationID: correlationID, Body: message})
}

func exitWith(code int) {
	logs.flush()
	os.Exit(code)
}

// generateCorrelationID creates a random alphanumeric string of predefined length
func generateCorrelationID() string {
	result := make([]byte, correlationIDLength)
	charsetLength := big.NewInt(int64(len(correlationIDCharset)))
	for i := 0; i < correlationIDLength; i++ {
		num, err := rand.Int(rand.Reader, charsetLength)
		if err != nil {
			return "-err!-"
		}
		result[i] = correlationIDCharset[num.Int64()]
	}
	return string(result)
}

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

// loadCertificateAuthority takes the authority from ca.crt and ca.key in the
// working directory, else from the two constants at the top of this file. When
// there is neither, it creates a pair of its own in the working directory.
func (proxy *ProxyServer) loadCertificateAuthority() error {
	certPEMBytes, keyPEMBytes := []byte(caCertificatePEM), []byte(caPrivateKeyPEM)
	embedded, _ := pem.Decode(certPEMBytes)
	certExists, keyExists := fileExists(caCertFile), fileExists(caKeyFile)

	var err error
	switch {
	case certExists && keyExists:
		certPEMBytes, err = os.ReadFile(caCertFile)
		if err != nil {
			return fmt.Errorf("unable to read CA certificate from %s: %v", caCertFile, err)
		}
		keyPEMBytes, err = os.ReadFile(caKeyFile)
		if err != nil {
			return fmt.Errorf("unable to read CA private key from %s: %v", caKeyFile, err)
		}
		warnIfReadableByOthers(caKeyFile)
	case embedded != nil:
		// the pair that was compiled in
	case certExists || keyExists:
		// Half a pair is somebody's mistake. Creating a new one here would
		// overwrite a file or leave a certificate that does not fit its key.
		return fmt.Errorf("only one of %s and %s is in the working directory: provide both, or neither to have a pair created", caCertFile, caKeyFile)
	default:
		certPEMBytes, keyPEMBytes, err = createCertificateAuthority()
		if err != nil {
			return fmt.Errorf("unable to create a certificate authority: %v", err)
		}
	}

	// Decode and parse the CA certificate
	certBlock, _ := pem.Decode(certPEMBytes)
	if certBlock == nil {
		return fmt.Errorf("unable to decode CA certificate PEM")
	}
	proxy.caCertificate, err = x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return fmt.Errorf("invalid CA certificate: %v", err)
	}

	// Decode and parse the CA private key
	keyBlock, _ := pem.Decode(keyPEMBytes)
	if keyBlock == nil {
		return fmt.Errorf("unable to decode CA private key PEM")
	}

	parsedKey, parseErr := parsePrivateKey(keyBlock)
	if parseErr != nil {
		return fmt.Errorf("invalid CA private key: %v", parseErr)
	}

	var ok bool
	proxy.caPrivateKey, ok = parsedKey.(*rsa.PrivateKey)
	if !ok {
		return fmt.Errorf("CA private key is not an RSA key")
	}
	// A pair that does not belong together, or a certificate that is no
	// authority, would only show as a failed handshake on every connection.
	if public, isRSA := proxy.caCertificate.PublicKey.(*rsa.PublicKey); !isRSA || !public.Equal(&proxy.caPrivateKey.PublicKey) {
		return fmt.Errorf("CA private key does not belong to the CA certificate")
	}
	if !proxy.caCertificate.IsCA {
		return fmt.Errorf("CA certificate is not a certificate authority (basic constraints CA is not set)")
	}

	// One key pair for all leaf certificates of this run: a key per host costs
	// processor time on every first connection and buys nothing.
	proxy.leafKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("unable to generate the key for leaf certificates: %v", err)
	}
	return nil
}

// fileExists checks if a file exists and is not a directory
func fileExists(filename string) bool {
	info, err := os.Stat(filename)
	if err != nil {
		return false
	}
	return !info.IsDir()
}

// createCertificateAuthority makes the proxy's own authority and writes it to
// ca.crt and ca.key in the working directory. It never overwrites a file. The
// authority can sign certificates for hosts and nothing else: no further
// authorities below it (path length 0).
func createCertificateAuthority() (certPEM, keyPEM []byte, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	template := x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{Organization: []string{"MicroMITMProxy"}, CommonName: "MicroMITMProxy local CA " + now.Format("2006-01-02")},
		NotBefore:             now.Add(-leafBackdate),
		NotAfter:              now.Add(ownAuthorityValidity),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	// The key first and for the owner only; the certificate is public.
	if err := writeNewFile(caKeyFile, keyPEM, 0o600); err != nil {
		return nil, nil, err
	}
	if err := writeNewFile(caCertFile, certPEM, 0o644); err != nil {
		os.Remove(caKeyFile)
		return nil, nil, err
	}

	dir, _ := os.Getwd()
	fingerprint := sha256.Sum256(der)
	logInfo(fmt.Sprintf("Created a certificate authority for this proxy in %s: %s (give it to the clients that shall trust the proxy) and %s (the private key, keep it to yourself). Valid until %s, SHA-256 fingerprint %X",
		dir, caCertFile, caKeyFile, template.NotAfter.Format("2006-01-02"), fingerprint), "-main-")
	return certPEM, keyPEM, nil
}

// writeNewFile writes a file that must not exist yet.
func writeNewFile(name string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(name)
		return err
	}
	return f.Close()
}

// warnIfReadableByOthers says so when other users of the machine can read the
// private key. Windows has no such file mode; there the folder decides.
func warnIfReadableByOthers(name string) {
	if runtime.GOOS == "windows" {
		return
	}
	if info, err := os.Stat(name); err == nil && info.Mode().Perm()&0o077 != 0 {
		logInfo(fmt.Sprintf("%s can be read by other users of this machine (mode %04o); whoever has it can read the TLS traffic of every program that trusts %s", name, info.Mode().Perm(), caCertFile), "-main-")
	}
}

// parsePrivateKey determines the type of private key and parses it accordingly
func parsePrivateKey(keyBlock *pem.Block) (interface{}, error) {
	switch keyBlock.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	case "PRIVATE KEY":
		return x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	default:
		return nil, fmt.Errorf("unsupported key type %q", keyBlock.Type)
	}
}

// generateCertificate creates or retrieves a TLS certificate for a host name or an IP address
func (proxy *ProxyServer) generateCertificate(name string) (*tls.Certificate, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	proxy.cacheMutex.Lock()
	entry := proxy.certCache[name]
	if entry != nil && entry.done && (entry.err != nil || proxy.leafNeedsRenewal(entry.leaf)) {
		entry = nil // failed, or about to expire: make a new one
	}
	if entry == nil {
		if len(proxy.certCache) >= maxCachedLeaves {
			proxy.certCache = make(map[string]*leafEntry)
		}
		entry = &leafEntry{}
		proxy.certCache[name] = entry
	}
	proxy.cacheMutex.Unlock()

	// Connections that ask for the same new name at the same moment wait for one certificate.
	entry.once.Do(func() {
		cert, leaf, err := proxy.createLeaf(name)
		proxy.cacheMutex.Lock()
		entry.cert, entry.leaf, entry.err, entry.done = cert, leaf, err, true
		proxy.cacheMutex.Unlock()
	})
	proxy.cacheMutex.Lock()
	defer proxy.cacheMutex.Unlock()
	return entry.cert, entry.err
}

// leafNeedsRenewal says whether a kept certificate should be replaced. A
// certificate that ends with the authority is kept to the end: a new one
// could not be valid any longer.
func (proxy *ProxyServer) leafNeedsRenewal(leaf *x509.Certificate) bool {
	return time.Until(leaf.NotAfter) < leafRenewBefore && leaf.NotAfter.Before(proxy.caCertificate.NotAfter)
}

func (proxy *ProxyServer) createLeaf(name string) (*tls.Certificate, *x509.Certificate, error) {
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, fmt.Errorf("unable to generate serial number: %v", err)
	}
	// The leaf is valid from a little before now, because a client's clock may
	// be slightly behind, and never outside the validity of the authority.
	now := time.Now()
	notBefore, notAfter := now.Add(-leafBackdate), now.Add(leafValidity)
	if notBefore.Before(proxy.caCertificate.NotBefore) {
		notBefore = proxy.caCertificate.NotBefore
	}
	if proxy.caCertificate.NotAfter.Before(notAfter) {
		notAfter = proxy.caCertificate.NotAfter
	}
	certTemplate := x509.Certificate{
		SerialNumber:          serialNumber,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	// The subject is the host, never the authority's own subject: with equal
	// subjects OpenSSL takes the leaf for a self-signed certificate.
	if len(name) <= 64 {
		certTemplate.Subject = pkix.Name{CommonName: name}
	}
	if ip := net.ParseIP(name); ip != nil {
		certTemplate.IPAddresses = []net.IP{ip}
	} else {
		certTemplate.DNSNames = []string{name}
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &certTemplate, proxy.caCertificate, &proxy.leafKey.PublicKey, proxy.caPrivateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("certificate creation failed: %v", err)
	}
	leaf, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("certificate creation failed: %v", err)
	}
	return &tls.Certificate{Certificate: [][]byte{derBytes}, PrivateKey: proxy.leafKey, Leaf: leaf}, leaf, nil
}

// ---------------------------------------------------------------------------
// Carrying
// ---------------------------------------------------------------------------

// wsaECONNRESET is "connection reset by peer" as Windows reports it.
const wsaECONNRESET = syscall.Errno(10054)

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func isReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, wsaECONNRESET)
}

// eofSpy notes whether the TCP connection under a TLS session has ended. Go
// reports a TLS session that ends with the goodbye alert and one whose TCP
// connection simply ends in the same way; the difference has to be passed on.
type eofSpy struct {
	net.Conn
	r      io.Reader
	sawEOF atomic.Bool
}

func (c *eofSpy) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if err == io.EOF {
		c.sawEOF.Store(true)
	}
	return n, err
}

// How a direction ended.
type ending int

const (
	endGoodbye ending = iota // TLS: the goodbye alert
	endFin                   // the TCP connection was closed in an orderly way, without a TLS goodbye
	endAbort                 // an error: reset, timeout, broken TLS record
)

// side is one end of a carried connection.
type side struct {
	raw net.Conn  // the TCP connection
	r   io.Reader // where carried bytes are read from
	w   io.Writer
	tls *tls.Conn // nil when the bytes are carried as they are
	spy *eofSpy
}

func plainSide(conn net.Conn, r io.Reader) *side {
	return &side{raw: conn, r: r, w: conn}
}

func tlsSide(conn net.Conn, t *tls.Conn, spy *eofSpy) *side {
	return &side{raw: conn, r: t, w: t, tls: t, spy: spy}
}

// classify says how the input of this side ended.
func (s *side) classify(err error) ending {
	if err != io.EOF {
		return endAbort
	}
	if s.tls != nil && !s.spy.sawEOF.Load() {
		return endGoodbye
	}
	return endFin
}

// end ends the output of this side the way the other side's input ended.
func (s *side) end(how ending) {
	if how == endGoodbye && s.tls != nil {
		s.tls.CloseWrite()
	}
	closeWrite(s.raw)
}

func closeWrite(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		tcp.CloseWrite()
		return
	}
	conn.Close()
}

// resetClose ends a connection the hard way; the peer sees a reset.
func resetClose(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		tcp.SetLinger(0)
	}
	conn.Close()
}

// lingerClose ends a connection without destroying what was just written to it:
// closing a socket that still has unread input makes the system send a reset,
// and a reset can overtake the last bytes on their way to the peer.
func lingerClose(conn net.Conn) {
	closeWrite(conn)
	conn.SetReadDeadline(time.Now().Add(lingerTimeout))
	io.Copy(io.Discard, conn)
	conn.Close()
}

// carry forwards bytes between two sides until both directions have ended.
//
// An orderly end of one direction is passed on as it came (TLS goodbye, or the
// end of the TCP stream) and the other direction goes on. When a side fails,
// the other side is ended without a goodbye, so that it cannot take a cut-off
// stream for a complete one, but what was already sent to it still arrives.
func carry(s *session, client, origin *side) {
	var (
		wg         sync.WaitGroup
		mu         sync.Mutex // guards the two flags and the read deadlines set with them
		halfClosed bool
		broken     bool
	)
	// teardown runs once, when a side has failed.
	teardown := func(bad, good *side, reset bool) {
		mu.Lock()
		defer mu.Unlock()
		if broken {
			return
		}
		broken = true
		bad.raw.Close()
		if reset && good.tls == nil {
			// Nothing inside a plain stream says "this is not the end": pass the reset on.
			resetClose(good.raw)
			return
		}
		closeWrite(good.raw)
		good.raw.SetReadDeadline(time.Now().Add(lingerTimeout))
	}
	pump := func(src, dst *side, fromClient bool, count *atomic.Int64) {
		defer wg.Done()
		buf := make([]byte, copyBufferBytes)
		discard := false // the other side is gone; what this side still sends is read and dropped
		for {
			n, err := src.r.Read(buf)
			if n > 0 && !discard {
				// The copy for the log is taken first, so that the log has
				// things in the order in which they happened.
				s.copyToReader(fromClient, buf[:n])
				if _, werr := dst.w.Write(buf[:n]); werr != nil {
					s.endOfDirection(fromClient)
					teardown(dst, src, false)
					discard = true
				} else {
					count.Add(int64(n))
					mu.Lock()
					if halfClosed && !broken {
						src.raw.SetReadDeadline(time.Now().Add(halfClosedIdleLimit))
					}
					mu.Unlock()
				}
			}
			if err == nil {
				continue
			}
			if discard {
				return
			}
			s.endOfDirection(fromClient)
			how := src.classify(err)
			mu.Lock()
			wasBroken := broken
			mu.Unlock()
			switch {
			case wasBroken:
				// The connection is already being taken down.
			case how == endAbort:
				teardown(src, dst, isReset(err))
			default:
				dst.end(how)
				mu.Lock()
				if !halfClosed && !broken {
					// The first direction has ended. The other one goes on, as
					// it would without a proxy, but not for ever in silence.
					halfClosed = true
					dst.raw.SetReadDeadline(time.Now().Add(halfClosedIdleLimit))
				}
				mu.Unlock()
			}
			return
		}
	}
	wg.Add(2)
	go pump(client, origin, true, &s.bytesFromClient)
	go pump(origin, client, false, &s.bytesFromServer)
	wg.Wait()
	client.raw.Close()
	origin.raw.Close()
}

// ---------------------------------------------------------------------------
// The log reader
// ---------------------------------------------------------------------------

// chunk is a copy of carried bytes on its way to the log reader.
type chunk struct {
	fromClient bool
	data       []byte // nil: this direction has ended
}

// session is the log reader of one client connection.
//
// Both directions put their copies into one queue, in the order in which the
// bytes were carried. One parser per direction reads them, and only one of the
// two runs at any time: a chunk is handed to its parser, and the next chunk is
// handed out when that parser asks for more. So a response is always read
// after the request it answers, without any guessing about timing.
type session struct {
	proxy      *ProxyServer
	corrID     string
	scheme     string // schemeHTTPS inside TLS, schemeHTTP otherwise
	target     string // host:port the client asked for
	clientAddr string
	serverAddr string // empty for plain HTTP sent to the proxy directly
	originAddr atomic.Value
	started    time.Time

	feed     chan chunk
	detached atomic.Bool // the reader gets no more copies
	done     chan struct{}

	bytesFromClient atomic.Int64
	bytesFromServer atomic.Int64

	mu       sync.Mutex
	pending  []*exchange // requests whose response has not come yet
	opaque   bool
	whyNot   string
	wsConfig wsExtensions
}

// exchange is one request and what is known about its response.
type exchange struct {
	req     *http.Request
	method  string
	corrID  string
	url     string
	wsURL   string
	upgrade string // set when the response is read: "", "websocket" or "other"
	settled bool
}

type wsExtensions struct {
	deflate          bool
	clientNoTakeover bool
	serverNoTakeover bool
}

func (proxy *ProxyServer) newSession(scheme, target, clientAddr, serverAddr string) *session {
	s := &session{
		proxy: proxy, corrID: generateCorrelationID(), scheme: scheme, target: target,
		clientAddr: clientAddr, serverAddr: serverAddr, started: time.Now(),
		feed: make(chan chunk, feedChunks), done: make(chan struct{}),
	}
	s.originAddr.Store(serverAddr)
	go s.dispatch()
	return s
}

// copyToReader gives the log reader a copy of carried bytes. It waits when the
// reader is behind, but only so long: then the reader is cut off and the
// connection is carried on without being read.
func (s *session) copyToReader(fromClient bool, p []byte) {
	if len(p) == 0 {
		return
	}
	s.send(chunk{fromClient: fromClient, data: append([]byte(nil), p...)})
}

func (s *session) endOfDirection(fromClient bool) {
	s.send(chunk{fromClient: fromClient})
}

func (s *session) send(c chunk) {
	if s.detached.Load() {
		return
	}
	select {
	case s.feed <- c:
		return
	default:
	}
	timer := time.NewTimer(feedStallLimit)
	defer timer.Stop()
	select {
	case s.feed <- c:
	case <-timer.C:
		s.giveUp("the log reader did not keep up with the traffic")
	}
}

// parser is one of the two parsers of a session, seen from the dispatcher.
type parser struct {
	s     *session
	in    chan []byte
	idle  chan struct{}
	gone  chan struct{}
	cur   []byte
	eof   bool
	ended bool
}

func (s *session) startParser(read func(io.Reader)) *parser {
	p := &parser{s: s, in: make(chan []byte), idle: make(chan struct{}), gone: make(chan struct{})}
	go func() {
		defer close(p.gone)
		defer func() {
			// A fault in the reader must never reach the traffic.
			if r := recover(); r != nil {
				s.giveUp(fmt.Sprintf("the log reader failed: %v", r))
			}
		}()
		read(p)
	}()
	p.waitIdle()
	return p
}

// Read is called by the parser. When it has used up what it was given, it
// tells the dispatcher and waits for more.
func (p *parser) Read(b []byte) (int, error) {
	for len(p.cur) == 0 {
		if p.eof {
			return 0, io.EOF
		}
		p.idle <- struct{}{}
		next, ok := <-p.in
		if !ok {
			p.eof = true
			return 0, io.EOF
		}
		p.cur = next
	}
	n := copy(b, p.cur)
	p.cur = p.cur[n:]
	return n, nil
}

func (p *parser) waitIdle() {
	select {
	case <-p.idle:
	case <-p.gone:
	}
}

func (p *parser) give(data []byte) {
	select {
	case p.in <- data:
		p.waitIdle()
	case <-p.gone:
	}
}

func (p *parser) end() {
	if !p.ended {
		p.ended = true
		close(p.in)
		<-p.gone
	}
}

func (s *session) dispatch() {
	defer close(s.done)
	fromClient := s.startParser(s.readRequests)
	fromOrigin := s.startParser(s.readResponses)
	for c := range s.feed {
		if s.detached.Load() {
			fromClient.end()
			fromOrigin.end()
			continue
		}
		p := fromOrigin
		if c.fromClient {
			p = fromClient
		}
		if c.data == nil {
			p.end()
			continue
		}
		p.give(c.data)
	}
	fromClient.end()
	fromOrigin.end()
}

// finish is called when the connection has ended and nothing writes to the
// session any more.
func (s *session) finish() {
	close(s.feed)
	<-s.done
	s.mu.Lock()
	opaque, why := s.opaque, s.whyNot
	s.mu.Unlock()
	if opaque {
		s.logTunnel("close", why)
	}
}

// giveUp stops the reading of this connection; the traffic goes on.
func (s *session) giveUp(why string) {
	s.mu.Lock()
	already := s.opaque
	if !already {
		s.opaque, s.whyNot = true, why
	}
	s.mu.Unlock()
	s.detached.Store(true)
	if !already {
		s.logTunnel("open", why)
	}
}

func (s *session) logTunnel(event, why string) {
	logAsJSON(TunnelLogEntry{
		Type: logTypeTunnel, CorrelationID: s.corrID, Event: event, URL: s.target,
		ClientAddr: s.clientAddr, ServerAddr: s.serverAddr, Body: why,
		BytesFromClient: s.bytesFromClient.Load(), BytesFromServer: s.bytesFromServer.Load(),
		DurationMs: time.Since(s.started).Milliseconds(),
	})
}

// push notes a request that waits for its response. It returns false when
// more requests wait than any client sends ahead: the reader stops then.
func (s *session) push(ex *exchange) bool {
	s.mu.Lock()
	s.pending = append(s.pending, ex)
	waiting := len(s.pending)
	s.mu.Unlock()
	if waiting > maxPendingRequests {
		s.giveUp(fmt.Sprintf("more than %d requests without a response", maxPendingRequests))
		return false
	}
	return true
}

// bodyNotUnderstood ends the reading of a connection whose body the reader
// cannot follow. A body that stops because the connection ended is no such
// case: that entry is marked incomplete, and there is nothing left to read.
func (s *session) bodyNotUnderstood(what string, err error) {
	if err == io.EOF || err == io.ErrUnexpectedEOF || errors.Is(err, io.ErrClosedPipe) || s.detached.Load() {
		return
	}
	s.giveUp(fmt.Sprintf("%s body not understood: %v", what, err))
}

// first returns the request the next response belongs to.
func (s *session) first() *exchange {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) == 0 {
		return nil
	}
	return s.pending[0]
}

func (s *session) pop(ex *exchange) {
	s.mu.Lock()
	if len(s.pending) > 0 && s.pending[0] == ex {
		s.pending = s.pending[1:]
	}
	s.mu.Unlock()
}

// headLimit stops a parser that is fed a head without end.
type headLimit struct {
	r    io.Reader
	on   bool
	left int64
}

var errHeadTooLarge = errors.New("head larger than the limit")

func (l *headLimit) Read(p []byte) (int, error) {
	if !l.on {
		return l.r.Read(p)
	}
	if l.left <= 0 {
		return 0, errHeadTooLarge
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

func (l *headLimit) arm()    { l.on, l.left = true, maxHeadBytes+readerBufferSize }
func (l *headLimit) disarm() { l.on = false }

// readRequests reads what the client sends.
func (s *session) readRequests(in io.Reader) {
	limit := &headLimit{r: in}
	br := bufio.NewReaderSize(limit, readerBufferSize)
	var upgrading *exchange // a request that asked to switch protocols
	for {
		if _, err := br.Peek(1); err != nil {
			return // the connection ended between two requests
		}
		if upgrading != nil {
			// More bytes from the client: the answer to its request has been
			// read by now, and says what these bytes are.
			ex := upgrading
			upgrading = nil
			switch ex.upgrade {
			case "websocket":
				s.readFrames(br, ex, true)
				return
			case "other":
				return
			}
		}
		ok, err := looksLikeHTTP(br, false)
		if err != nil {
			return
		}
		if !ok {
			s.giveUp("the client does not speak HTTP/1.x here")
			return
		}
		limit.arm()
		req, err := http.ReadRequest(br)
		limit.disarm()
		if err != nil {
			if !s.detached.Load() {
				s.giveUp(fmt.Sprintf("request not understood: %v", err))
			}
			return
		}
		host := req.Host
		if host == "" {
			host = s.target // HTTP/1.0 without a Host header
		}
		target := url.URL{Scheme: s.scheme, Host: host, Path: req.URL.Path, RawPath: req.URL.RawPath, RawQuery: req.URL.RawQuery}
		ex := &exchange{req: req, method: req.Method, corrID: generateCorrelationID(), url: target.String()}
		target.Scheme = schemeWSS
		if s.scheme == schemeHTTP {
			target.Scheme = schemeWS
		}
		ex.wsURL = target.String()
		if !s.push(ex) {
			return
		}

		body, total, bodyErr := capture(req.Body, s.proxy.bodyLimit)
		if s.detached.Load() {
			return
		}
		entry := HTTPRequestLogEntry{
			Type: logTypeHTTPRequest, CorrelationID: ex.corrID, Direction: directionRequest,
			Method: req.Method, URL: ex.url, Header: req.Header,
			ClientAddr: s.clientAddr, ServerAddr: s.serverAddr, Incomplete: bodyErr != nil,
		}
		var cut bool
		entry.Body, entry.BodyHex, cut = s.proxy.formatLoggedBody(body, total > int64(len(body)), req.Header)
		if cut {
			entry.BodyBytes, entry.BodyTruncated = total, true
		}
		logAsJSON(entry)
		if bodyErr != nil {
			s.bodyNotUnderstood("request", bodyErr)
			return
		}
		if asksForUpgrade(req.Header) {
			upgrading = ex
		}
	}
}

// readResponses reads what the origin sends.
func (s *session) readResponses(in io.Reader) {
	limit := &headLimit{r: in}
	br := bufio.NewReaderSize(limit, readerBufferSize)
	for {
		ok, err := looksLikeHTTP(br, true)
		if err != nil {
			return
		}
		if !ok {
			s.giveUp("the origin does not speak HTTP/1.x here")
			return
		}
		ex := s.first()
		if ex == nil {
			// A response nobody asked for, such as "408 Request Timeout" on an idle connection.
			ex = &exchange{corrID: generateCorrelationID()}
		}
		limit.arm()
		resp, err := http.ReadResponse(br, ex.req)
		limit.disarm()
		if err != nil {
			if !s.detached.Load() {
				s.giveUp(fmt.Sprintf("response not understood: %v", err))
			}
			return
		}
		entry := HTTPResponseLogEntry{
			Type: logTypeHTTPResponse, CorrelationID: ex.corrID, Direction: directionResponse,
			Method: ex.method, URL: ex.url, Status: resp.Status, StatusCode: resp.StatusCode,
			Header: resp.Header, ClientAddr: s.clientAddr, ServerAddr: s.serverAddr,
		}
		if resp.StatusCode/100 == 1 && resp.StatusCode != http.StatusSwitchingProtocols {
			// An interim response; the final one for the same request follows.
			if resp.StatusCode != http.StatusContinue {
				entry.Type = logTypeHTTPInterim
				logAsJSON(entry)
			}
			continue
		}
		s.pop(ex)
		if resp.StatusCode == http.StatusSwitchingProtocols {
			logAsJSON(entry)
			if !isWebSocketUpgrade(resp) {
				ex.upgrade = "other"
				s.giveUp(fmt.Sprintf("the connection was switched to %q", resp.Header.Get("Upgrade")))
				return
			}
			if s.scheme == schemeHTTPS {
				logInfo("WebSocket upgrade detected over HTTPS", ex.corrID)
			} else {
				logInfo("WebSocket upgrade detected", ex.corrID)
			}
			s.wsConfig = parseWebSocketExtensions(resp.Header)
			ex.upgrade = "websocket"
			s.readFrames(br, ex, false)
			return
		}
		body, total, bodyErr := capture(resp.Body, s.proxy.bodyLimit)
		if s.detached.Load() {
			return
		}
		var cut bool
		entry.Body, entry.BodyHex, cut = s.proxy.formatLoggedBody(body, total > int64(len(body)), resp.Header)
		entry.Incomplete = bodyErr != nil
		if cut {
			entry.BodyBytes, entry.BodyTruncated = total, true
		}
		logAsJSON(entry)
		if bodyErr != nil {
			s.bodyNotUnderstood("response", bodyErr)
			return
		}
	}
}

// looksLikeHTTP looks at the start of the next message without taking it, so
// that the HTTP parser is only let loose on bytes that can be HTTP/1.x.
func looksLikeHTTP(br *bufio.Reader, response bool) (bool, error) {
	for {
		first, err := br.Peek(1)
		if err != nil {
			return false, err
		}
		if !response && (first[0] == '\r' || first[0] == '\n') {
			br.ReadByte() // empty lines before a request are allowed
			continue
		}
		break
	}
	for {
		b, _ := br.Peek(br.Buffered())
		if decided, ok := sniff(b, response); decided {
			return ok, nil
		}
		if _, err := br.Peek(len(b) + 1); err != nil {
			return false, nil // ended inside the first few bytes
		}
	}
}

func sniff(b []byte, response bool) (decided, ok bool) {
	if response {
		const prefix = "HTTP/1."
		n := min(len(b), len(prefix))
		if string(b[:n]) != prefix[:n] {
			return true, false
		}
		return n == len(prefix), true
	}
	const longestMethod = 32
	end := bytes.IndexAny(b, " \r\n")
	if end < 0 {
		if len(b) > longestMethod || !isToken(b) {
			return true, false
		}
		return false, false
	}
	if end == 0 || end > longestMethod || b[end] != ' ' || !isToken(b[:end]) {
		return true, false
	}
	if nl := bytes.IndexByte(b, '\n'); nl >= 0 {
		line := bytes.TrimRight(b[:nl], "\r")
		return true, bytes.HasSuffix(line, []byte(" HTTP/1.1")) || bytes.HasSuffix(line, []byte(" HTTP/1.0"))
	}
	return true, true // a long request line; the parser decides
}

func isToken(b []byte) bool {
	for _, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// capture reads a body to its end and keeps the first part for the log.
func capture(body io.Reader, limit int64) (kept []byte, total int64, err error) {
	if body == nil {
		return nil, 0, nil
	}
	buf := make([]byte, 16<<10)
	for {
		n, rerr := body.Read(buf)
		if n > 0 {
			if room := limit - int64(len(kept)); room > 0 {
				kept = append(kept, buf[:min(int64(n), room)]...)
			}
			total += int64(n)
		}
		if rerr == io.EOF {
			return kept, total, nil
		}
		if rerr != nil {
			return kept, total, rerr
		}
	}
}

// formatLoggedBody returns the body as text for the log, whether that text is
// hex, and whether it is only the first part. Compressed bodies are unpacked
// for the log, up to the same limit. cut says that body is already cut.
func (proxy *ProxyServer) formatLoggedBody(body []byte, cut bool, header http.Header) (text string, hex bool, truncated bool) {
	if len(body) == 0 {
		return "", false, cut
	}
	var unpacked []byte
	var more bool
	switch strings.ToLower(strings.TrimSpace(header.Get("Content-Encoding"))) {
	case "gzip", "x-gzip":
		if zr, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
			unpacked, more = readSome(zr, proxy.bodyLimit)
		}
	case "deflate":
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			unpacked, more = readSome(zr, proxy.bodyLimit)
		}
		if len(unpacked) == 0 { // some servers send deflate without the zlib wrapper
			unpacked, more = readSome(flate.NewReader(bytes.NewReader(body)), proxy.bodyLimit)
		}
	}
	if len(unpacked) > 0 {
		text, hex = formatBody(unpacked, cut || more)
		return text, hex, cut || more
	}
	text, hex = formatBody(body, cut)
	return text, hex, cut
}

// readSome reads as much as can be read, up to limit, and says whether there
// was more. A body that was cut for the log ends early.
func readSome(r io.Reader, limit int64) ([]byte, bool) {
	data, _ := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(data)) > limit {
		return data[:limit], true
	}
	return data, false
}

// formatBody returns valid UTF-8 as it is and anything else as hex. A body
// that was cut may end in the middle of a character; that part is left out.
func formatBody(body []byte, cut bool) (text string, hex bool) {
	if utf8.Valid(body) {
		return string(body), false
	}
	if cut {
		for drop := 1; drop < utf8.UTFMax && drop < len(body); drop++ {
			if whole := body[:len(body)-drop]; utf8.Valid(whole) {
				return string(whole), false
			}
		}
	}
	return fmt.Sprintf("%x", body), true
}

func headerHasToken(header http.Header, name, token string) bool {
	for _, value := range header.Values(name) {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func asksForUpgrade(header http.Header) bool {
	return headerHasToken(header, "Connection", "upgrade") && header.Get("Upgrade") != ""
}

// isWebSocketUpgrade checks if the HTTP response indicates a WebSocket upgrade
func isWebSocketUpgrade(resp *http.Response) bool {
	return resp.StatusCode == http.StatusSwitchingProtocols &&
		headerHasToken(resp.Header, "Connection", "upgrade") &&
		strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), "websocket")
}

// ---------------------------------------------------------------------------
// WebSocket, read from the copy
// ---------------------------------------------------------------------------

const (
	wsContinuation = 0
	wsText         = 1
	wsBinary       = 2
	wsClose        = 8
	wsPing         = 9
	wsPong         = 10
)

// The four bytes a sender of a compressed message leaves out (RFC 7692), and an
// empty final block so that the unpacker sees a proper end.
var deflateTail = []byte{0x00, 0x00, 0xff, 0xff, 0x01, 0x00, 0x00, 0xff, 0xff}

func parseWebSocketExtensions(header http.Header) wsExtensions {
	var ext wsExtensions
	for _, value := range header.Values("Sec-Websocket-Extensions") {
		for _, offer := range strings.Split(value, ",") {
			params := strings.Split(offer, ";")
			if strings.TrimSpace(params[0]) != "permessage-deflate" {
				continue
			}
			ext.deflate = true
			for _, param := range params[1:] {
				switch strings.TrimSpace(param) {
				case "client_no_context_takeover":
					ext.clientNoTakeover = true
				case "server_no_context_takeover":
					ext.serverNoTakeover = true
				}
			}
		}
	}
	return ext
}

type wsFrameHeader struct {
	fin    bool
	rsv1   bool
	opcode byte
	masked bool
	mask   [4]byte
	length int64
}

func readFrameHeader(br *bufio.Reader) (wsFrameHeader, error) {
	var h wsFrameHeader
	var b [8]byte
	if _, err := io.ReadFull(br, b[:2]); err != nil {
		return h, err
	}
	h.fin, h.rsv1, h.opcode = b[0]&0x80 != 0, b[0]&0x40 != 0, b[0]&0x0f
	h.masked = b[1]&0x80 != 0
	h.length = int64(b[1] & 0x7f)
	switch h.length {
	case 126:
		if _, err := io.ReadFull(br, b[:2]); err != nil {
			return h, err
		}
		h.length = int64(binary.BigEndian.Uint16(b[:2]))
	case 127:
		if _, err := io.ReadFull(br, b[:8]); err != nil {
			return h, err
		}
		h.length = int64(binary.BigEndian.Uint64(b[:8]) &^ (1 << 63))
	}
	if h.masked {
		if _, err := io.ReadFull(br, h.mask[:]); err != nil {
			return h, err
		}
	}
	return h, nil
}

// wsMessageReader gives the payload of one message. A message may come in
// several frames, with control frames in between; those are logged on the way.
type wsMessageReader struct {
	s          *session
	br         *bufio.Reader
	ex         *exchange
	fromClient bool
	h          wsFrameHeader
	offset     int64
	err        error // what stopped the reading, if it was not the end of the message
}

func (m *wsMessageReader) Read(p []byte) (int, error) {
	if m.err != nil {
		return 0, m.err
	}
	for m.offset == m.h.length {
		if m.h.fin {
			return 0, io.EOF
		}
		h, err := readFrameHeader(m.br)
		if err != nil {
			m.err = err
			return 0, err
		}
		if h.opcode >= wsClose {
			if err := m.s.readControlFrame(m.br, m.ex, h, m.fromClient); err != nil {
				m.err = err
				return 0, err
			}
			continue
		}
		if h.opcode != wsContinuation {
			m.err = errors.New("a new message started inside a message")
			return 0, m.err
		}
		m.h, m.offset = h, 0
	}
	if left := m.h.length - m.offset; int64(len(p)) > left {
		p = p[:left]
	}
	n, err := m.br.Read(p)
	if m.h.masked {
		for i := 0; i < n; i++ {
			p[i] ^= m.h.mask[(m.offset+int64(i))&3]
		}
	}
	m.offset += int64(n)
	if err != nil {
		m.err = err
	}
	return n, err
}

func (s *session) readControlFrame(br *bufio.Reader, ex *exchange, h wsFrameHeader, fromClient bool) error {
	h.fin = true
	m := &wsMessageReader{s: s, br: br, ex: ex, fromClient: fromClient, h: h}
	payload, total, err := capture(m, 4096)
	if err == nil {
		s.logWebSocket(ex, fromClient, h.opcode, payload, total)
	}
	return err
}

func (s *session) logWebSocket(ex *exchange, fromClient bool, opcode byte, payload []byte, total int64) {
	serverAddr, _ := s.originAddr.Load().(string)
	entry := WebSocketMessageLogEntry{
		Type: logTypeWebSocketMsg, CorrelationID: ex.corrID, Direction: directionResponse,
		MessageType: wsOpCodeToString(opcode), URL: ex.wsURL,
		ClientAddr: s.clientAddr, ServerAddr: serverAddr,
	}
	if fromClient {
		entry.Direction = directionRequest
	}
	entry.Body, entry.BodyHex = formatBody(payload, total > int64(len(payload)))
	if total > int64(len(payload)) {
		entry.BodyBytes, entry.BodyTruncated = total, true
	}
	logAsJSON(entry)
}

// readFrames reads the WebSocket messages of one direction.
func (s *session) readFrames(br *bufio.Reader, ex *exchange, fromClient bool) {
	keepWindow := !s.wsConfig.serverNoTakeover
	if fromClient {
		keepWindow = !s.wsConfig.clientNoTakeover
	}
	packed := s.wsConfig.deflate
	var window []byte // the end of what earlier messages unpacked to; later messages may refer to it
	for {
		h, err := readFrameHeader(br)
		if err != nil {
			return
		}
		if h.opcode >= wsClose {
			if s.readControlFrame(br, ex, h, fromClient) != nil {
				return
			}
			continue
		}
		if h.opcode == wsContinuation {
			s.giveUp("WebSocket frames arrive in an order the reader cannot follow")
			return
		}
		m := &wsMessageReader{s: s, br: br, ex: ex, fromClient: fromClient, h: h}
		var payload []byte
		var total int64
		switch {
		case h.rsv1 && packed:
			zr := flate.NewReaderDict(io.MultiReader(m, bytes.NewReader(deflateTail)), window)
			var zerr error
			payload, total, window, zerr = captureWithWindow(zr, s.proxy.bodyLimit, window, keepWindow)
			io.Copy(io.Discard, m) // whatever the unpacker left of this message
			if zerr != nil && m.err == nil {
				// This message cannot be unpacked, and neither can later ones that build on it.
				packed = false
				payload, total = []byte("(compressed message that could not be unpacked)"), 0
			}
		case h.rsv1:
			capture(m, 0)
			payload = []byte("(compressed message, not unpacked)")
		default:
			payload, total, _ = capture(m, s.proxy.bodyLimit)
		}
		if m.err != nil {
			return // the connection ended inside the message
		}
		s.logWebSocket(ex, fromClient, h.opcode, payload, total)
	}
}

// captureWithWindow is capture for an unpacked WebSocket message; it also keeps
// the last wsWindowBytes of the output, which the next message may refer to.
func captureWithWindow(r io.Reader, limit int64, window []byte, keep bool) ([]byte, int64, []byte, error) {
	var kept []byte
	var total int64
	buf := make([]byte, 16<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if room := limit - int64(len(kept)); room > 0 {
				kept = append(kept, buf[:min(int64(n), room)]...)
			}
			total += int64(n)
			if keep {
				window = append(window, buf[:n]...)
				if len(window) > 2*wsWindowBytes {
					window = append(window[:0], window[len(window)-wsWindowBytes:]...)
				}
			}
		}
		if err == io.EOF {
			if !keep {
				return kept, total, nil, nil
			}
			if len(window) > wsWindowBytes {
				window = append(window[:0], window[len(window)-wsWindowBytes:]...)
			}
			return kept, total, window, nil
		}
		if err != nil {
			return kept, total, window, err
		}
	}
}

// wsOpCodeToString converts a WebSocket OpCode to a string
func wsOpCodeToString(opCode byte) string {
	switch opCode {
	case wsContinuation:
		return "Continuation"
	case wsText:
		return "Text"
	case wsBinary:
		return "Binary"
	case wsClose:
		return "Close"
	case wsPing:
		return "Ping"
	case wsPong:
		return "Pong"
	default:
		return fmt.Sprintf("UnknownOpCode(%d)", opCode)
	}
}

// ---------------------------------------------------------------------------
// Client connections
// ---------------------------------------------------------------------------

// readHead reads a request or response head, including the empty line that ends it.
func readHead(br *bufio.Reader) ([]byte, error) {
	var head []byte
	inLine := false // the last read ended in the middle of a line that is longer than the buffer
	for {
		line, err := br.ReadSlice('\n')
		head = append(head, line...)
		if len(head) > maxHeadBytes {
			return head, errHeadTooLarge
		}
		if err == bufio.ErrBufferFull {
			inLine = true
			continue
		}
		if err != nil {
			return head, err
		}
		restOfLine := inLine
		inLine = false
		if !restOfLine && len(line) <= 2 && (string(line) == "\r\n" || string(line) == "\n") {
			if len(head) == len(line) {
				head = head[:0] // empty lines before a request are allowed; skip them
				continue
			}
			return head, nil
		}
	}
}

func writeProxyError(w io.Writer, status int, message string) []byte {
	body := "MicroMITMProxy: " + message + "\n"
	answer := []byte(fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body))
	w.Write(answer)
	return answer
}

func dialStatus(err error) int {
	if isTimeout(err) {
		return http.StatusGatewayTimeout
	}
	return http.StatusBadGateway
}

func withDefaultPort(hostport, port string) string {
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	return net.JoinHostPort(strings.Trim(hostport, "[]"), port)
}

// handleConnection serves one client connection.
func (proxy *ProxyServer) handleConnection(client net.Conn) {
	defer client.Close()
	br := bufio.NewReaderSize(client, readerBufferSize)
	client.SetReadDeadline(time.Now().Add(firstRequestTimeout))
	head, err := readHead(br)
	client.SetReadDeadline(time.Time{})
	if err != nil {
		switch {
		case isTimeout(err):
			writeProxyError(client, http.StatusRequestTimeout, "no request within "+firstRequestTimeout.String())
			lingerClose(client)
		case len(head) > 0:
			writeProxyError(client, http.StatusBadRequest, "request not understood")
			lingerClose(client)
		}
		return
	}
	plain := &plainConnection{proxy: proxy, client: client, br: br}
	defer plain.close()
	for {
		req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
		if err != nil {
			writeProxyError(client, http.StatusBadRequest, "request not understood")
			lingerClose(client)
			return
		}
		if req.Method == http.MethodConnect {
			plain.close()
			proxy.handleConnect(client, br, req.RequestURI)
			return
		}
		if !plain.exchange(head, req) {
			return
		}
		if head, err = plain.nextHead(); err != nil {
			return
		}
	}
}

// ---------------------------------------------------------------------------
// CONNECT: tunnels
// ---------------------------------------------------------------------------

// handleConnect opens a tunnel. The origin is reached before the client is told
// that the tunnel stands, so a dead origin is an HTTP error and not a broken
// connection. What the tunnel holds is decided by the first bytes: TLS from the
// client is opened and read, anything else is carried as it is.
func (proxy *ProxyServer) handleConnect(client net.Conn, br *bufio.Reader, target string) {
	corrID := generateCorrelationID()
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = strings.Trim(target, "[]"), defaultHTTPSPort
	}
	if host == "" {
		writeProxyError(client, http.StatusBadRequest, "CONNECT without a target")
		lingerClose(client)
		return
	}
	address := net.JoinHostPort(host, port)

	dialer := net.Dialer{Timeout: dialTimeout}
	origin, err := dialer.Dial("tcp", address)
	if err != nil {
		logError(fmt.Sprintf("Connection to target server %s failed: %v", address, err), corrID)
		writeProxyError(client, dialStatus(err), fmt.Sprintf("cannot reach %s: %v", address, err))
		lingerClose(client)
		return
	}
	defer origin.Close()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	obr := bufio.NewReaderSize(origin, readerBufferSize)

	// Who speaks first? Both sides are watched, for as long as it takes: a
	// tunnel that nobody uses yet is held, as the origin itself would hold the
	// connection. The watch on the silent side is called off with a read
	// deadline, which leaves its buffer usable.
	type first struct {
		n   int
		err error
	}
	peek := func(r *bufio.Reader) chan first {
		ch := make(chan first, 1)
		go func() { b, err := r.Peek(1); ch <- first{len(b), err} }()
		return ch
	}
	fromClient, fromOrigin := peek(br), peek(obr)
	var c, o first
	select {
	case c = <-fromClient:
		origin.SetReadDeadline(time.Unix(1, 0))
		o = <-fromOrigin
		origin.SetReadDeadline(time.Time{})
	case o = <-fromOrigin:
		client.SetReadDeadline(time.Unix(1, 0))
		c = <-fromClient
		client.SetReadDeadline(time.Time{})
	}
	if c.n > 0 && o.n == 0 && isTimeout(o.err) && startsWithTLS(client, br) {
		proxy.carryTLS(client, br, origin, obr, host, address, corrID)
		return
	}
	// Anything else is carried as it is, including a side that has already
	// ended: the other side is told in the same way.
	proxy.carryPlain(client, br, origin, obr, address)
}

// startsWithTLS says whether the client's first bytes are the start of a TLS handshake.
func startsWithTLS(client net.Conn, br *bufio.Reader) bool {
	b, _ := br.Peek(1)
	if len(b) == 0 || b[0] != 0x16 {
		return false
	}
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	b, _ = br.Peek(3)
	client.SetReadDeadline(time.Time{})
	return len(b) == 3 && b[1] == 0x03 && b[2] <= 0x04
}

func (proxy *ProxyServer) carryPlain(client net.Conn, br *bufio.Reader, origin net.Conn, obr *bufio.Reader, address string) {
	s := proxy.newSession(schemeHTTP, address, client.RemoteAddr().String(), origin.RemoteAddr().String())
	carry(s, plainSide(client, br), plainSide(origin, obr))
	s.finish()
}

// upstreamProtocols decides which application protocols are offered to the
// origin. A client that can speak HTTP/1.1 gets HTTP/1.1, which the reader
// understands; any other offer is passed on as it is and carried unread.
func upstreamProtocols(offered []string) []string {
	for _, proto := range offered {
		if proto == "http/1.1" {
			return []string{"http/1.1"}
		}
	}
	return offered
}

func (proxy *ProxyServer) carryTLS(client net.Conn, br *bufio.Reader, origin net.Conn, obr *bufio.Reader, host, address, corrID string) {
	clientSpy := &eofSpy{Conn: client, r: br}
	originSpy := &eofSpy{Conn: origin, r: obr}
	var originTLS *tls.Conn
	var originErr error
	name := host
	config := &tls.Config{
		// The client's hello says which name it wants and which protocols it
		// speaks. The origin is asked for exactly that before the client gets
		// its answer, so the client ends up with what the origin agreed to.
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != "" {
				name = hello.ServerName
			}
			originTLS = tls.Client(originSpy, &tls.Config{
				ServerName:         name,
				NextProtos:         upstreamProtocols(hello.SupportedProtos),
				InsecureSkipVerify: proxy.insecureUpstream,
			})
			ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
			defer cancel()
			if originErr = originTLS.HandshakeContext(ctx); originErr != nil {
				return nil, originErr
			}
			leaf, err := proxy.generateCertificate(name)
			if err != nil {
				originErr = err
				return nil, err
			}
			answer := &tls.Config{Certificates: []tls.Certificate{*leaf}}
			if proto := originTLS.ConnectionState().NegotiatedProtocol; proto != "" {
				answer.NextProtos = []string{proto}
			}
			return answer, nil
		},
	}
	clientTLS := tls.Server(clientSpy, config)
	client.SetDeadline(time.Now().Add(2 * handshakeTimeout))
	err := clientTLS.Handshake()
	client.SetDeadline(time.Time{})
	if err != nil {
		if originErr != nil {
			logError(fmt.Sprintf("TLS to target server %s (%s) failed: %v", name, address, originErr), corrID)
		} else {
			logError(fmt.Sprintf("TLS handshake with client failed for %s: %v", name, err), corrID)
		}
		return
	}
	s := proxy.newSession(schemeHTTPS, address, client.RemoteAddr().String(), origin.RemoteAddr().String())
	carry(s, tlsSide(client, clientTLS, clientSpy), tlsSide(origin, originTLS, originSpy))
	s.finish()
}

// ---------------------------------------------------------------------------
// Plain HTTP sent to the proxy directly
// ---------------------------------------------------------------------------

// plainConnection serves the requests of one client connection that are sent to
// the proxy without CONNECT. Each client connection has its own connection to
// the origin; it is replaced when the client asks for another host. The two are
// tied together: when one ends, the other is ended.
type plainConnection struct {
	proxy   *ProxyServer
	client  net.Conn
	br      *bufio.Reader
	session *session
	origin  net.Conn
	guard   *guardedConn
	obr     *bufio.Reader
	address string
}

// guardedConn is the origin connection as the plain path reads it. Once the
// client has finished sending, the origin may go on answering, but not for
// ever in silence.
type guardedConn struct {
	net.Conn
	on atomic.Bool
}

func (c *guardedConn) Read(p []byte) (int, error) {
	if c.on.Load() {
		c.Conn.SetReadDeadline(time.Now().Add(halfClosedIdleLimit))
	}
	return c.Conn.Read(p)
}

func (p *plainConnection) close() {
	if p.origin != nil {
		p.origin.Close()
		p.origin = nil
	}
	if p.session != nil {
		p.session.finish()
		p.session = nil
	}
}

var errOriginClosed = errors.New("the origin closed the connection")

// nextHead waits for the client's next request. Meanwhile the idle origin
// connection is watched: when the origin closes it, the client's is closed too.
func (p *plainConnection) nextHead() ([]byte, error) {
	origin, obr := p.origin, p.obr
	var state atomic.Int32 // 0: waiting, 1: the client sent a request, 2: the origin ended it
	var originGone atomic.Bool
	watch := make(chan struct{})
	go func() {
		defer close(watch)
		_, err := obr.Peek(1)
		if isTimeout(err) {
			return // called off
		}
		originGone.Store(true)
		if state.CompareAndSwap(0, 2) {
			if err == nil {
				// Something nobody asked for, such as "408 Request Timeout": the client gets it.
				if unasked, _ := obr.Peek(obr.Buffered()); len(unasked) > 0 {
					p.client.Write(unasked)
					p.session.copyToReader(false, unasked)
				}
			}
			closeWrite(p.client)
			p.client.SetReadDeadline(time.Now().Add(lingerTimeout))
		}
	}()
	head, err := readHead(p.br)
	if err == nil && !state.CompareAndSwap(0, 1) {
		err = errOriginClosed
	}
	origin.SetReadDeadline(time.Unix(1, 0))
	<-watch
	origin.SetReadDeadline(time.Time{})
	if originGone.Load() {
		origin.Close()
		p.origin = nil
	}
	return head, err
}

type framing int

const (
	noBody framing = iota
	byLength
	chunked
	untilClose
)

func isChunked(encodings []string) bool {
	return len(encodings) > 0 && strings.EqualFold(encodings[len(encodings)-1], "chunked")
}

// exchange forwards one request and its response. It returns false when the
// client connection cannot be used any further.
func (p *plainConnection) exchange(head []byte, req *http.Request) bool {
	client := p.client
	var address string
	switch {
	case req.URL.IsAbs() && req.URL.Host != "" && (req.URL.Scheme == schemeHTTP || req.URL.Scheme == schemeWS):
		address = withDefaultPort(req.URL.Host, defaultHTTPPort) // "GET http://host/path": the usual form for a proxy
	case !req.URL.IsAbs() && req.Host != "" && strings.HasPrefix(req.RequestURI, "/"):
		address = withDefaultPort(req.Host, defaultHTTPPort) // "GET /path" with a Host header: sent as if to the origin
	default:
		writeProxyError(client, http.StatusBadRequest, "this is a proxy: send \"GET http://host/path\", or open a tunnel with CONNECT")
		lingerClose(client)
		return false
	}
	if p.session == nil {
		p.session = p.proxy.newSession(schemeHTTP, address, client.RemoteAddr().String(), "")
	}
	s := p.session
	s.copyToReader(true, head)

	if p.origin != nil && p.address != address {
		p.origin.Close()
		p.origin = nil
	}
	if p.origin == nil {
		if local, ok := client.LocalAddr().(*net.TCPAddr); ok && isOwnAddress(address, local) {
			s.copyToReader(false, writeProxyError(client, http.StatusBadRequest, "the request is addressed to the proxy itself"))
			lingerClose(client)
			return false
		}
		dialer := net.Dialer{Timeout: dialTimeout}
		origin, err := dialer.Dial("tcp", address)
		if err != nil {
			logError(fmt.Sprintf("Failed to forward request: %v", err), s.corrID)
			s.copyToReader(false, writeProxyError(client, dialStatus(err), fmt.Sprintf("cannot reach %s: %v", address, err)))
			lingerClose(client)
			return false
		}
		if local, ok := client.LocalAddr().(*net.TCPAddr); ok && reachedOwnListener(origin, local) {
			// A name or an address form that isOwnAddress does not know led back here.
			origin.Close()
			s.copyToReader(false, writeProxyError(client, http.StatusBadRequest, "the request is addressed to the proxy itself"))
			lingerClose(client)
			return false
		}
		p.origin, p.address = origin, address
		p.guard = &guardedConn{Conn: origin}
		p.obr = bufio.NewReaderSize(p.guard, readerBufferSize)
		s.originAddr.Store(origin.RemoteAddr().String())
	}
	origin, obr, guard := p.origin, p.obr, p.guard

	if _, err := origin.Write(headForOrigin(head)); err != nil {
		return false
	}
	requestFraming, requestLength := noBody, int64(0)
	switch {
	case isChunked(req.TransferEncoding):
		requestFraming = chunked
	case req.ContentLength > 0:
		requestFraming, requestLength = byLength, req.ContentLength
	}
	// The request body goes up while the response is read: an origin may answer
	// before the upload is over. After the upload the client is watched until
	// the answer is complete, so that the origin learns when the client leaves.
	uploaded := make(chan error, 1)
	watched := make(chan error, 1)
	go func() {
		err := copyBody(origin, p.br, requestFraming, requestLength, s, true)
		uploaded <- err
		if err == nil {
			_, err = p.br.Peek(1)
			switch {
			case err == nil || isTimeout(err):
			case err == io.EOF:
				guard.on.Store(true) // the client has finished sending; it may still be reading
				// The limit also has to reach the read that is already waiting.
				origin.SetReadDeadline(time.Now().Add(halfClosedIdleLimit))
				closeWrite(origin)
			default:
				origin.Close()
			}
		}
		watched <- err
	}()
	// settle ends the watch on the client and says what the client did meanwhile.
	settle := func() error {
		if err := <-uploaded; err != nil {
			<-watched
			return err
		}
		client.SetReadDeadline(time.Unix(1, 0))
		err := <-watched
		client.SetReadDeadline(time.Time{})
		if isTimeout(err) {
			return nil
		}
		return err
	}
	fail := func() bool {
		origin.Close()
		client.Close()
		<-uploaded
		<-watched
		return false
	}

	var resp *http.Response
	for {
		responseHead, err := readHead(obr)
		if err != nil {
			return fail()
		}
		if _, err := client.Write(responseHead); err != nil {
			return fail()
		}
		s.copyToReader(false, responseHead)
		resp, err = http.ReadResponse(bufio.NewReader(bytes.NewReader(responseHead)), &http.Request{Method: req.Method})
		if err != nil && !asksForUpgrade(req.Header) {
			// An answer the proxy cannot follow, so it cannot tell where it
			// ends. The client gets the rest of it for as long as the origin
			// sends. Nothing more of the client goes to this origin: its next
			// request may be meant for another one.
			// Should the client leave first, the watch above has told the
			// origin, and the limit for a silent side ends the wait.
			if copyBody(client, obr, untilClose, 0, s, false) == nil {
				lingerClose(client)
			}
			return fail()
		}
		if err != nil || resp.StatusCode == http.StatusSwitchingProtocols {
			// Another protocol from here on: the connection is carried as it is.
			if err := settle(); err != nil && err != io.EOF {
				origin.Close()
				return false
			}
			carry(s, plainSide(client, p.br), plainSide(origin, obr))
			return false
		}
		if resp.StatusCode/100 != 1 {
			break
		}
	}
	responseFraming, responseLength := untilClose, int64(0)
	switch {
	case req.Method == http.MethodHead, resp.StatusCode == http.StatusNoContent, resp.StatusCode == http.StatusNotModified:
		responseFraming = noBody
	case isChunked(resp.TransferEncoding):
		responseFraming = chunked
	case resp.ContentLength >= 0:
		responseFraming, responseLength = byLength, resp.ContentLength
	}
	if err := copyBody(client, obr, responseFraming, responseLength, s, false); err != nil {
		if responseFraming == untilClose {
			// The body was to end with the connection, and the connection
			// broke instead. Only a reset tells the client that this is not the end.
			origin.Close()
			resetClose(client)
			<-uploaded
			<-watched
			return false
		}
		return fail()
	}
	if responseFraming == untilClose {
		// The body ended with the origin's connection; the client's ends the same way.
		origin.Close()
		closeWrite(client)
		settle()
		lingerClose(client)
		return false
	}
	if err := settle(); err != nil {
		// The client left, or stopped sending, while the answer was on its way.
		origin.Close()
		lingerClose(client)
		return false
	}
	return true
}

func isOwnAddress(address string, local *net.TCPAddr) bool {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != strconv.Itoa(local.Port) {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.Equal(local.IP))
}

// reachedOwnListener says whether a dialled connection ended at the proxy's own
// listener. The proxy listens on loopback only, so that is a loopback peer on
// its own port.
func reachedOwnListener(origin net.Conn, local *net.TCPAddr) bool {
	remote, ok := origin.RemoteAddr().(*net.TCPAddr)
	return ok && remote.Port == local.Port && (remote.IP.IsLoopback() || remote.IP.IsUnspecified() || remote.IP.Equal(local.IP))
}

// headForOrigin turns a request head sent to a proxy into the one an origin
// expects: the request line names the path only, and the headers meant for the
// proxy are left out. Every other byte stays as the client sent it.
func headForOrigin(head []byte) []byte {
	lines := bytes.SplitAfter(head, []byte("\n"))
	out := make([]byte, 0, len(head))
	skipping := false
	for i, line := range lines {
		if i == 0 {
			parts := bytes.SplitN(line, []byte(" "), 3)
			if len(parts) == 3 {
				target := parts[1]
				if j := bytes.Index(target, []byte("://")); j >= 0 && !bytes.HasPrefix(target, []byte("/")) {
					rest := target[j+3:]
					if k := bytes.IndexAny(rest, "/?"); k < 0 {
						target = []byte("/")
					} else if rest[k] == '?' {
						target = append([]byte("/"), rest[k:]...)
					} else {
						target = rest[k:]
					}
				}
				out = append(out, parts[0]...)
				out = append(out, ' ')
				out = append(out, target...)
				out = append(out, ' ')
				out = append(out, parts[2]...)
				continue
			}
		}
		if skipping && len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			continue // continuation of a header that is left out
		}
		skipping = false
		if colon := bytes.IndexByte(line, ':'); colon > 0 {
			name := strings.ToLower(string(line[:colon]))
			if name == "proxy-connection" || name == "proxy-authorization" {
				skipping = true
				continue
			}
		}
		out = append(out, line...)
	}
	return out
}

// copyBody forwards one message body as it is and gives the log reader a copy.
func copyBody(dst io.Writer, src *bufio.Reader, kind framing, length int64, s *session, fromClient bool) error {
	forward := func(p []byte) error {
		s.copyToReader(fromClient, p)
		_, err := dst.Write(p)
		return err
	}
	copyN := func(n int64) error {
		buf := make([]byte, copyBufferBytes)
		for n > 0 {
			read, err := src.Read(buf[:min(int64(len(buf)), n)])
			if read > 0 {
				if werr := forward(buf[:read]); werr != nil {
					return werr
				}
				n -= int64(read)
			}
			if err == io.EOF && n > 0 {
				return io.ErrUnexpectedEOF
			}
			if err != nil && n > 0 {
				return err
			}
		}
		return nil
	}
	line := func() ([]byte, error) {
		var whole []byte
		for {
			part, err := src.ReadSlice('\n')
			whole = append(whole, part...)
			if err == bufio.ErrBufferFull && len(whole) < maxHeadBytes {
				continue
			}
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return whole, err
		}
	}
	switch kind {
	case noBody:
		return nil
	case byLength:
		return copyN(length)
	case untilClose:
		buf := make([]byte, copyBufferBytes)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if werr := forward(buf[:n]); werr != nil {
					return werr
				}
			}
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
		}
	default: // chunked
		for {
			sizeLine, err := line()
			if len(sizeLine) > 0 {
				if werr := forward(sizeLine); werr != nil {
					return werr
				}
			}
			if err != nil {
				return err
			}
			digits := strings.TrimSpace(string(sizeLine))
			if i := strings.IndexByte(digits, ';'); i >= 0 {
				digits = strings.TrimSpace(digits[:i])
			}
			size, err := strconv.ParseInt(digits, 16, 63)
			if err != nil || size < 0 {
				return fmt.Errorf("chunk size %q", digits)
			}
			if size == 0 {
				for { // trailers, up to the empty line
					trailer, err := line()
					if len(trailer) > 0 {
						if werr := forward(trailer); werr != nil {
							return werr
						}
					}
					if err != nil {
						return err
					}
					if len(bytes.TrimRight(trailer, "\r\n")) == 0 {
						return nil
					}
				}
			}
			if err := copyN(size); err != nil {
				return err
			}
			end, err := line() // the line end after the chunk
			if len(end) > 0 {
				if werr := forward(end); werr != nil {
					return werr
				}
			}
			if err != nil {
				return err
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

// listenOnRandomPort finds a free port in the range and keeps listening on it:
// loopback only, and without a moment in which another program could take it.
func listenOnRandomPort(min, max int) (net.Listener, int, error) {
	for i := 0; i < maxPortRetries; i++ {
		port := seededRand.Intn(max-min+1) + min
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue // Port is likely in use, try another
		}
		return ln, port, nil
	}
	return nil, 0, errors.New("no available ports found within the specified range")
}

// watchParent ends the proxy when the process that started it is gone.
func watchParent(pid int) {
	gone := func() {
		logInfo(fmt.Sprintf("The parent process %d is gone: the proxy ends", pid), "-main-")
		exitWith(0)
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			// The process is there and this user may not open it (Windows).
			logError(fmt.Sprintf("-parent-pid %d: the process cannot be watched: %v", pid, err), "-main-")
			exitWith(1)
		}
		gone()
	}
	if runtime.GOOS == "windows" {
		process.Wait()
		gone()
	}
	for {
		err := process.Signal(syscall.Signal(0))
		if err != nil && !errors.Is(err, syscall.EPERM) { // EPERM: it is there and belongs to another user
			break
		}
		time.Sleep(time.Second)
	}
	gone()
}

// buildVersion is the version set with -ldflags, else the module version that
// "go install" records in the binary.
func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "(not set)"
}

func main() {
	logInfo(fmt.Sprintf("Starting MicroMITMProxy version %v", buildVersion()), "-main-")
	logInfo("Project page: 'https://github.com/webermania/MicroMITMProxy'", "-main-")

	portFlag := flag.String("port", "", "Port for the server to listen on. If not specified, a random available port within the range will be used.")
	insecureFlag := flag.Bool("insecure-upstream", false, "Do not verify the certificates of origin servers (test systems with self-signed certificates).")
	bodyLimitFlag := flag.Int64("log-body-limit", 1<<20, "Bytes of each body or WebSocket message that are written to the log. The traffic itself is never cut.")
	parentFlag := flag.Int("parent-pid", 0, "Process id of the program that started the proxy. The proxy ends when that process is gone.")
	flag.Parse()

	source := mathrand.NewSource(time.Now().UnixNano())
	seededRand = mathrand.New(source)

	proxy := &ProxyServer{
		certCache:        make(map[string]*leafEntry),
		insecureUpstream: *insecureFlag,
		bodyLimit:        *bodyLimitFlag,
	}
	if proxy.bodyLimit < 0 {
		proxy.bodyLimit = 0
	}

	var listener net.Listener
	var port int
	var err error
	if *portFlag != "" {
		port, err = strconv.Atoi(*portFlag)
		if err != nil || port < 1 || port > maxPortNumber {
			logError(fmt.Sprintf("Invalid port number '%s': must be an integer between 1 and %d", *portFlag, maxPortNumber), "-main-")
			exitWith(1)
		}
		listener, err = net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			logError(fmt.Sprintf("Server encountered an error: %v", err), "-main-")
			exitWith(1)
		}
	} else {
		listener, port, err = listenOnRandomPort(minPortNumber, maxPortNumber)
		if err != nil {
			logError(fmt.Sprintf("Failed to select an open port: %v", err), "-main-")
			exitWith(1)
		}
	}

	if err := proxy.loadCertificateAuthority(); err != nil {
		logError(fmt.Sprintf("Failed to load CA: %v", err), "-main-")
		exitWith(1)
	}
	if left := time.Until(proxy.caCertificate.NotAfter); left <= 0 {
		logError(fmt.Sprintf("The CA certificate expired on %s; clients will refuse the proxy", proxy.caCertificate.NotAfter.Format("2006-01-02")), "-main-")
	} else if left < 30*24*time.Hour {
		logInfo(fmt.Sprintf("The CA certificate expires on %s; clients will refuse the proxy after that", proxy.caCertificate.NotAfter.Format("2006-01-02")), "-main-")
	}
	if proxy.insecureUpstream {
		logInfo("Certificates of origin servers are not verified (-insecure-upstream)", "-main-")
	}
	if *parentFlag > 0 {
		go watchParent(*parentFlag)
	}

	// The proxy listens; only now is the port reported.
	logStatusUp(strconv.Itoa(port), "-main-")

	for {
		conn, err := listener.Accept()
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				time.Sleep(50 * time.Millisecond) // out of descriptors for a moment: keep serving the rest
				continue
			}
			logError(fmt.Sprintf("Server encountered an error: %v", err), "-main-")
			exitWith(1)
		}
		go proxy.handleConnection(conn)
	}
}
