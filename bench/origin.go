package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// newHostNames returns the host names for the first-contact measurement.
// Names under .localhost are reserved for loopback (RFC 6761).
func newHostNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("h%03d.bench.localhost", i+1)
	}
	return names
}

// block is the content of every body and message: printable, so that a proxy
// which logs bodies logs them as text.
var block = []byte(strings.Repeat("0123456789abcdef", 4096))

// filler is an endless request body made of block.
type filler struct{}

func (filler) Read(p []byte) (int, error) { return copy(p, block), nil }

// authority is a certificate authority that lives as long as the run. No key
// material is read from or left on disk, apart from the pair the proxy loads.
type authority struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

func newAuthority(commonName string) (*authority, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serialNumber(),
		Subject:               pkix.Name{Organization: []string{"MicroMITMProxy bench"}, CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &authority{cert: cert, key: key}, nil
}

func serialNumber() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		panic(err) // the system's random source failed; nothing sensible is left to do
	}
	return n
}

func (a *authority) certPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw})
}

func (a *authority) keyPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(a.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func (a *authority) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(a.cert)
	return pool
}

// serverCertificate issues a certificate for the origin's key.
func (a *authority) serverCertificate(key *rsa.PrivateKey, dnsNames []string, ips []net.IP) (*tls.Certificate, error) {
	template := &x509.Certificate{
		SerialNumber: serialNumber(),
		Subject:      pkix.Name{CommonName: "bench origin"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// origin is the server at the far end: HTTPS, HTTP/1.1 only, on loopback.
type origin struct {
	port      string
	listeners []net.Listener
}

// startOrigin starts the origin with a certificate from ca for "localhost"
// and the loopback addresses, and one more for each of the given host names.
// Hosts on the internet do not share a certificate, and a proxy that derives
// its own certificate from the origin's must not be able to reuse one here.
func startOrigin(ca *authority, hosts []string) (*origin, error) {
	// RSA 2048, as most public servers still present.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	local, err := ca.serverCertificate(key, []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback})
	if err != nil {
		return nil, err
	}
	byName := map[string]*tls.Certificate{}
	for _, host := range hosts {
		if byName[host], err = ca.serverCertificate(key, []string{host}, nil); err != nil {
			return nil, err
		}
	}
	config := &tls.Config{
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if cert, ok := byName[hello.ServerName]; ok {
				return cert, nil
			}
			return local, nil
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/bytes", serveBytes)
	mux.HandleFunc("/sink", serveSink)
	mux.HandleFunc("/ws", serveEcho)
	server := &http.Server{
		Handler: mux,
		// An empty map keeps HTTP/2 off: every subject is measured on HTTP/1.1,
		// the protocol the proxy speaks.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	first, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	o := &origin{listeners: []net.Listener{first}}
	_, o.port, _ = net.SplitHostPort(first.Addr().String())
	// "localhost" names both loopback addresses. With the origin on both, no
	// dialler pays for a refused first attempt; without IPv6 there is none to pay for.
	if second, err := net.Listen("tcp6", net.JoinHostPort("::1", o.port)); err == nil {
		o.listeners = append(o.listeners, second)
	}
	for _, l := range o.listeners {
		go server.Serve(tls.NewListener(l, config))
	}
	return o, nil
}

func (o *origin) close() {
	for _, l := range o.listeners {
		l.Close()
	}
}

func (o *origin) hostPort(host string) string { return net.JoinHostPort(host, o.port) }

func (o *origin) url(host, path string) string { return "https://" + o.hostPort(host) + path }

// serveBytes answers GET /bytes?n=N with N bytes.
func serveBytes(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
	if err != nil || n < 0 {
		http.Error(w, "n must be a number of bytes", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	for n > 0 {
		chunk := block[:min(n, int64(len(block)))]
		if _, err := w.Write(chunk); err != nil {
			return
		}
		n -= int64(len(chunk))
	}
}

// serveSink takes a request body of any size and answers with its length.
func serveSink(w http.ResponseWriter, r *http.Request) {
	n, err := io.Copy(io.Discard, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	fmt.Fprint(w, n)
}
