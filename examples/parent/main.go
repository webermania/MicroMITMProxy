// Example of a program that starts MicroMITMProxy as a child process and reads
// what passes through it.
//
// It starts a local HTTPS server to have something to talk to, starts the proxy
// in a new folder (where the proxy creates its certificate authority), sends
// one request through the proxy and prints the log entries it receives.
//
//	go build -o MicroMITMProxy .
//	go run ./examples/parent ./MicroMITMProxy
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

// entry holds the fields of a log line this example uses.
type entry struct {
	Type       string `json:"type"`
	CorrID     string `json:"corrID"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	StatusCode int    `json:"statusCode"`
	Body       string `json:"body"`
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: parent <path to the MicroMITMProxy binary>")
	}
	binary, err := filepath.Abs(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}

	// Something to talk to: an HTTPS server on this machine.
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":42,"status":"open"}`)
	}))
	defer origin.Close()

	// The proxy works in a folder of its own and creates ca.crt and ca.key there.
	dir, err := os.MkdirTemp("", "proxy-example-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	// -parent-pid: the proxy ends when this program is gone, however it ended.
	// -insecure-upstream: the test server above has a self-signed certificate.
	// Leave that flag out for real servers; the proxy then verifies them.
	proxy := exec.Command(binary, "-parent-pid", strconv.Itoa(os.Getpid()), "-insecure-upstream")
	proxy.Dir = dir
	out, err := proxy.StdoutPipe()
	if err != nil {
		log.Fatal(err)
	}
	if err := proxy.Start(); err != nil {
		log.Fatal(err)
	}
	defer proxy.Process.Kill()

	clientDone := make(chan struct{})
	lines := bufio.NewScanner(out)
	lines.Buffer(make([]byte, 0, 64<<10), 8<<20) // one line holds a whole logged body

	for lines.Scan() {
		var e entry
		if json.Unmarshal(lines.Bytes(), &e) != nil {
			continue
		}
		switch e.Type {
		case "up":
			// The proxy listens. From here on a client can use it.
			fmt.Println("proxy listens on 127.0.0.1:" + e.Body)
			go func() {
				defer close(clientDone)
				request("http://127.0.0.1:"+e.Body, filepath.Join(dir, "ca.crt"), origin.URL+"/orders/42")
			}()
		case "http_request":
			fmt.Println(e.CorrID, "->", e.Method, e.URL)
		case "http_response":
			fmt.Println(e.CorrID, "<-", e.StatusCode, e.Body)
			<-clientDone
			return
		case "error":
			fmt.Println("proxy reports:", e.Body)
		}
	}
}

// request is the client under test: it uses the proxy and trusts the proxy's
// certificate authority, and nothing else.
func request(proxyAddress, authorityFile, target string) {
	authority, err := os.ReadFile(authorityFile)
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(authority)
	proxyURL, _ := url.Parse(proxyAddress)

	client := &http.Client{Transport: &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: roots},
	}}
	response, err := client.Get(target)
	if err != nil {
		log.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	fmt.Println("client received:", response.Status, string(body))
}
