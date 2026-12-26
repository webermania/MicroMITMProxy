// Command bench measures what a TLS-opening proxy costs: time per request,
// throughput, new connections, large transfers and WebSocket messages, and
// the processor time and memory the proxy needs for them.
//
// It brings its own origin server and certificate authorities, starts the
// proxy as a child process the way a parent program does, reads and drops its
// log, and sends the same traffic either through the proxy or, with
// -proxy none, straight to the origin. One run prints one JSON document on
// standard output; progress goes to standard error.
//
//	bench -proxy ./MicroMITMProxy > ours.json
//	bench -proxy none > none.json
//	bench -summary none.json ours.json
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type options struct {
	proxy     string // the proxy as named on the command line, or "none"
	proxyPath string // where it is, independent of the working directory
	proxyArgs []string
	proxyCPUs []int
	subject   string
	selected  map[string]bool // measurements to run, by their B number

	warmup, requests       int           // B1
	connections            int           // B2
	duration               time.Duration // B2
	newConnections         int           // B3
	parallel, newHosts     int           // B3
	transferMiB            int           // B4
	messages, messageBytes int           // B5

	timeLimit time.Duration // a counted measurement stops here and reports what it has
	timeout   time.Duration // a measurement not finished by then counts as not completed
	stall     time.Duration // a single exchange without an answer for this long is an error
}

// document is the result of one run.
type document struct {
	Subject      string        `json:"subject"`
	Proxy        string        `json:"proxy"`
	Started      time.Time     `json:"started"`
	Environment  environment   `json:"environment"`
	Measurements []measurement `json:"measurements"`
}

type environment struct {
	Go         string    `json:"go"`
	OS         string    `json:"os"`
	Arch       string    `json:"arch"`
	Kernel     string    `json:"kernel,omitempty"`
	CPUModel   string    `json:"cpu_model,omitempty"`
	CPUs       int       `json:"cpus_available"`
	LoadBefore []float64 `json:"load_average_before,omitempty"`
	LoadAfter  []float64 `json:"load_average_after,omitempty"`
}

type measurement struct {
	Name       string         `json:"name"`
	What       string         `json:"what"`
	Parameters map[string]any `json:"parameters"`
	Completed  bool           `json:"completed"`
	Reason     string         `json:"reason,omitempty"` // why not, if not completed
	ProxyCPUs  string         `json:"proxy_cpus,omitempty"`
	Figures    figures        `json:"figures,omitempty"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}

func run() error {
	o, summary, err := parseFlags()
	if err != nil {
		return err
	}
	if summary {
		if flag.NArg() == 0 {
			return errors.New("-summary needs result files as arguments")
		}
		return summarize(os.Stdout, flag.Args())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	originCA, err := newAuthority("bench origin CA")
	if err != nil {
		return err
	}
	proxyCA, err := newAuthority("bench proxy CA")
	if err != nil {
		return err
	}
	origin, err := startOrigin(originCA, newHostNames(o.newHosts))
	if err != nil {
		return err
	}
	defer origin.close()

	work, err := os.MkdirTemp("", "bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	proxyDir, proxyEnv, err := prepareProxy(work, proxyCA, originCA)
	if err != nil {
		return err
	}

	doc := document{
		Subject: o.subject,
		Proxy:   o.proxy,
		Started: time.Now().UTC().Truncate(time.Second),
		Environment: environment{
			Go:         runtime.Version(),
			OS:         runtime.GOOS,
			Arch:       runtime.GOARCH,
			Kernel:     kernelRelease(),
			CPUModel:   cpuModel(),
			CPUs:       runtime.NumCPU(),
			LoadBefore: loadAverage(),
		},
	}
	for _, st := range steps(o) {
		number, _, _ := strings.Cut(st.name, "-")
		if !o.selected[number] || ctx.Err() != nil {
			continue
		}
		s := &stand{o: o, origin: origin, route: &route{roots: originCA.pool()}}
		if o.proxy != "none" {
			s.route.roots = proxyCA.pool()
		}
		m := s.measure(ctx, st, proxyDir, proxyEnv)
		report(m)
		doc.Measurements = append(doc.Measurements, m)
	}
	doc.Environment.LoadAfter = loadAverage()

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(doc); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return errors.New("interrupted; the result holds what was finished until then")
	}
	return nil
}

// prepareProxy writes what the proxy finds at its start, ca.crt and ca.key in
// its working directory, and returns that directory and the proxy's
// environment. The environment is closed: the only origin authority the proxy
// can trust is the one of this run.
func prepareProxy(work string, proxyCA, originCA *authority) (dir string, env []string, err error) {
	dir = filepath.Join(work, "ca")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", nil, err
	}
	key, err := proxyCA.keyPEM()
	if err != nil {
		return "", nil, err
	}
	bundle := filepath.Join(work, "origin-ca.pem")
	for name, content := range map[string][]byte{
		filepath.Join(dir, "ca.crt"): proxyCA.certPEM(),
		filepath.Join(dir, "ca.key"): key,
		bundle:                       originCA.certPEM(),
	} {
		if err := os.WriteFile(name, content, 0o600); err != nil {
			return "", nil, err
		}
	}
	return dir, []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + work,
		"SSL_CERT_FILE=" + bundle,
		"SSL_CERT_DIR=" + filepath.Join(work, "no-such-directory"),
	}, nil
}

// measure runs one step against a freshly started proxy and returns its result.
func (s *stand) measure(ctx context.Context, st step, proxyDir string, proxyEnv []string) measurement {
	m := measurement{Name: st.name, What: st.what, Parameters: st.parameters}
	if s.o.proxy != "none" {
		p, err := startProxy(s.o.proxyPath, s.o.proxyArgs, proxyDir, proxyEnv, s.o.proxyCPUs)
		if err != nil {
			m.Reason = "the proxy did not start: " + err.Error()
			return m
		}
		defer p.stop()
		s.proxy, s.route.proxyAddr = p, p.addr
		m.ProxyCPUs = cpusAllowed(p.cmd.Process.Pid)
	}

	ctx, cancel := context.WithTimeout(ctx, s.o.timeout)
	defer cancel()
	f, err := st.run(s, ctx)
	if err != nil {
		m.Reason = s.reason(ctx, err)
		return m
	}
	f["seconds"] = s.window.Seconds()
	f["load_cpu_seconds"] = s.ownCPU
	if s.proxy != nil {
		f["proxy_cpu_seconds"] = s.proxyCPU
		f["proxy_peak_memory_mib"] = float64(s.proxy.peakMemoryKiB()) / 1024
		f["proxy_log_lines"] = float64(s.proxy.logLines.Load())
		f["proxy_log_mib"] = float64(s.proxy.logBytes.Load()) / (1 << 20)
	}
	m.Completed, m.Figures = true, f
	return m
}

// reason words why a measurement did not complete.
func (s *stand) reason(ctx context.Context, err error) string {
	text := err.Error()
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		text = fmt.Sprintf("not finished within %s: %s", s.o.timeout, text)
	case ctx.Err() != nil:
		text = "the run was interrupted: " + text
	}
	if s.proxy != nil {
		if gone, how := s.proxy.ended(); gone {
			text += fmt.Sprintf("; the proxy has ended (%v)", how)
		}
	}
	return text
}

// report prints one line of progress per measurement.
func report(m measurement) {
	if !m.Completed {
		fmt.Fprintf(os.Stderr, "%-14s did not complete: %s\n", m.Name, m.Reason)
		return
	}
	var line strings.Builder
	for _, row := range summaryRows {
		if value, ok := m.Figures[row.figure]; ok && row.measurement == m.Name {
			fmt.Fprintf(&line, "  %s %s", row.figure, formatFigure(value))
		}
	}
	fmt.Fprintf(os.Stderr, "%-14s%s  (%.1f s)\n", m.Name, line.String(), m.Figures["seconds"])
}

func parseFlags() (o options, summary bool, err error) {
	var run, proxyArgs, proxyCPUs string
	flag.StringVar(&o.proxy, "proxy", "", "path of the proxy to measure, or \"none\" for the direct baseline")
	flag.StringVar(&proxyArgs, "proxy-args", "", "arguments for the proxy, separated by spaces")
	flag.StringVar(&proxyCPUs, "proxy-cpus", "", "processors the proxy may run on, for example 2,3 or 2-3 (Linux)")
	flag.StringVar(&o.subject, "subject", "", "name of the subject in the result (default: the proxy's file name)")
	flag.StringVar(&run, "run", "B1,B2,B3,B4,B5", "measurements to run")
	flag.IntVar(&o.warmup, "warmup", 2000, "B1: requests before the measured ones")
	flag.IntVar(&o.requests, "requests", 20000, "B1: measured requests")
	flag.IntVar(&o.connections, "connections", 50, "B2: connections at once")
	flag.DurationVar(&o.duration, "duration", 10*time.Second, "B2: how long")
	flag.IntVar(&o.newConnections, "new-connections", 1000, "B3: new connections, in turn and again in parallel")
	flag.IntVar(&o.parallel, "parallel", 20, "B3: connections being opened at once")
	flag.IntVar(&o.newHosts, "new-hosts", 20, "B3: host names the proxy sees for the first time")
	flag.IntVar(&o.transferMiB, "transfer-mib", 256, "B4: size of the download and of the upload")
	flag.IntVar(&o.messages, "messages", 100000, "B5: measured WebSocket messages")
	flag.IntVar(&o.messageBytes, "message-bytes", 200, "B5: size of a message")
	flag.DurationVar(&o.timeLimit, "time-limit", 30*time.Second, "a counted measurement stops after this time and reports what it has")
	flag.DurationVar(&o.timeout, "timeout", 2*time.Minute, "a measurement that takes longer is recorded as not completed")
	flag.DurationVar(&o.stall, "stall", 10*time.Second, "a single request or message without an answer for this long is an error")
	flag.BoolVar(&summary, "summary", false, "print a Markdown table over the result files given as arguments")
	flag.Parse()
	if summary {
		return o, true, nil
	}

	if o.proxy == "" {
		return o, false, errors.New("-proxy is required: a path, or \"none\"")
	}
	if o.subject == "" {
		o.subject = filepath.Base(o.proxy)
	}
	if o.proxy != "none" {
		// The proxy is started in another directory, so its path must not depend on this one.
		found, err := exec.LookPath(o.proxy)
		if err != nil {
			return o, false, err
		}
		if o.proxyPath, err = filepath.Abs(found); err != nil {
			return o, false, err
		}
	}
	o.proxyArgs = strings.Fields(proxyArgs)
	if o.proxyCPUs, err = parseCPUs(proxyCPUs); err != nil {
		return o, false, fmt.Errorf("-proxy-cpus: %w", err)
	}
	o.selected = map[string]bool{}
	for _, name := range strings.Split(run, ",") {
		o.selected[strings.ToUpper(strings.TrimSpace(name))] = true
	}
	for name, value := range map[string]int{
		"-requests": o.requests, "-connections": o.connections, "-new-connections": o.newConnections,
		"-parallel": o.parallel, "-new-hosts": o.newHosts, "-transfer-mib": o.transferMiB,
		"-messages": o.messages, "-message-bytes": o.messageBytes,
	} {
		if value < 1 {
			return o, false, fmt.Errorf("%s must be at least 1", name)
		}
	}
	if o.messageBytes > len(block) {
		return o, false, fmt.Errorf("-message-bytes must be at most %d", len(block))
	}
	if o.warmup < 0 || o.duration <= 0 || o.timeLimit <= 0 || o.timeout <= 0 || o.stall <= 0 {
		return o, false, errors.New("-warmup must not be negative, and the times must be positive")
	}
	return o, false, nil
}

// parseCPUs reads a list such as "2,3" or "2-5,8".
func parseCPUs(list string) ([]int, error) {
	var cpus []int
	for _, part := range strings.Split(list, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		first, last, isRange := strings.Cut(part, "-")
		from, err := strconv.Atoi(first)
		if err != nil {
			return nil, err
		}
		to := from
		if isRange {
			if to, err = strconv.Atoi(last); err != nil {
				return nil, err
			}
		}
		for cpu := from; cpu <= to; cpu++ {
			cpus = append(cpus, cpu)
		}
	}
	return cpus, nil
}
