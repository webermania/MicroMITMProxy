package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"time"
)

// startTimeout is how long a proxy may take from its start to its "up" line.
const startTimeout = 15 * time.Second

// proxy is the proxy under test, running as a child process.
type proxy struct {
	cmd     *exec.Cmd
	addr    string        // where it listens, taken from its "up" line
	exited  chan struct{} // closed once the process has ended and its output is read
	waitErr error         // how it ended; valid after exited is closed

	// What it has written to its standard output so far.
	logLines atomic.Int64
	logBytes atomic.Int64
}

// startProxy starts the proxy in dir, where it finds ca.crt and ca.key, and
// returns when it has announced its port. With cpus given, the proxy and
// everything it starts run on those processors only.
func startProxy(command string, args []string, dir string, env []string, cpus []int) (*proxy, error) {
	p := &proxy{exited: make(chan struct{})}
	p.cmd = exec.Command(command, args...)
	p.cmd.Dir = dir
	p.cmd.Env = env
	p.cmd.Stderr = os.Stderr
	ownProcessGroup(p.cmd)
	stdout, err := p.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := startOn(p.cmd, cpus); err != nil {
		return nil, err
	}
	up := make(chan int, 1)
	go func() {
		p.drain(stdout, up)
		p.waitErr = p.cmd.Wait()
		close(p.exited)
	}()
	select {
	case port := <-up:
		p.addr = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		return p, nil
	case <-p.exited:
		return nil, fmt.Errorf("it ended before it reported its port: %v", p.waitErr)
	case <-time.After(startTimeout):
		p.stop()
		return nil, fmt.Errorf("it did not report its port within %s", startTimeout)
	}
}

// drain reads the proxy's log to its end, as the parent program has to: the
// proxy writes a line per exchange, and a pipe nobody reads fills up. The
// lines are counted and dropped, except for the one that announces the port.
func (p *proxy) drain(out io.Reader, up chan<- int) {
	reader := bufio.NewReaderSize(out, 64<<10)
	announced, oversized := false, false
	for {
		line, err := reader.ReadSlice('\n')
		p.logBytes.Add(int64(len(line)))
		if errors.Is(err, bufio.ErrBufferFull) {
			// A line longer than the buffer, such as a logged body: it is
			// counted when its end arrives and never held in memory.
			oversized = true
			continue
		}
		if err != nil {
			return
		}
		p.logLines.Add(1)
		if !announced && !oversized {
			if port, ok := portAnnounced(line); ok {
				announced = true
				up <- port
			}
		}
		oversized = false
	}
}

// portAnnounced recognises the line {"type":"up",...,"body":"<port>"}.
func portAnnounced(line []byte) (int, bool) {
	var entry struct {
		Type string `json:"type"`
		Body string `json:"body"`
	}
	if json.Unmarshal(line, &entry) != nil || entry.Type != "up" {
		return 0, false
	}
	port, err := strconv.Atoi(entry.Body)
	return port, err == nil
}

// stop ends the proxy and whatever it started, and waits until it is gone.
func (p *proxy) stop() {
	killProcessGroup(p.cmd)
	select {
	case <-p.exited:
	case <-time.After(5 * time.Second):
	}
}

// settle waits until the proxy has written nothing to its log for a moment,
// or until patience runs out. A nil proxy is settled.
func (p *proxy) settle() {
	const quiet, patience = 200 * time.Millisecond, 5 * time.Second
	if p == nil {
		return
	}
	written := p.logBytes.Load()
	for waited := time.Duration(0); waited < patience; waited += quiet {
		time.Sleep(quiet)
		now := p.logBytes.Load()
		if now == written {
			return
		}
		written = now
	}
}

// ended reports whether the proxy has ended by itself, and how.
func (p *proxy) ended() (bool, error) {
	select {
	case <-p.exited:
		return true, p.waitErr
	default:
		return false, nil
	}
}

// cpuSeconds is the processor time the proxy has used since its start. A nil
// proxy, the direct baseline, has used none.
func (p *proxy) cpuSeconds() float64 {
	if p == nil {
		return 0
	}
	seconds, _ := treeUsage(p.cmd.Process.Pid)
	return seconds
}

// peakMemoryKiB is the highest resident memory since the proxy's start.
func (p *proxy) peakMemoryKiB() int64 {
	_, peak := treeUsage(p.cmd.Process.Pid)
	return peak
}
