//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// What Linux reports about processes and the machine, read from /proc, and
// the two things the program asks of the kernel: a process group for the
// proxy, and the processors it may run on.

// userHZ is the unit of the processor times in /proc/<pid>/stat. It is 100 on
// every architecture Go runs on, whatever the kernel's own tick rate is.
const userHZ = 100

// helpers are the programs an adapter script runs beside a proxy that stands
// in for ours: shells and their small tools. They are not part of the proxy
// and are left out of its figures.
var helpers = map[string]bool{"bash": true, "sh": true, "dash": true, "sleep": true, "cut": true, "pgrep": true}

// isHelper goes by the program a process runs, not by its name: a shell that
// a script has forked carries the script's name.
func isHelper(pid int) bool {
	program, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	return err == nil && helpers[filepath.Base(program)]
}

// stat returns the fields of /proc/<pid>/stat that follow the process name.
// The name may contain spaces and brackets, so the split is at the last
// bracket. fields[0] is the state, fields[1] the parent, fields[11] and
// fields[12] the user and system time.
func stat(pid int) (fields []string, ok bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return nil, false
	}
	text := string(data)
	fields = strings.Fields(text[strings.LastIndexByte(text, ')')+1:])
	return fields, len(fields) > 12
}

// processTree returns root and its descendants, without helpers and what
// they start. Our proxy is one process; another one may be several, a loader
// and the program.
func processTree(root int) []int {
	children := map[int][]int{}
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if fields, ok := stat(pid); ok {
			parent, _ := strconv.Atoi(fields[1])
			children[parent] = append(children[parent], pid)
		}
	}
	tree := []int{root}
	for i := 0; i < len(tree); i++ {
		for _, child := range children[tree[i]] {
			if !isHelper(child) {
				tree = append(tree, child)
			}
		}
	}
	return tree
}

// treeUsage adds up, over the process tree, the processor time used so far
// (user and system) and the highest resident memory each process has had.
func treeUsage(root int) (cpuSeconds float64, peakKiB int64) {
	for _, pid := range processTree(root) {
		cpuSeconds += processCPUSeconds(pid)
		peak, _ := strconv.ParseInt(statusField(pid, "VmHWM:"), 10, 64)
		peakKiB += peak
	}
	return cpuSeconds, peakKiB
}

// processCPUSeconds is the user and system time one process has used so far.
func processCPUSeconds(pid int) float64 {
	fields, ok := stat(pid)
	if !ok {
		return 0
	}
	user, _ := strconv.ParseFloat(fields[11], 64)
	system, _ := strconv.ParseFloat(fields[12], 64)
	return (user + system) / userHZ
}

// ownCPUSeconds is the processor time of this program, origin and load together.
func ownCPUSeconds() float64 { return processCPUSeconds(os.Getpid()) }

// statusField returns the first word behind a label in /proc/<pid>/status.
func statusField(pid int, label string) string {
	data, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for _, line := range strings.Split(string(data), "\n") {
		if rest, found := strings.CutPrefix(line, label); found {
			if words := strings.Fields(rest); len(words) > 0 {
				return words[0]
			}
		}
	}
	return ""
}

// cpusAllowed is the list of processors a process may run on, as the kernel states it.
func cpusAllowed(pid int) string { return statusField(pid, "Cpus_allowed_list:") }

func kernelRelease() string {
	data, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return strings.TrimSpace(string(data))
}

func cpuModel() string {
	data, _ := os.ReadFile("/proc/cpuinfo")
	for _, line := range strings.Split(string(data), "\n") {
		if name, value, found := strings.Cut(line, ":"); found && strings.TrimSpace(name) == "model name" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// loadAverage returns the load averages over 1, 5 and 15 minutes.
func loadAverage() []float64 {
	data, _ := os.ReadFile("/proc/loadavg")
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return nil
	}
	averages := make([]float64, 3)
	for i := range averages {
		averages[i], _ = strconv.ParseFloat(fields[i], 64)
	}
	return averages
}

// ownProcessGroup lets the proxy lead a process group, so that it can be
// ended together with everything it starts.
func ownProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killProcessGroup(cmd *exec.Cmd) {
	syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

// cpuSet is the kernel's bit mask of processors, one bit each.
type cpuSet [1024 / wordBits]uintptr

const wordBits = 8 * unsafe.Sizeof(uintptr(0))

func schedAffinity(call uintptr, set *cpuSet) error {
	// Thread 0 is the calling thread.
	if _, _, errno := syscall.RawSyscall(call, 0, unsafe.Sizeof(*set), uintptr(unsafe.Pointer(set))); errno != 0 {
		return errno
	}
	return nil
}

// startOn starts cmd so that it runs on the given processors only. A new
// process inherits the processors of the thread that creates it, and so do
// all its threads and children. So this thread moves there for the moment of
// the start and returns afterwards; setting them on the running child would
// miss the threads it has already started.
func startOn(cmd *exec.Cmd, cpus []int) error {
	if len(cpus) == 0 {
		return cmd.Start()
	}
	var target, previous cpuSet
	for _, cpu := range cpus {
		if cpu < 0 || cpu >= len(target)*int(wordBits) {
			return fmt.Errorf("processor %d is out of range", cpu)
		}
		target[cpu/int(wordBits)] |= 1 << (uint(cpu) % uint(wordBits))
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := schedAffinity(syscall.SYS_SCHED_GETAFFINITY, &previous); err != nil {
		return fmt.Errorf("reading the processors of this thread: %w", err)
	}
	if err := schedAffinity(syscall.SYS_SCHED_SETAFFINITY, &target); err != nil {
		return fmt.Errorf("moving to processors %v: %w", cpus, err)
	}
	startErr := cmd.Start()
	if err := schedAffinity(syscall.SYS_SCHED_SETAFFINITY, &previous); err != nil {
		// A thread that cannot return must not go back to the pool with the proxy's processors.
		panic(fmt.Sprintf("restoring the processors of this thread: %v", err))
	}
	return startErr
}
