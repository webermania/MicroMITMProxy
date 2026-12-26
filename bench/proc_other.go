//go:build !linux

package main

import (
	"errors"
	"os/exec"
)

// Outside Linux the measurements run, but there is no /proc to read the
// proxy's processor time and memory from, and no pinning to processors.

func treeUsage(root int) (cpuSeconds float64, peakKiB int64) { return 0, 0 }

func ownCPUSeconds() float64 { return 0 }

func cpusAllowed(pid int) string { return "" }

func kernelRelease() string { return "" }

func cpuModel() string { return "" }

func loadAverage() []float64 { return nil }

func ownProcessGroup(cmd *exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) { cmd.Process.Kill() }

func startOn(cmd *exec.Cmd, cpus []int) error {
	if len(cpus) > 0 {
		return errors.New("-proxy-cpus needs Linux")
	}
	return cmd.Start()
}
