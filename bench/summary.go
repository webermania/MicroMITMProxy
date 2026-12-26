package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// summaryRows are the figures that the summary and the progress lines show,
// in this order. The result files hold more.
var summaryRows = []struct{ measurement, figure, label string }{
	{"B1", "median_us", "B1 one request, median (µs)"},
	{"B1", "p90_us", "B1 one request, p90 (µs)"},
	{"B1", "p99_us", "B1 one request, p99 (µs)"},
	{"B1", "proxy_cpu_seconds_per_10k_requests", "B1 proxy CPU per 10,000 requests (s)"},
	{"B1", "proxy_peak_memory_mib", "B1 proxy peak memory (MiB)"},
	{"B2", "requests_per_second", "B2 under load, requests per second"},
	{"B2", "p99_us", "B2 under load, p99 (µs)"},
	{"B2", "proxy_cpu_seconds_per_10k_requests", "B2 proxy CPU per 10,000 requests (s)"},
	{"B2", "proxy_peak_memory_mib", "B2 proxy peak memory (MiB)"},
	{"B3-sequential", "connections_per_second", "B3 new connections in turn, per second"},
	{"B3-sequential", "median_us", "B3 new connection, median (µs)"},
	{"B3-parallel", "connections_per_second", "B3 new connections in parallel, per second"},
	{"B3-new-host", "median_us", "B3 first contact with a host, median (µs)"},
	{"B3-new-host", "max_us", "B3 first contact with a host, slowest (µs)"},
	{"B4-download", "mib_per_second", "B4 download, MiB per second"},
	{"B4-download", "proxy_peak_memory_mib", "B4 download, proxy peak memory (MiB)"},
	{"B4-upload", "mib_per_second", "B4 upload, MiB per second"},
	{"B4-upload", "proxy_peak_memory_mib", "B4 upload, proxy peak memory (MiB)"},
	{"B5", "messages_per_second", "B5 WebSocket echo, messages per second"},
	{"B5", "median_us", "B5 WebSocket echo, median (µs)"},
	{"B5", "p99_us", "B5 WebSocket echo, p99 (µs)"},
}

// The table has one derived line, placed after B1's median: what the proxy
// adds to a request, the subject's median minus the median without a proxy.
const (
	addedAfter = "median_us"
	addedLabel = "B1 one request, added by the proxy (µs)"
)

// outcome is one measurement of one run, with the file it came from.
type outcome struct {
	measurement
	file string
}

// results are the measurements of all runs: by subject, then by name.
type results struct {
	subjects   []string // in the order of the files
	baseline   string   // the subject measured without a proxy, if any
	runs       map[string]map[string][]outcome
	files      map[string][]string
	names      []measurement // every measurement once, as first seen, for its name and settings
	first      document
	loads      []float64 // 1-minute load average at the start of each run
	unreadable []string  // files without a result, worded for the reader
}

// summarize prints a Markdown summary of the given result files: for every
// subject and figure the median over its runs, with the lowest and highest.
func summarize(w io.Writer, files []string) error {
	r, err := load(files)
	if err != nil {
		return err
	}
	r.print(w)
	return nil
}

func load(files []string) (*results, error) {
	r := &results{runs: map[string]map[string][]outcome{}, files: map[string][]string{}}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		name := filepath.Base(file)
		var doc document
		if err := json.Unmarshal(data, &doc); err != nil {
			// A run that was killed leaves no document. The summary says so and goes on without it.
			r.unreadable = append(r.unreadable, fmt.Sprintf("- %s holds no result (%v)", name, err))
			continue
		}
		if len(r.subjects) == 0 {
			r.first = doc
		}
		if r.runs[doc.Subject] == nil {
			r.subjects = append(r.subjects, doc.Subject)
			r.runs[doc.Subject] = map[string][]outcome{}
		}
		if doc.Proxy == "none" {
			r.baseline = doc.Subject
		}
		if len(doc.Environment.LoadBefore) > 0 {
			r.loads = append(r.loads, doc.Environment.LoadBefore[0])
		}
		r.files[doc.Subject] = append(r.files[doc.Subject], name)
		for _, m := range doc.Measurements {
			if !slices.ContainsFunc(r.names, func(known measurement) bool { return known.Name == m.Name }) {
				r.names = append(r.names, m)
			}
			r.runs[doc.Subject][m.Name] = append(r.runs[doc.Subject][m.Name], outcome{m, name})
		}
	}
	if len(r.subjects) == 0 {
		return nil, fmt.Errorf("no result in any of the %d files", len(files))
	}
	return r, nil
}

func (r *results) print(w io.Writer) {
	env := r.first.Environment
	fmt.Fprintf(w, "# Benchmark summary\n\n")
	fmt.Fprintf(w, "First run started %s. %s on %s/%s, kernel %s, %s; %d processors for load and origin",
		r.first.Started.Format("2006-01-02 15:04 MST"), env.Go, env.OS, env.Arch, env.Kernel, env.CPUModel, env.CPUs)
	if cpus := r.proxyCPUs(); cpus != "" {
		fmt.Fprintf(w, ", processors %s for the proxy", cpus)
	}
	if len(r.loads) > 0 {
		fmt.Fprintf(w, "; 1-minute load average at the start of the runs %.2f to %.2f", slices.Min(r.loads), slices.Max(r.loads))
	}
	fmt.Fprintf(w, ".\n\nEach cell: median of the runs (lowest–highest).\n\n")

	fmt.Fprintf(w, "| Figure | %s |\n|---|%s\n", strings.Join(r.subjects, " | "), strings.Repeat("---:|", len(r.subjects)))
	cutShort := false
	for _, row := range summaryRows {
		cells := make([]string, len(r.subjects))
		for i, subject := range r.subjects {
			var cut bool
			cells[i], cut = cell(r.runs[subject][row.measurement], row.figure)
			cutShort = cutShort || cut
		}
		fmt.Fprintf(w, "| %s | %s |\n", row.label, strings.Join(cells, " | "))
		if row.measurement == "B1" && row.figure == addedAfter && r.baseline != "" {
			fmt.Fprintf(w, "| %s | %s |\n", addedLabel, strings.Join(r.added(), " | "))
		}
	}
	if cutShort {
		fmt.Fprintf(w, "\n\\* The time limit ended at least one run before the planned count was reached; the result files hold the counts.\n")
	}

	fmt.Fprintf(w, "\n## Settings\n\n")
	for _, m := range r.names {
		settings := slices.Sorted(maps.Keys(m.Parameters))
		for i, key := range settings {
			settings[i] = fmt.Sprintf("%s %v", strings.ReplaceAll(key, "_", " "), m.Parameters[key])
		}
		fmt.Fprintf(w, "- %s, %s: %s\n", m.Name, m.What, strings.Join(settings, ", "))
	}

	fmt.Fprintf(w, "\n## Runs\n\n")
	for _, subject := range r.subjects {
		fmt.Fprintf(w, "- %s: %s\n", subject, strings.Join(r.files[subject], ", "))
	}

	var failures []string
	for _, subject := range r.subjects {
		for _, known := range r.names {
			for _, m := range r.runs[subject][known.Name] {
				if !m.Completed {
					failures = append(failures, fmt.Sprintf("- %s, %s (%s): %s", subject, m.Name, m.file, m.Reason))
				}
			}
		}
	}
	if failures = append(failures, r.unreadable...); len(failures) > 0 {
		fmt.Fprintf(w, "\n## Not completed\n\n%s\n", strings.Join(failures, "\n"))
	}
}

// proxyCPUs returns the processors the first proxy that ran was allowed to use.
func (r *results) proxyCPUs() string {
	for _, subject := range r.subjects {
		for _, runs := range r.runs[subject] {
			for _, m := range runs {
				if m.ProxyCPUs != "" {
					return m.ProxyCPUs
				}
			}
		}
	}
	return ""
}

// added returns the cells of the derived row.
func (r *results) added() []string {
	base := values(r.runs[r.baseline]["B1"], addedAfter)
	cells := make([]string, len(r.subjects))
	for i, subject := range r.subjects {
		own := values(r.runs[subject]["B1"], addedAfter)
		switch {
		case subject == r.baseline:
			cells[i] = "–"
		case len(base) == 0 || len(own) == 0:
			cells[i] = "no figure"
		default:
			cells[i] = formatFigure(median(own) - median(base))
		}
	}
	return cells
}

// values collects one figure from the runs that completed.
func values(runs []outcome, figure string) []float64 {
	var found []float64
	for _, m := range runs {
		if value, ok := m.Figures[figure]; ok && m.Completed {
			found = append(found, value)
		}
	}
	return found
}

// cell words one figure of one subject, and tells whether a run behind it
// was ended by the time limit.
func cell(runs []outcome, figure string) (text string, cutShort bool) {
	completed := 0
	for _, m := range runs {
		if m.Completed {
			completed++
			cutShort = cutShort || m.Figures["stopped_at_time_limit"] == 1
		}
	}
	found := values(runs, figure)
	switch {
	case len(runs) == 0:
		return "not run", false
	case completed == 0:
		return "did not complete", false
	case len(found) == 0:
		return "–", false // the figure does not exist for this subject, such as proxy memory without a proxy
	}
	text = formatFigure(median(found))
	if len(found) > 1 {
		text += fmt.Sprintf(" (%s–%s)", formatFigure(slices.Min(found)), formatFigure(slices.Max(found)))
	}
	if completed < len(runs) {
		text += fmt.Sprintf(", %d of %d runs", completed, len(runs))
	}
	if cutShort {
		text += " \\*"
	}
	return text, cutShort
}

func median(values []float64) float64 {
	sorted := slices.Sorted(slices.Values(values))
	middle := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[middle]
	}
	return (sorted[middle-1] + sorted[middle]) / 2
}

// formatFigure prints a number with about three significant digits.
func formatFigure(value float64) string {
	decimals := 3
	switch magnitude := math.Abs(value); {
	case magnitude >= 100:
		decimals = 0
	case magnitude >= 10:
		decimals = 1
	case magnitude >= 1:
		decimals = 2
	}
	return strconv.FormatFloat(value, 'f', decimals, 64)
}
