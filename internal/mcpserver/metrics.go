package mcpserver

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Amirhosseing/agentsec/internal/version"
)

// durationBuckets are the histogram upper bounds (seconds) for tool calls.
var durationBuckets = []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120}

type toolMetrics struct {
	ok      int64
	err     int64
	sum     float64
	buckets []int64 // per-bucket cumulative count; len == len(durationBuckets)
}

type metricsState struct {
	mu          sync.Mutex
	tools       map[string]*toolMetrics
	rateLimited int64
}

func (s *Server) initMetrics() {
	if s.metrics == nil {
		s.metrics = &metricsState{tools: map[string]*toolMetrics{}}
	}
}

func (s *Server) recordToolCall(tool string, isError bool, dur time.Duration) {
	if s.metrics == nil {
		return
	}
	secs := dur.Seconds()
	m := s.metrics
	m.mu.Lock()
	defer m.mu.Unlock()
	tm := m.tools[tool]
	if tm == nil {
		tm = &toolMetrics{buckets: make([]int64, len(durationBuckets))}
		m.tools[tool] = tm
	}
	if isError {
		tm.err++
	} else {
		tm.ok++
	}
	tm.sum += secs
	for i, ub := range durationBuckets {
		if secs <= ub {
			tm.buckets[i]++
		}
	}
}

func (s *Server) recordRateLimited() {
	if s.metrics == nil {
		return
	}
	s.metrics.mu.Lock()
	s.metrics.rateLimited++
	s.metrics.mu.Unlock()
}

// MetricsText renders Prometheus text exposition format metrics for tool
// calls (counts and duration histograms by tool) and rate limiting.
func (s *Server) MetricsText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP agentsec_build_info Build information.\n# TYPE agentsec_build_info gauge\nagentsec_build_info{version=%q} 1\n", version.Version)
	if s.metrics == nil {
		s.initializeMetricsOnce()
	}
	m := s.metrics
	m.mu.Lock()
	names := make([]string, 0, len(m.tools))
	for n := range m.tools {
		names = append(names, n)
	}
	sort.Strings(names)
	type snap struct {
		name    string
		ok, err int64
		sum     float64
		buckets []int64
	}
	snaps := make([]snap, 0, len(names))
	for _, n := range names {
		tm := m.tools[n]
		snaps = append(snaps, snap{n, tm.ok, tm.err, tm.sum, append([]int64(nil), tm.buckets...)})
	}
	rateLimited := m.rateLimited
	m.mu.Unlock()

	b.WriteString("# HELP agentsec_tool_calls_total Tool calls by tool and result (ok or error).\n# TYPE agentsec_tool_calls_total counter\n")
	for _, sn := range snaps {
		fmt.Fprintf(&b, "agentsec_tool_calls_total{tool=%q,status=\"ok\"} %d\n", sn.name, sn.ok)
		fmt.Fprintf(&b, "agentsec_tool_calls_total{tool=%q,status=\"error\"} %d\n", sn.name, sn.err)
	}
	b.WriteString("# HELP agentsec_tool_duration_seconds Tool call duration in seconds.\n# TYPE agentsec_tool_duration_seconds histogram\n")
	for _, sn := range snaps {
		for i, ub := range durationBuckets {
			fmt.Fprintf(&b, "agentsec_tool_duration_seconds_bucket{tool=%q,le=%q} %d\n", sn.name, promFloat(ub), sn.buckets[i])
		}
		fmt.Fprintf(&b, "agentsec_tool_duration_seconds_bucket{tool=%q,le=\"+Inf\"} %d\n", sn.name, sn.ok+sn.err)
		fmt.Fprintf(&b, "agentsec_tool_duration_seconds_sum{tool=%q} %s\n", sn.name, promFloat(sn.sum))
		fmt.Fprintf(&b, "agentsec_tool_duration_seconds_count{tool=%q} %d\n", sn.name, sn.ok+sn.err)
	}
	b.WriteString("# HELP agentsec_rate_limited_total Requests rejected by the rate limit.\n# TYPE agentsec_rate_limited_total counter\n")
	fmt.Fprintf(&b, "agentsec_rate_limited_total %d\n", rateLimited)
	return b.String()
}

// initializeMetricsOnce lazily creates the metrics state for servers built as
// struct literals in tests.
func (s *Server) initializeMetricsOnce() {
	if s.metrics == nil {
		s.initMetrics()
	}
}

func promFloat(v float64) string {
	s := fmt.Sprintf("%g", v)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	return s
}
