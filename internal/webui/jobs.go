package webui

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Amirhosseing/agentsec/internal/mcpserver"
)

const (
	maxJobs       = 32
	maxJobLines   = 2000
	maxJobEventID = 64
)

// job is one asynchronous tool execution whose progress lines and final result
// are streamed to SSE subscribers. Jobs live only in memory.
type job struct {
	mu         sync.Mutex
	id         string
	tool       string
	lines      []string
	result     *mcpserver.CallResult
	finished   bool
	cancel     context.CancelFunc
	notify     chan struct{}
	startedAt  time.Time
	finishedAt time.Time
}

func (j *job) appendLine(line string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.finished || len(j.lines) >= maxJobLines {
		return
	}
	j.lines = append(j.lines, line)
	j.broadcastLocked()
}

func (j *job) finish(res mcpserver.CallResult) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.finished {
		return
	}
	j.result = &res
	j.finished = true
	j.finishedAt = time.Now()
	j.broadcastLocked()
}

func (j *job) broadcastLocked() {
	close(j.notify)
	j.notify = make(chan struct{})
}

// jobInfo is the public summary of a job.
type jobInfo struct {
	ID         string `json:"id"`
	Tool       string `json:"tool"`
	Status     string `json:"status"` // running | done
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at,omitempty"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	IsError    bool   `json:"is_error,omitempty"`
	Lines      int    `json:"lines"`
}

// jobSnapshot is a job plus its stored output and result.
type jobSnapshot struct {
	jobInfo
	Progress []string              `json:"progress"`
	Result   *mcpserver.CallResult `json:"result,omitempty"`
}

func resultExitCode(res *mcpserver.CallResult) int {
	if res == nil {
		return 0
	}
	if sc, ok := res.StructuredContent.(map[string]any); ok {
		switch v := sc["exit_code"].(type) {
		case int:
			return v
		case int64:
			return int(v)
		case float64:
			return int(v)
		}
	}
	if res.IsError {
		return 1
	}
	return 0
}

func (j *job) infoLocked() jobInfo {
	info := jobInfo{
		ID:        j.id,
		Tool:      j.tool,
		Status:    "running",
		StartedAt: j.startedAt.UTC().Format(time.RFC3339Nano),
		Lines:     len(j.lines),
	}
	if j.finished {
		info.Status = "done"
		info.FinishedAt = j.finishedAt.UTC().Format(time.RFC3339Nano)
		ec := resultExitCode(j.result)
		info.ExitCode = &ec
		info.IsError = j.result != nil && j.result.IsError
	}
	return info
}

func (j *job) info() jobInfo {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.infoLocked()
}

func (j *job) snapshot() jobSnapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	snap := jobSnapshot{jobInfo: j.infoLocked(), Progress: append([]string(nil), j.lines...)}
	if j.result != nil {
		copyRes := *j.result
		snap.Result = &copyRes
	}
	return snap
}

type jobStore struct {
	mu           sync.Mutex
	jobs         map[string]*job
	order        []string
	startedTotal int64
	active       int64
}

func newJobStore() *jobStore {
	return &jobStore{jobs: map[string]*job{}}
}

func newJobID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (js *jobStore) start(srv *mcpserver.Server, tool string, args json.RawMessage, principal mcpserver.Principal) (*job, error) {
	id, err := newJobID()
	if err != nil {
		return nil, err
	}
	baseCtx := mcpserver.WithPrincipal(context.Background(), principal)
	ctx, cancel := context.WithCancel(baseCtx)
	j := &job{id: id, tool: tool, cancel: cancel, notify: make(chan struct{}), startedAt: time.Now()}
	js.mu.Lock()
	for len(js.order) >= maxJobs {
		oldest := js.order[0]
		js.order = js.order[1:]
		if old, ok := js.jobs[oldest]; ok {
			old.cancel()
			delete(js.jobs, oldest)
		}
	}
	js.jobs[id] = j
	js.order = append(js.order, id)
	atomic.AddInt64(&js.startedTotal, 1)
	atomic.AddInt64(&js.active, 1)
	js.mu.Unlock()
	go func() {
		defer cancel()
		pctx := mcpserver.WithProgress(ctx, j.appendLine)
		res, callErr := srv.CallTool(pctx, tool, args)
		if callErr != nil {
			text := "error: " + callErr.Error()
			res = mcpserver.CallResult{
				Content:           []mcpserver.Content{{Type: "text", Text: text}},
				StructuredContent: map[string]any{"tool": tool, "exit_code": 1, "is_error": true, "output": text},
				IsError:           true,
			}
		}
		// Mark the job finished first, then decrement active so any observer
		// of the finished state also sees jobs_active back at zero.
		j.finish(res)
		atomic.AddInt64(&js.active, -1)
	}()
	return j, nil
}

func (js *jobStore) get(id string) *job {
	js.mu.Lock()
	defer js.mu.Unlock()
	return js.jobs[id]
}

func (js *jobStore) cancel(id string) bool {
	js.mu.Lock()
	j, ok := js.jobs[id]
	js.mu.Unlock()
	if !ok {
		return false
	}
	j.cancel()
	return true
}

// list returns summaries of all retained jobs, newest first.
func (js *jobStore) list() []jobInfo {
	js.mu.Lock()
	ids := append([]string(nil), js.order...)
	jobs := make([]*job, 0, len(ids))
	for i := len(ids) - 1; i >= 0; i-- {
		if j := js.jobs[ids[i]]; j != nil {
			jobs = append(jobs, j)
		}
	}
	js.mu.Unlock()
	out := make([]jobInfo, 0, len(jobs))
	for _, j := range jobs {
		out = append(out, j.info())
	}
	return out
}

func (js *jobStore) snapshot(id string) (jobSnapshot, bool) {
	j := js.get(id)
	if j == nil {
		return jobSnapshot{}, false
	}
	return j.snapshot(), true
}

// metricsText renders Prometheus gauges/counters for the in-memory job store.
func (js *jobStore) metricsText() string {
	started := atomic.LoadInt64(&js.startedTotal)
	active := atomic.LoadInt64(&js.active)
	return fmt.Sprintf("# HELP agentsec_jobs_active Jobs currently running.\n# TYPE agentsec_jobs_active gauge\nagentsec_jobs_active %d\n# HELP agentsec_jobs_started_total Jobs started since server start.\n# TYPE agentsec_jobs_started_total counter\nagentsec_jobs_started_total %d\n", active, started)
}
