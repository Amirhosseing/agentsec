package webui

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"sync"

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
	mu       sync.Mutex
	id       string
	tool     string
	lines    []string
	result   *mcpserver.CallResult
	finished bool
	cancel   context.CancelFunc
	notify   chan struct{}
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
	j.broadcastLocked()
}

func (j *job) broadcastLocked() {
	close(j.notify)
	j.notify = make(chan struct{})
}

type jobStore struct {
	mu    sync.Mutex
	jobs  map[string]*job
	order []string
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

func (js *jobStore) start(srv *mcpserver.Server, tool string, args json.RawMessage) (*job, error) {
	id, err := newJobID()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &job{id: id, tool: tool, cancel: cancel, notify: make(chan struct{})}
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
		j.finish(res)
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
