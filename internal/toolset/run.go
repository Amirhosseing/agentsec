package toolset

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Streams carries the standard streams for executing a tool.
type Streams struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Run executes the resolved tool with args, wiring streams directly and
// returning the tool's exit code. It never uses a shell. If the binary cannot
// be started it writes an error to stderr and returns 1.
func Run(r Resolved, args []string, s Streams) int {
	if !r.Found || r.Path == "" {
		msg := r.ErrorMessage
		if msg == "" {
			msg = r.Tool.Binary + " not found"
		}
		io.WriteString(s.Stderr, "agentsec: "+msg+"\n")
		return 1
	}
	cmd := exec.Command(r.Path, args...)
	cmd.Stdin = s.Stdin
	cmd.Stdout = s.Stdout
	cmd.Stderr = s.Stderr
	err := cmd.Run()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	io.WriteString(s.Stderr, "agentsec: run "+r.Tool.Binary+": "+err.Error()+"\n")
	return 1
}

// Capture runs the tool with args and captures stdout+stderr (used by doctor
// and tools --version probing). The returned output is clipped by callers.
func Capture(r Resolved, args []string) (stdout, stderr string, exit int) {
	return CaptureContext(context.Background(), r, args, "")
}

// CaptureContext is like Capture but runs the tool with the given working
// directory (empty keeps the current directory) and stops it when ctx ends.
// A canceled or timed-out run reports exit code 124 and appends a note to
// stderr so callers can tell a timeout from a tool failure. It never uses a
// shell.
func CaptureContext(ctx context.Context, r Resolved, args []string, dir string) (stdout, stderr string, exit int) {
	if !r.Found || r.Path == "" {
		return "", r.ErrorMessage, 1
	}
	var out, errBuf bytes.Buffer
	cmd := exec.CommandContext(ctx, r.Path, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err == nil {
		return out.String(), errBuf.String(), 0
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			errBuf.WriteString("\nagentsec: timed out")
		} else {
			errBuf.WriteString("\nagentsec: canceled")
		}
		return out.String(), errBuf.String(), 124
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.String(), errBuf.String(), ee.ExitCode()
	}
	errBuf.WriteString(err.Error())
	return out.String(), errBuf.String(), 1
}

// maxEmitBytes caps one live progress line. The captured output stays complete.
const maxEmitBytes = 8 * 1024

// CaptureContextStream is like CaptureContext but also reports each output
// line from stdout and stderr to emit as it arrives (used for live progress in
// web GUI jobs). The accumulated stdout/stderr and exit code are identical to
// CaptureContext (each line is newline-terminated in the returned strings).
// emit calls are serialized so callbacks never run concurrently.
func CaptureContextStream(ctx context.Context, r Resolved, args []string, dir string, emit func(line string)) (stdout, stderr string, exit int) {
	if emit == nil {
		return CaptureContext(ctx, r, args, dir)
	}
	if !r.Found || r.Path == "" {
		return "", r.ErrorMessage, 1
	}
	cmd := exec.CommandContext(ctx, r.Path, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		return "", err.Error(), 1
	}
	errPipe, err := cmd.StderrPipe()
	if err != nil {
		return "", err.Error(), 1
	}
	if err := cmd.Start(); err != nil {
		return "", err.Error(), 1
	}
	var outBuf, errBuf bytes.Buffer
	var emitMu sync.Mutex
	safeEmit := func(line string) {
		emitMu.Lock()
		defer emitMu.Unlock()
		emit(line)
	}
	var wg sync.WaitGroup
	scan := func(pipe io.Reader, buf *bytes.Buffer) {
		defer wg.Done()
		// A Reader has no line limit. A Scanner stops at its limit, which leaves
		// the pipe undrained and the child blocked until it times out.
		rd := bufio.NewReaderSize(pipe, 64*1024)
		for {
			line, err := rd.ReadString('\n')
			if line != "" {
				line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
				buf.WriteString(line)
				buf.WriteByte('\n')
				if len(line) > maxEmitBytes {
					line = strings.ToValidUTF8(line[:maxEmitBytes], "") + "…"
				}
				safeEmit(line)
			}
			if err != nil {
				return
			}
		}
	}
	wg.Add(2)
	go scan(outPipe, &outBuf)
	go scan(errPipe, &errBuf)
	wg.Wait()
	err = cmd.Wait()
	if err == nil {
		return outBuf.String(), errBuf.String(), 0
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			errBuf.WriteString("agentsec: timed out\n")
		} else {
			errBuf.WriteString("agentsec: canceled\n")
		}
		return outBuf.String(), errBuf.String(), 124
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return outBuf.String(), errBuf.String(), ee.ExitCode()
	}
	errBuf.WriteString(err.Error())
	return outBuf.String(), errBuf.String(), 1
}

// VersionOutput asks the binary for its version using common flags.
func VersionOutput(r Resolved) string {
	return VersionOutputContext(context.Background(), r)
}

// VersionOutputContext is VersionOutput with a per-probe 5 second timeout so
// a misbehaving binary cannot stall callers such as the MCP server.
func VersionOutputContext(ctx context.Context, r Resolved) string {
	if !r.Found {
		return ""
	}
	for _, args := range [][]string{{"--version"}, {"version"}, {"-version"}} {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		out, errOut, code := CaptureContext(probeCtx, r, args, "")
		cancel()
		if code != 0 {
			continue
		}
		text := strings.TrimSpace(firstLine(out))
		if text == "" {
			text = strings.TrimSpace(firstLine(errOut))
		}
		if text != "" {
			return text
		}
	}
	return ""
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// BinaryName returns the OS-appropriate binary filename for display.
func BinaryName(t Tool) string {
	b := t.Binary
	if !strings.HasSuffix(strings.ToLower(b), ".exe") && isWindows() {
		b += ".exe"
	}
	return b
}

func isWindows() bool { return os.PathSeparator == '\\' }
