package toolset

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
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
	if !r.Found || r.Path == "" {
		return "", r.ErrorMessage, 1
	}
	var out, errBuf bytes.Buffer
	cmd := exec.Command(r.Path, args...)
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err == nil {
		return out.String(), errBuf.String(), 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.String(), errBuf.String(), ee.ExitCode()
	}
	errBuf.WriteString(err.Error())
	return out.String(), errBuf.String(), 1
}

// VersionOutput asks the binary for its version using common flags.
func VersionOutput(r Resolved) string {
	if !r.Found {
		return ""
	}
	for _, args := range [][]string{{"--version"}, {"version"}, {"-version"}} {
		out, errOut, code := Capture(r, args)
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
