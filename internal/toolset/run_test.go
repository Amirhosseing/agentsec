package toolset

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestHelperProcess is not a real test: when re-executed as a child process by
// the tests below it behaves like a tiny tool binary (echo, stdin, fail, cwd,
// sleep, version) so Run/Capture/VersionOutput can be exercised cross-platform
// without compiling helper binaries.
func TestHelperProcess(t *testing.T) {
	if vm := os.Getenv("AGENTSEC_TEST_VERSION_MODE"); vm != "" {
		switch vm {
		case "version":
			_, _ = io.WriteString(os.Stdout, "fake-tool 1.2.3 (test)\n")
			os.Exit(0)
		case "version-fallback":
			for _, a := range os.Args[1:] {
				if a == "version" {
					_, _ = io.WriteString(os.Stdout, "fallback 9.9\n")
					os.Exit(0)
				}
			}
			os.Exit(1)
		case "noversion":
			os.Exit(1)
		}
	}
	if os.Getenv("AGENTSEC_TEST_HELPER") != "1" {
		return
	}
	args := os.Args
	for i, a := range os.Args {
		if a == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	if len(args) == 0 {
		os.Exit(2)
	}
	switch args[0] {
	case "echo":
		_, _ = io.WriteString(os.Stdout, strings.Join(args[1:], " "))
		os.Exit(0)
	case "long":
		_, _ = io.WriteString(os.Stdout, strings.Repeat("x", 6*1024*1024)+"\nlast")
		os.Exit(0)
	case "stdin":
		data, _ := io.ReadAll(os.Stdin)
		_, _ = os.Stdout.Write(data)
		os.Exit(0)
	case "fail":
		_, _ = io.WriteString(os.Stderr, "boom")
		os.Exit(2)
	case "cwd":
		wd, _ := os.Getwd()
		_, _ = io.WriteString(os.Stdout, wd)
		os.Exit(0)
	case "sleep":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
	os.Exit(0)
}

func helperArgs(args ...string) []string {
	return append([]string{"-test.run=TestHelperProcess", "--"}, args...)
}

// helperResolved returns the test executable as a fake tool whose action is
// chosen by helperArgs ("echo", "stdin", "fail", "cwd", "sleep").
func helperResolved(t *testing.T) Resolved {
	t.Helper()
	t.Setenv("AGENTSEC_TEST_HELPER", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tool, _ := Lookup("mcpmap")
	return Resolved{Tool: tool, Path: exe, Found: true, Source: "test"}
}

// versionResolved returns the test executable as a fake tool whose version
// probe behavior is selected by mode: "version", "version-fallback" (only the
// "version" flag succeeds) or "noversion".
func versionResolved(t *testing.T, mode string) Resolved {
	t.Helper()
	t.Setenv("AGENTSEC_TEST_VERSION_MODE", mode)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tool, _ := Lookup("mcpmap")
	return Resolved{Tool: tool, Path: exe, Found: true, Source: "test"}
}

func TestRunPassthrough(t *testing.T) {
	r := helperResolved(t)

	var out, errBuf bytes.Buffer
	code := Run(r, helperArgs("echo", "hello", "world"), Streams{Stdout: &out, Stderr: &errBuf})
	if code != 0 || out.String() != "hello world" || errBuf.Len() != 0 {
		t.Errorf("Run echo = code %d out %q err %q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = Run(r, helperArgs("stdin"), Streams{Stdin: strings.NewReader("piped input"), Stdout: &out, Stderr: &errBuf})
	if code != 0 || out.String() != "piped input" {
		t.Errorf("Run stdin = code %d out %q err %q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = Run(r, helperArgs("fail"), Streams{Stdout: &out, Stderr: &errBuf})
	if code != 2 || errBuf.String() != "boom" {
		t.Errorf("Run fail = code %d out %q err %q", code, out.String(), errBuf.String())
	}

	// Missing binary: Found=false uses ErrorMessage, or the binary name when
	// no message is present.
	errBuf.Reset()
	code = Run(Resolved{Tool: Tool{Name: "mcpmap", Binary: "mcpmap"}, ErrorMessage: "mcpmap not found (test)"}, nil, Streams{Stdout: &out, Stderr: &errBuf})
	if code != 1 || !strings.Contains(errBuf.String(), "agentsec: mcpmap not found (test)") {
		t.Errorf("Run missing = code %d err %q", code, errBuf.String())
	}
	errBuf.Reset()
	code = Run(Resolved{Tool: Tool{Name: "mcpmap", Binary: "mcpmap"}}, nil, Streams{Stdout: &out, Stderr: &errBuf})
	if code != 1 || !strings.Contains(errBuf.String(), "agentsec: mcpmap not found") {
		t.Errorf("Run missing default message = code %d err %q", code, errBuf.String())
	}

	// Found=true but the binary cannot be started.
	errBuf.Reset()
	code = Run(Resolved{Tool: Tool{Name: "mcpmap", Binary: "mcpmap"}, Path: filepath.Join(t.TempDir(), "does-not-exist"), Found: true}, nil, Streams{Stdout: &out, Stderr: &errBuf})
	if code != 1 || !strings.Contains(errBuf.String(), "agentsec: run mcpmap:") {
		t.Errorf("Run unstartable = code %d err %q", code, errBuf.String())
	}
}

func TestCaptureAndContext(t *testing.T) {
	r := helperResolved(t)

	stdout, stderr, code := Capture(r, helperArgs("echo", "a", "b"))
	if code != 0 || stdout != "a b" || stderr != "" {
		t.Errorf("Capture = code %d out %q err %q", code, stdout, stderr)
	}
	stdout, stderr, code = Capture(r, helperArgs("fail"))
	if code != 2 || stdout != "" || stderr != "boom" {
		t.Errorf("Capture fail = code %d out %q err %q", code, stdout, stderr)
	}
	stdout, stderr, code = Capture(Resolved{Found: false, ErrorMessage: "gone"}, []string{"x"})
	if code != 1 || stdout != "" || stderr != "gone" {
		t.Errorf("Capture missing = code %d out %q err %q", code, stdout, stderr)
	}

	// Working directory is honored.
	dir := t.TempDir()
	stdout, stderr, code = CaptureContext(context.Background(), r, helperArgs("cwd"), dir)
	if code != 0 || stderr != "" {
		t.Fatalf("CaptureContext cwd = code %d err %q", code, stderr)
	}
	gotDir, err := filepath.EvalSymlinks(strings.TrimSpace(stdout))
	if err != nil {
		t.Fatalf("EvalSymlinks(%q): %v", stdout, err)
	}
	wantDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	same := gotDir == wantDir
	if runtime.GOOS == "windows" {
		same = strings.EqualFold(gotDir, wantDir)
	}
	if !same {
		t.Errorf("CaptureContext cwd = %q, want %q", gotDir, wantDir)
	}

	// Context deadline kills the child and reports exit 124 with a note.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	stdout, stderr, code = CaptureContext(ctx, r, helperArgs("sleep"), "")
	if code != 124 || !strings.Contains(stderr, "agentsec: timed out") {
		t.Errorf("CaptureContext timeout = code %d out %q err %q", code, stdout, stderr)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("timeout took too long: %s", elapsed)
	}

	// An already-canceled context reports cancellation.
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	stdout, stderr, code = CaptureContext(cctx, r, helperArgs("echo", "never"), "")
	if code != 124 || stdout != "" || !strings.Contains(stderr, "agentsec: canceled") {
		t.Errorf("CaptureContext canceled = code %d out %q err %q", code, stdout, stderr)
	}
}

func TestCaptureContextStream(t *testing.T) {
	r := helperResolved(t)
	var lines []string
	var mu sync.Mutex
	collect := func(line string) {
		mu.Lock()
		lines = append(lines, line)
		mu.Unlock()
	}
	stdout, stderr, code := CaptureContextStream(context.Background(), r, helperArgs("echo", "stream", "line"), "", collect)
	if code != 0 || strings.TrimSpace(stdout) != "stream line" || stderr != "" {
		t.Errorf("stream echo = code %d out %q err %q", code, stdout, stderr)
	}
	if len(lines) != 1 || lines[0] != "stream line" {
		t.Errorf("stream lines = %v", lines)
	}
	// A nil emitter delegates to CaptureContext (no added trailing newline).
	stdout, _, code = CaptureContextStream(context.Background(), r, helperArgs("echo", "x"), "", nil)
	if code != 0 || stdout != "x" {
		t.Errorf("nil emitter = code %d out %q", code, stdout)
	}
	// Missing binary never calls the emitter.
	called := false
	stdout, stderr, code = CaptureContextStream(context.Background(), Resolved{Found: false, ErrorMessage: "gone"}, nil, "", func(string) { called = true })
	if code != 1 || stderr != "gone" || called {
		t.Errorf("missing = code %d out %q err %q called=%v", code, stdout, stderr, called)
	}
	// Context timeout kills the child and reports exit 124.
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, stderr, code = CaptureContextStream(ctx, r, helperArgs("sleep"), "", func(string) {})
	if code != 124 || !strings.Contains(stderr, "timed out") {
		t.Errorf("timeout = code %d err %q", code, stderr)
	}
}

func TestVersionOutput(t *testing.T) {
	if got := VersionOutput(versionResolved(t, "version")); got != "fake-tool 1.2.3 (test)" {
		t.Errorf("VersionOutput = %q", got)
	}
	if got := VersionOutputContext(context.Background(), versionResolved(t, "version")); got != "fake-tool 1.2.3 (test)" {
		t.Errorf("VersionOutputContext = %q", got)
	}
	// --version fails with exit 1; the next probe ("version") succeeds.
	if got := VersionOutput(versionResolved(t, "version-fallback")); got != "fallback 9.9" {
		t.Errorf("VersionOutput fallback = %q", got)
	}
	// All probes fail.
	if got := VersionOutput(versionResolved(t, "noversion")); got != "" {
		t.Errorf("VersionOutput noversion = %q", got)
	}
	// Missing binary.
	if got := VersionOutput(Resolved{Found: false}); got != "" {
		t.Errorf("VersionOutput missing = %q", got)
	}
	// A canceled context fails all probes and returns empty.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := VersionOutputContext(cctx, versionResolved(t, "version")); got != "" {
		t.Errorf("VersionOutputContext canceled = %q", got)
	}
}

func TestFirstLineAndBinaryName(t *testing.T) {
	if firstLine("one\ntwo") != "one" || firstLine("one\r\ntwo") != "one" || firstLine("solo") != "solo" {
		t.Error("firstLine mismatch")
	}
	name := BinaryName(Tool{Binary: "mcpmap"})
	if runtime.GOOS == "windows" {
		if name != "mcpmap.exe" {
			t.Errorf("BinaryName windows = %q", name)
		}
	} else if name != "mcpmap" {
		t.Errorf("BinaryName = %q", name)
	}
	if got := BinaryName(Tool{Binary: "agentir.exe"}); got != "agentir.exe" {
		t.Errorf("BinaryName already .exe = %q", got)
	}
}

// A line longer than any fixed limit must be captured in full and must not
// block the child; only the live progress copy is shortened.
func TestCaptureContextStreamLongLine(t *testing.T) {
	r := helperResolved(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	longest := 0
	out, _, code := CaptureContextStream(ctx, r, helperArgs("long"), "", func(line string) { longest = max(longest, len(line)) })
	if code != 0 || len(out) != 6*1024*1024+len("\nlast\n") || !strings.HasSuffix(out, "\nlast\n") {
		t.Errorf("code = %d, captured %d bytes", code, len(out))
	}
	if longest == 0 || longest > maxEmitBytes+len("…") {
		t.Errorf("longest progress line = %d bytes", longest)
	}
}
