package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestInputDirFromEnvPrimary(t *testing.T) {
	t.Setenv("ANAMNESIS_INPUT_DIR", "/custom-input")
	t.Setenv("ANAMNESIS_MEMORY_DIR", "/legacy-memory")
	if got := inputDirFromEnv(); got != "/custom-input" {
		t.Fatalf("inputDirFromEnv() = %q, want %q", got, "/custom-input")
	}
}

func TestInputDirFromEnvFallbackWarns(t *testing.T) {
	t.Setenv("ANAMNESIS_INPUT_DIR", "")
	t.Setenv("ANAMNESIS_MEMORY_DIR", "/legacy-memory")

	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stderr = w
	var closeW sync.Once
	closeWriter := func() {
		closeW.Do(func() { _ = w.Close() })
	}
	t.Cleanup(func() {
		os.Stderr = oldStderr
		closeWriter()
		_ = r.Close()
	})

	got := inputDirFromEnv()

	closeWriter()
	out, _ := io.ReadAll(r)

	if got != "/legacy-memory" {
		t.Fatalf("inputDirFromEnv() = %q, want %q", got, "/legacy-memory")
	}
	if !strings.Contains(string(out), "ANAMNESIS_MEMORY_DIR is deprecated; use ANAMNESIS_INPUT_DIR") {
		t.Fatalf("missing deprecation warning, got: %q", string(out))
	}
}

func TestSummaryJSONUsesInputDirKey(t *testing.T) {
	b, err := json.Marshal(summary{Tool: tool, InputDir: "/input"})
	if err != nil {
		t.Fatalf("json.Marshal(summary): %v", err)
	}
	s := string(b)
	if !strings.Contains(s, `"input_dir":"/input"`) {
		t.Fatalf("summary JSON missing input_dir: %s", s)
	}
	if strings.Contains(s, `"memory_dir"`) {
		t.Fatalf("summary JSON still contains memory_dir: %s", s)
	}
}

// What is no valid output is deleted and counted as failed, so a collector's
// output is valid however long its first record is: a registry value may hold
// megabytes.
func TestValidJSONL(t *testing.T) {
	long := `{"ValueData":"` + strings.Repeat("00", 1<<20) + `"}`
	for content, want := range map[string]bool{
		"{}\n":              true,
		"{}":                true,
		long + "\n{}\n":     true,
		"":                  false,
		"\n{}\n":            false,
		`{"cut`:             false,
		long[:len(long)-10]: false,
	} {
		path := filepath.Join(t.TempDir(), "windows.anamnesis.registry.jsonl")
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := validJSONL(path); got != want {
			t.Errorf("validJSONL of %d bytes, %.20q: %v, want %v", len(content), content, got, want)
		}
	}
	if validJSONL(filepath.Join(t.TempDir(), "absent.jsonl")) {
		t.Error("a file that is not there is valid")
	}
}

// Images whose names meet once they are folder names each get a folder of their own: in a
// shared one the second would count as done.
func TestEveryImageIsLookedAt(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	names := []string{"a b.raw", "a_b.raw", "a/b.raw", "alone.raw"}
	for _, name := range names {
		p := filepath.Join(in, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// a plugin that no engine has: every image is taken up and fails, none is skipped
	sum := process(in, out, []string{"none"}, false)
	dirs, err := os.ReadDir(out)
	if err != nil || len(dirs) != len(names) || sum.Skipped != 0 {
		t.Errorf("%d folders for %d images, %d skipped (%v)", len(dirs), len(names), sum.Skipped, err)
	}
	if _, err := os.Stat(filepath.Join(out, "alone.raw")); err != nil {
		t.Errorf("an image whose name is its own keeps its folder: %v", err)
	}
}
