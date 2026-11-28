package execution

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBoundedLogWritersShareAggregateBudget(t *testing.T) {
	directory := t.TempDir()
	stdout, err := os.OpenFile(filepath.Join(directory, "stdout.log"), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatalf("OpenFile(stdout) error = %v", err)
	}
	defer stdout.Close()
	stderr, err := os.OpenFile(filepath.Join(directory, "stderr.log"), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatalf("OpenFile(stderr) error = %v", err)
	}
	defer stderr.Close()

	budget := newOutputBudget(10)
	stdoutWriter := newBoundedLogWriter(stdout, budget)
	stderrWriter := newBoundedLogWriter(stderr, budget)
	if _, err := stdoutWriter.Write([]byte("123456\n")); err != nil {
		t.Fatalf("stdout Write() error = %v", err)
	}
	if _, err := stderrWriter.Write([]byte("abcdef\n")); err != errOutputLimit {
		t.Fatalf("stderr Write() error = %v, want output limit", err)
	}
	if stdoutWriter.Bytes()+stderrWriter.Bytes() > 10 {
		t.Fatalf("aggregate bytes = %d, want at most 10", stdoutWriter.Bytes()+stderrWriter.Bytes())
	}
}

func TestStreamRedactorHandlesSplitSensitiveValues(t *testing.T) {
	directory := t.TempDir()
	file, err := os.OpenFile(filepath.Join(directory, "output.log"), os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatalf("OpenFile() error = %v", err)
	}
	defer file.Close()

	writer := newBoundedLogWriter(file, newOutputBudget(4096))
	if _, err := writer.Write([]byte("Authorization: Bearer ")); err != nil {
		t.Fatalf("first Write() error = %v", err)
	}
	if _, err := writer.Write([]byte("secret-token\n")); err != nil {
		t.Fatalf("second Write() error = %v", err)
	}
	if _, err := writer.Write([]byte("https://alice:password@example.test/?token=query-secret&next=1\n")); err != nil {
		t.Fatalf("URL Write() error = %v", err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if _, err := file.Seek(0, 0); err != nil {
		t.Fatalf("Seek() error = %v", err)
	}
	contents, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	for _, secret := range []string{"secret-token", "password", "query-secret"} {
		if strings.Contains(string(contents), secret) {
			t.Fatalf("redacted output contains sensitive value %q: %q", secret, contents)
		}
	}
}
