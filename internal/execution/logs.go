package execution

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

var (
	errOutputLimit   = errors.New("process output limit exceeded")
	logSensitive     = regexp.MustCompile(`(?i)\b(authorization|cookie|password|passwd|secret|token|api[_-]?key|credential)\b(\s*[:=]\s*)([^;&\r\n,]+)`)
	logURLCredential = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/?#]+@`)
	sensitiveKey     = regexp.MustCompile(`(?i)\b(authorization|cookie|password|passwd|secret|token|api[_-]?key|credential)\b`)
	sensitiveArgFlag = regexp.MustCompile(`(?i)^-{1,2}(authorization|cookie|password|passwd|secret|token|api[_-]?key|credential)(?:[-_].*)?$`)
	sensitiveArgName = regexp.MustCompile(`(?i)^(authorization|cookie|password|passwd|secret|token|api[_-]?key|credential)\s*[:=]?$`)
)

const (
	maxRedactionBuffer  = 4096
	redactionLookbehind = 64
)

type outputBudget struct {
	mu        sync.Mutex
	remaining int64
}

func newOutputBudget(limit int64) *outputBudget {
	return &outputBudget{remaining: limit}
}

func (budget *outputBudget) reserve(size int64) (int64, bool) {
	budget.mu.Lock()
	defer budget.mu.Unlock()
	if budget.remaining <= 0 {
		return 0, true
	}
	accepted := size
	hit := false
	if accepted > budget.remaining {
		accepted = budget.remaining
		hit = true
	}
	budget.remaining -= accepted
	return accepted, hit
}

type boundedLogWriter struct {
	file      *os.File
	budget    *outputBudget
	redactor  streamRedactor
	bytes     int64
	truncated bool
}

func newBoundedLogWriter(file *os.File, budget *outputBudget) *boundedLogWriter {
	return &boundedLogWriter{file: file, budget: budget}
}

func (writer *boundedLogWriter) Write(input []byte) (int, error) {
	if writer.truncated {
		return len(input), errOutputLimit
	}
	if err := writer.redactor.write(input, writer.writeChunk); err != nil {
		return len(input), err
	}
	return len(input), nil
}

func (writer *boundedLogWriter) Flush() error {
	return writer.redactor.flush(writer.writeChunk)
}

func (writer *boundedLogWriter) writeChunk(chunk []byte) error {
	if len(chunk) == 0 {
		return nil
	}
	accepted, limitHit := writer.budget.reserve(int64(len(chunk)))
	if accepted > 0 {
		if _, err := writer.file.Write(chunk[:accepted]); err != nil {
			return err
		}
		writer.bytes += accepted
	}
	if limitHit {
		writer.truncated = true
		return errOutputLimit
	}
	return nil
}

func (writer *boundedLogWriter) Bytes() int64 {
	return writer.bytes
}

func (writer *boundedLogWriter) Truncated() bool {
	return writer.truncated
}

func copyToLog(writer io.Writer, reader io.Reader) (int64, error) {
	count, err := io.Copy(writer, reader)
	return count, err
}

type streamRedactor struct {
	pending   []byte
	redacting bool
}

func (redactor *streamRedactor) write(input []byte, emit func([]byte) error) error {
	for len(input) > 0 {
		if redactor.redacting {
			index := bytes.IndexAny(input, "\r\n;,")
			if index < 0 {
				return nil
			}
			if err := emit(append([]byte("[REDACTED]"), input[index])); err != nil {
				return err
			}
			redactor.redacting = false
			input = input[index+1:]
			continue
		}

		redactor.pending = append(redactor.pending, input...)
		input = nil
		for {
			index := bytes.IndexAny(redactor.pending, "\r\n;,")
			if index >= 0 {
				segment := append([]byte(nil), redactor.pending[:index+1]...)
				redactor.pending = redactor.pending[index+1:]
				if err := emit(redactLog(segment)); err != nil {
					return err
				}
				continue
			}
			if match := sensitiveKey.FindIndex(redactor.pending); match != nil {
				if err := emit(redactor.pending[:match[0]]); err != nil {
					return err
				}
				redactor.pending = nil
				redactor.redacting = true
				break
			}
			if len(redactor.pending) <= maxRedactionBuffer {
				break
			}
			cut := len(redactor.pending) - maxRedactionBuffer - redactionLookbehind
			if cut <= 0 {
				break
			}
			segment := append([]byte(nil), redactor.pending[:cut]...)
			redactor.pending = redactor.pending[cut:]
			if err := emit(segment); err != nil {
				return err
			}
		}
	}
	return nil
}

func (redactor *streamRedactor) flush(emit func([]byte) error) error {
	if redactor.redacting {
		redactor.redacting = false
		redactor.pending = nil
		return emit([]byte("[REDACTED]"))
	}
	if len(redactor.pending) == 0 {
		return nil
	}
	segment := redactLog(redactor.pending)
	redactor.pending = nil
	return emit(segment)
}

func createLogFiles(directory string) (stdout *os.File, stdoutName string, stderr *os.File, stderrName string, err error) {
	stdout, err = os.CreateTemp(directory, "ctfkited-stdout-*.log")
	if err != nil {
		return nil, "", nil, "", err
	}
	stdoutName = filepath.Base(stdout.Name())
	stderr, err = os.CreateTemp(directory, "ctfkited-stderr-*.log")
	if err != nil {
		_ = stdout.Close()
		_ = os.Remove(stdout.Name())
		return nil, "", nil, "", err
	}
	stderrName = filepath.Base(stderr.Name())
	return stdout, stdoutName, stderr, stderrName, nil
}

func redactLog(input []byte) []byte {
	redacted := logSensitive.ReplaceAllString(string(input), "$1=[REDACTED]")
	return []byte(logURLCredential.ReplaceAllString(redacted, "$1[REDACTED]@"))
}
