package presentation

import (
	"context"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
)

const (
	defaultMaxJSONLLineBytes = 64 * 1024
	maxJSONLLineBytes        = 256 * 1024
	maxJSONLDiagnosticBytes  = 8 * 1024
)

var jsonlSensitivePattern = regexp.MustCompile(`(?i)\b(authorization|cookie|password|passwd|secret|token|api[_-]?key|credential)\b(\s*[:=]\s*)([^;\r\n,]+)`)

// JSONLOptions controls the schema-preserving machine-readable stream.
type JSONLOptions struct {
	Quiet        bool
	Verbose      bool
	MaxLineBytes int
}

// JSONLPresenter writes only versioned event envelopes to stdout. Diagnostics
// are written through the separate stderr writer and never mixed with stdout.
type JSONLPresenter struct {
	stdout       io.Writer
	stderr       io.Writer
	quiet        bool
	verbose      bool
	maxLineBytes int
	mu           sync.Mutex
}

// NewJSONLPresenter constructs a bounded JSONL presenter with explicit
// protocol and diagnostic streams.
func NewJSONLPresenter(stdout, stderr io.Writer, options JSONLOptions) (*JSONLPresenter, error) {
	if stdout == nil || stderr == nil {
		return nil, core.NewError(core.InvalidInput, "jsonl presentation", "JSONL stdout and stderr writers are required", nil, false)
	}
	if options.Quiet && options.Verbose {
		return nil, core.NewError(core.InvalidInput, "jsonl presentation", "quiet and verbose output cannot be combined", nil, false)
	}
	maxLineBytes := options.MaxLineBytes
	if maxLineBytes == 0 {
		maxLineBytes = defaultMaxJSONLLineBytes
	}
	if maxLineBytes < 256 || maxLineBytes > maxJSONLLineBytes {
		return nil, core.NewError(core.InvalidInput, "jsonl presentation", "JSONL line limit is out of bounds", nil, false)
	}
	return &JSONLPresenter{stdout: stdout, stderr: stderr, quiet: options.Quiet, verbose: options.Verbose, maxLineBytes: maxLineBytes}, nil
}

// Deliver writes one sanitized, schema-valid event object to stdout. Verbose
// mode remains schema-preserving because the engine-owned envelope already
// contains the bounded operational fields available to machine consumers.
func (presenter *JSONLPresenter) Deliver(ctx context.Context, envelope event.Envelope) error {
	if presenter == nil || presenter.stdout == nil {
		return core.NewError(core.Internal, "jsonl presentation", "JSONL presenter is unavailable", nil, false)
	}
	if ctx == nil {
		return core.NewError(core.InvalidInput, "jsonl presentation", "presentation context is required", nil, false)
	}
	if err := ctx.Err(); err != nil {
		return core.NewError(core.Cancelled, "jsonl presentation", "JSONL presentation was cancelled", err, false)
	}
	sanitized, err := event.Sanitize(envelope)
	if err != nil {
		return core.NewError(core.InvalidInput, "jsonl presentation", "event cannot be serialized", err, false)
	}
	if presenter.quiet && !quietVisible(sanitized.Type) {
		return nil
	}
	encoded, err := json.Marshal(sanitized)
	if err != nil {
		return core.NewError(core.Internal, "jsonl presentation", "event serialization failed", err, false)
	}
	encoded = escapeJSONControls(encoded)
	if len(encoded)+1 > presenter.maxLineBytes {
		return core.NewError(core.InvalidInput, "jsonl presentation", "JSONL event exceeds the output line limit", nil, false)
	}
	encoded = append(encoded, '\n')
	presenter.mu.Lock()
	defer presenter.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return core.NewError(core.Cancelled, "jsonl presentation", "JSONL presentation was cancelled", err, false)
	}
	n, writeErr := presenter.stdout.Write(encoded)
	if writeErr != nil {
		return core.NewError(core.Internal, "jsonl presentation", "JSONL stdout write failed", writeErr, false)
	}
	if n != len(encoded) {
		return core.NewError(core.Internal, "jsonl presentation", "JSONL stdout write was incomplete", io.ErrShortWrite, false)
	}
	return nil
}

// WriteDiagnostic writes one bounded, control-safe diagnostic to stderr. It
// is intentionally separate from Deliver so stdout remains parseable JSONL.
func (presenter *JSONLPresenter) WriteDiagnostic(ctx context.Context, message string) error {
	if presenter == nil || presenter.stderr == nil {
		return core.NewError(core.Internal, "jsonl presentation", "JSONL diagnostic writer is unavailable", nil, false)
	}
	if ctx == nil {
		return core.NewError(core.InvalidInput, "jsonl presentation", "diagnostic context is required", nil, false)
	}
	if err := ctx.Err(); err != nil {
		return core.NewError(core.Cancelled, "jsonl presentation", "JSONL diagnostic was cancelled", err, false)
	}
	message = jsonlSensitivePattern.ReplaceAllString(message, "$1=[REDACTED]")
	message = strings.Map(func(character rune) rune {
		if isBidiControl(character) {
			return -1
		}
		return character
	}, message)
	message = limitJSONLText(message, maxJSONLDiagnosticBytes)
	line := "diagnostic=" + strconv.Quote(message) + "\n"
	presenter.mu.Lock()
	defer presenter.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return core.NewError(core.Cancelled, "jsonl presentation", "JSONL diagnostic was cancelled", err, false)
	}
	n, writeErr := io.WriteString(presenter.stderr, line)
	if writeErr != nil {
		return core.NewError(core.Internal, "jsonl presentation", "JSONL stderr write failed", writeErr, false)
	}
	if n != len(line) {
		return core.NewError(core.Internal, "jsonl presentation", "JSONL stderr write was incomplete", io.ErrShortWrite, false)
	}
	return nil
}

func escapeJSONControls(encoded []byte) []byte {
	if utf8.Valid(encoded) {
		var builder strings.Builder
		builder.Grow(len(encoded))
		changed := false
		for _, character := range string(encoded) {
			if unicode.IsControl(character) || isBidiControl(character) {
				builder.WriteString(`\u`)
				hex := strconv.FormatInt(int64(character), 16)
				builder.WriteString(strings.Repeat("0", 4-len(hex)))
				builder.WriteString(hex)
				changed = true
				continue
			}
			builder.WriteRune(character)
		}
		if changed {
			return []byte(builder.String())
		}
	}
	return encoded
}

func isBidiControl(character rune) bool {
	return (character >= 0x202a && character <= 0x202e) || (character >= 0x2066 && character <= 0x2069)
}

func limitJSONLText(value string, maxBytes int) string {
	if len(value) <= maxBytes && utf8.ValidString(value) {
		return value
	}
	var builder strings.Builder
	for _, character := range value {
		width := utf8.RuneLen(character)
		if character == utf8.RuneError && width == 1 {
			continue
		}
		if builder.Len()+width > maxBytes-3 {
			break
		}
		builder.WriteRune(character)
	}
	return builder.String() + "..."
}

var _ event.Sink = (*JSONLPresenter)(nil)
