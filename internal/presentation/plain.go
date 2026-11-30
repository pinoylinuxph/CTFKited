// Package presentation contains bounded, isolated event presenters.
package presentation

import (
	"context"
	"io"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
)

const (
	defaultMaxPlainLineBytes = 8 * 1024
	maxPlainLineBytes        = 64 * 1024
	maxPlainFieldBytes       = 2 * 1024
)

// PlainOptions controls the bounded human-readable event stream.
type PlainOptions struct {
	Quiet        bool
	Verbose      bool
	MaxLineBytes int
}

// PlainPresenter implements event.Sink for the non-TTY human-readable stream.
// It owns only presentation output; durable persistence and lifecycle state
// remain owned by the dispatcher and engine.
type PlainPresenter struct {
	writer       io.Writer
	quiet        bool
	verbose      bool
	maxLineBytes int
	mu           sync.Mutex
}

// NewPlainPresenter constructs a bounded presenter over an explicit writer.
func NewPlainPresenter(writer io.Writer, options PlainOptions) (*PlainPresenter, error) {
	if writer == nil {
		return nil, core.NewError(core.InvalidInput, "plain presentation", "plain output writer is required", nil, false)
	}
	if options.Quiet && options.Verbose {
		return nil, core.NewError(core.InvalidInput, "plain presentation", "quiet and verbose output cannot be combined", nil, false)
	}
	maxLineBytes := options.MaxLineBytes
	if maxLineBytes == 0 {
		maxLineBytes = defaultMaxPlainLineBytes
	}
	if maxLineBytes < 256 || maxLineBytes > maxPlainLineBytes {
		return nil, core.NewError(core.InvalidInput, "plain presentation", "plain output line limit is out of bounds", nil, false)
	}
	return &PlainPresenter{writer: writer, quiet: options.Quiet, verbose: options.Verbose, maxLineBytes: maxLineBytes}, nil
}

// Deliver renders one already validated event. It defensively sanitizes the
// envelope again so direct callers cannot bypass the event gateway's safety
// contract.
func (presenter *PlainPresenter) Deliver(ctx context.Context, envelope event.Envelope) error {
	if presenter == nil || presenter.writer == nil {
		return core.NewError(core.Internal, "plain presentation", "plain presenter is unavailable", nil, false)
	}
	if ctx == nil {
		return core.NewError(core.InvalidInput, "plain presentation", "presentation context is required", nil, false)
	}
	if err := ctx.Err(); err != nil {
		return core.NewError(core.Cancelled, "plain presentation", "plain presentation was cancelled", err, false)
	}
	sanitized, err := event.Sanitize(envelope)
	if err != nil {
		return core.NewError(core.InvalidInput, "plain presentation", "event cannot be rendered", err, false)
	}
	if presenter.quiet && !quietVisible(sanitized.Type) {
		return nil
	}
	line := presenter.render(sanitized)
	presenter.mu.Lock()
	defer presenter.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return core.NewError(core.Cancelled, "plain presentation", "plain presentation was cancelled", err, false)
	}
	n, writeErr := io.WriteString(presenter.writer, line+"\n")
	if writeErr != nil {
		return core.NewError(core.Internal, "plain presentation", "plain output write failed", writeErr, false)
	}
	if n != len(line)+1 {
		return core.NewError(core.Internal, "plain presentation", "plain output write was incomplete", io.ErrShortWrite, false)
	}
	return nil
}

func quietVisible(eventType event.Type) bool {
	return eventType == event.TypeError || eventType == event.TypeCompleted || eventType == event.TypeFailed || eventType == event.TypeCancelled
}

func (presenter *PlainPresenter) render(envelope event.Envelope) string {
	fields := []string{"type=" + string(envelope.Type), "seq=" + strconv.FormatUint(envelope.Sequence, 10)}
	if presenter.verbose {
		fields = append(fields,
			"session="+quote(string(envelope.SessionID)),
			"task="+quote(string(envelope.TaskID)),
			"analyzer="+quote(string(envelope.AnalyzerID)),
			"timestamp="+quote(envelope.Timestamp.UTC().Format("2006-01-02T15:04:05.999999999Z07:00")),
		)
	}
	if envelope.Message != "" {
		fields = append(fields, "message="+quote(envelope.Message))
	}
	switch {
	case envelope.Payload.Lifecycle != nil:
		lifecycle := envelope.Payload.Lifecycle
		fields = append(fields, "status="+string(lifecycle.Status))
		if lifecycle.Result != nil {
			fields = append(fields,
				"findings="+strconv.Itoa(len(lifecycle.Result.FindingIDs)),
				"artifacts="+strconv.Itoa(len(lifecycle.Result.ArtifactIDs)),
				"warnings="+strconv.Itoa(len(lifecycle.Result.Warnings)),
			)
		}
		if lifecycle.Error != nil {
			fields = append(fields, "error_kind="+string(lifecycle.Error.Kind), "error="+quote(lifecycle.Error.Message))
		}
	case envelope.Payload.Progress != nil:
		progress := envelope.Payload.Progress
		fields = append(fields, "stage="+quote(progress.Stage), "completed="+strconv.FormatInt(progress.Completed, 10))
		if progress.Total > 0 {
			fields = append(fields, "total="+strconv.FormatInt(progress.Total, 10))
		}
		if progress.ElapsedMillis > 0 {
			fields = append(fields, "elapsed_ms="+strconv.FormatInt(progress.ElapsedMillis, 10))
		}
	case envelope.Payload.Metric != nil:
		metric := envelope.Payload.Metric
		fields = append(fields, "metric="+quote(metric.Key), "value="+strconv.FormatInt(metric.Value, 10))
		if metric.Unit != "" {
			fields = append(fields, "unit="+quote(metric.Unit))
		}
	case envelope.Payload.Finding != nil:
		finding := envelope.Payload.Finding
		fields = append(fields, "id="+quote(string(finding.ID)), "summary="+quote(finding.Summary), "confidence="+string(finding.Confidence), "verification="+string(finding.VerificationStatus))
	case envelope.Payload.Warning != nil:
		warning := envelope.Payload.Warning
		fields = append(fields, "code="+quote(warning.Code), "warning="+quote(warning.Message))
	case envelope.Payload.Error != nil:
		errorPayload := envelope.Payload.Error
		fields = append(fields, "kind="+string(errorPayload.Kind), "operation="+quote(errorPayload.Operation), "error="+quote(errorPayload.Message))
	case envelope.Payload.Artifact != nil:
		artifact := envelope.Payload.Artifact
		fields = append(fields, "id="+quote(string(artifact.ID)), "path="+quote(artifact.RelativePath), "media_type="+quote(artifact.MediaType))
	case envelope.Payload.Heartbeat != nil:
		heartbeat := envelope.Payload.Heartbeat
		fields = append(fields, "stage="+quote(heartbeat.Stage), "elapsed_ms="+strconv.FormatInt(heartbeat.ElapsedMillis, 10))
	}
	return limitLine(strings.Join(fields, " "), presenter.maxLineBytes)
}

func quote(value string) string {
	return strconv.Quote(limitUTF8(value, maxPlainFieldBytes))
}

func limitUTF8(value string, maxBytes int) string {
	if len(value) <= maxBytes && utf8.ValidString(value) {
		return value
	}
	var builder strings.Builder
	for _, character := range value {
		width := utf8.RuneLen(character)
		if character == utf8.RuneError && width == 1 {
			continue
		}
		if builder.Len()+width > maxBytes {
			break
		}
		builder.WriteRune(character)
	}
	return builder.String()
}

func limitLine(line string, maxBytes int) string {
	if len(line) <= maxBytes {
		return line
	}
	return limitUTF8(line, maxBytes-3) + "..."
}

var _ event.Sink = (*PlainPresenter)(nil)
