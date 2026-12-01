package forensic

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

var (
	toolSecret     = regexp.MustCompile(`(?i)["']?(authorization|cookie|password|passwd|secret|token|api[_-]?key|credential)["']?\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\r\n,;]+)`)
	toolSecretName = regexp.MustCompile(`(?i)(authorization|cookie|password|passwd|secret|token|api[_-]?key|credential)`)
)

// ToolParseResult contains bounded observations parsed from untrusted tool
// output. Raw output is never retained in the result.
type ToolParseResult struct {
	Observations []ToolObservation `json:"observations,omitempty"`
	Partial      bool              `json:"partial,omitempty"`
}

// ParseToolOutput parses one approved tool's bounded output without executing
// anything. Tool output is heuristic evidence and never operator verification.
func ParseToolOutput(id ToolID, version, sourceHash string, output []byte) (ToolParseResult, error) {
	result := ToolParseResult{}
	if _, exists := NewToolInventory().specs[id]; !exists {
		return result, parserError("tool is not in the approved inventory", nil)
	}
	if len(output) > maxToolParseBytes {
		result.Partial = true
		return result, parserError("tool output exceeds the parser bound", nil)
	}
	version = boundedToolValue(sanitizeToolText(version))
	sourceHash = boundedToolValue(sanitizeToolText(sourceHash))
	var observations []ToolObservation
	var partial bool
	var err error
	switch id {
	case ToolExiftool:
		observations, partial, err = parseExiftool(output, id, version, sourceHash)
	case ToolFile:
		observations = parseSingleLine(output, id, version, sourceHash, "media_type", "file.mime-type")
	case ToolStrings:
		observations, partial = parseLines(output, id, version, sourceHash, "string", "strings.output")
	case ToolBinwalk:
		observations, partial = parseLines(output, id, version, sourceHash, "signature", "binwalk.signature")
	case ToolXXD:
		observations, partial = parseLines(output, id, version, sourceHash, "hexdump", "xxd.prefix")
	case Tool7Z:
		observations, partial = parseLines(output, id, version, sourceHash, "archive-metadata", "7z.list")
	case ToolTShark:
		observations, partial = parseLines(output, id, version, sourceHash, "capture-output", "tshark.read-only")
	case ToolPDFInfo:
		observations, partial = parseKeyValueLines(output, id, version, sourceHash, "pdf-metadata", "pdfinfo.metadata")
	}
	if err != nil {
		result.Partial = true
		return result, err
	}
	result.Observations = observations
	result.Partial = partial
	return result, nil
}

// ParseToolVersion returns one bounded, sanitized version line from a probe.
func ParseToolVersion(output []byte) (string, error) {
	if len(output) > maxToolParseBytes {
		return "", parserError("tool version output exceeds the parser bound", nil)
	}
	for _, line := range bytes.Split(output, []byte{'\n'}) {
		value := sanitizeToolText(string(line))
		if value != "" {
			return boundedToolValue(value), nil
		}
	}
	return "", parserError("tool version output is empty", nil)
}

func parseExiftool(output []byte, id ToolID, version, sourceHash string) ([]ToolObservation, bool, error) {
	var documents []map[string]any
	if err := json.Unmarshal(output, &documents); err != nil {
		var document map[string]any
		if objectErr := json.Unmarshal(output, &document); objectErr != nil {
			return nil, false, parserError("exiftool output is malformed", err)
		}
		documents = []map[string]any{document}
	}
	observations := make([]ToolObservation, 0, maxToolObservation)
	partial := false
	for documentIndex, document := range documents {
		keys := make([]string, 0, len(document))
		for key := range document {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for keyIndex, key := range keys {
			if len(observations) >= maxToolObservation {
				partial = documentIndex < len(documents)-1 || keyIndex < len(keys)-1
				break
			}
			value := sanitizeToolText(fmt.Sprint(document[key]))
			if toolSecretName.MatchString(key) {
				value = "[REDACTED]"
			}
			if value == "" {
				continue
			}
			observations = append(observations, newToolObservation(id, version, sourceHash, "exiftool.metadata", "metadata", "exiftool."+sanitizeToolText(key), value, "", false))
		}
		if partial {
			break
		}
	}
	markToolObservationsPartial(observations, partial)
	return observations, partial, nil
}

func parseSingleLine(output []byte, id ToolID, version, sourceHash, kind, method string) []ToolObservation {
	for index, line := range bytes.Split(output, []byte{'\n'}) {
		value := sanitizeToolText(string(line))
		if value != "" {
			return []ToolObservation{newToolObservation(id, version, sourceHash, method, kind, "", value, "line="+boundedInteger(int64(index)), false)}
		}
	}
	return nil
}

func parseLines(output []byte, id ToolID, version, sourceHash, kind, method string) ([]ToolObservation, bool) {
	lines := bytes.Split(output, []byte{'\n'})
	observations := make([]ToolObservation, 0, minInt(len(lines), maxToolObservation))
	partial := false
	for index, line := range lines {
		if len(observations) >= maxToolObservation {
			for _, remainder := range lines[index:] {
				if sanitizeToolText(string(remainder)) != "" {
					partial = true
					break
				}
			}
			break
		}
		value := sanitizeToolText(string(line))
		if value == "" {
			continue
		}
		observations = append(observations, newToolObservation(id, version, sourceHash, method, kind, "", value, "line="+boundedInteger(int64(index)), false))
	}
	markToolObservationsPartial(observations, partial)
	return observations, partial
}

func parseKeyValueLines(output []byte, id ToolID, version, sourceHash, kind, method string) ([]ToolObservation, bool) {
	lines := bytes.Split(output, []byte{'\n'})
	observations := make([]ToolObservation, 0, minInt(len(lines), maxToolObservation))
	partial := false
	for index, line := range lines {
		if len(observations) >= maxToolObservation {
			for _, remainder := range lines[index:] {
				if _, value, found := strings.Cut(sanitizeToolText(string(remainder)), ":"); found && strings.TrimSpace(value) != "" {
					partial = true
					break
				}
			}
			break
		}
		key, value, found := strings.Cut(sanitizeToolText(string(line)), ":")
		if !found || strings.TrimSpace(value) == "" {
			continue
		}
		observations = append(observations, newToolObservation(id, version, sourceHash, method, kind, sanitizeToolText(key), sanitizeToolText(value), "line="+boundedInteger(int64(index)), false))
	}
	markToolObservationsPartial(observations, partial)
	return observations, partial
}

func markToolObservationsPartial(observations []ToolObservation, partial bool) {
	if !partial {
		return
	}
	for index := range observations {
		observations[index].Partial = true
	}
}

func newToolObservation(id ToolID, version, sourceHash, method, kind, name, value, location string, partial bool) ToolObservation {
	return ToolObservation{
		ToolID:            id,
		Method:            boundedToolValue(valueOrDefault(method, "tool.output")),
		Version:           version,
		SourceSHA256:      sourceHash,
		Kind:              boundedToolValue(kind),
		Name:              boundedToolValue(name),
		Value:             boundedToolValue(value),
		Location:          boundedToolValue(location),
		Confidence:        core.ConfidenceLow,
		VerificationState: core.VerificationHeuristic,
		Partial:           partial,
	}
}

func valueOrDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func sanitizeToolText(value string) string {
	value = toolSecret.ReplaceAllString(value, "[REDACTED]")
	var builder strings.Builder
	for _, runeValue := range value {
		if runeValue == '\x00' || unicode.IsControl(runeValue) && runeValue != '\t' {
			builder.WriteByte(' ')
			continue
		}
		builder.WriteRune(runeValue)
	}
	return boundedToolValue(strings.TrimSpace(builder.String()))
}

func parserError(message string, cause error) error {
	return core.NewError(core.Parser, "forensic tool parser", boundedToolWarning(message), cause, false)
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}
