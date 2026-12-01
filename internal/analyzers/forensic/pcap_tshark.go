package forensic

import (
	"context"
	"regexp"
	"strings"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/execution"
)

// TSharkProfile identifies one immutable, read-only summary operation.
type TSharkProfile string

const (
	TSharkPacketFields      TSharkProfile = "packet-fields"
	TSharkProtocolHierarchy TSharkProfile = "protocol-hierarchy"
	TSharkTCPConversations  TSharkProfile = "tcp-conversations"
	TSharkHTTPDNS           TSharkProfile = "http-dns"
	TSharkObjectIndicators  TSharkProfile = "object-indicators"
)

const maxTSharkRows = 4096

const maxTSharkWarnings = 16

var tsharkURLCredentials = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@`)

// TSharkSummary is additive, bounded heuristic evidence from one profile.
type TSharkSummary struct {
	Profile      TSharkProfile     `json:"profile"`
	Version      string            `json:"version,omitempty"`
	Observations []ToolObservation `json:"observations,omitempty"`
	Warnings     []string          `json:"warnings,omitempty"`
	Partial      bool              `json:"partial,omitempty"`
	Execution    execution.Result  `json:"execution"`
}

// CaptureAnalysis combines authoritative native metadata with optional
// tshark summaries. Optional failures never erase native metadata.
type CaptureAnalysis struct {
	Native CaptureMetadata `json:"native"`
	TShark []TSharkSummary `json:"tshark,omitempty"`
}

// AnalyzeCaptureFile parses native metadata before attempting any optional
// tshark profile. It performs no network operation or object export.
func AnalyzeCaptureFile(ctx context.Context, path, sourceHash string, limits CaptureLimits, runner ToolRunner, request ToolRequest, profiles []TSharkProfile) (CaptureAnalysis, error) {
	var analysis CaptureAnalysis
	native, nativeErr := ParseCaptureFile(ctx, path, sourceHash, limits)
	analysis.Native = native
	if nativeErr != nil && native.Format == "" {
		return analysis, nativeErr
	}
	if runner == nil || request.Executable == "" || len(profiles) == 0 {
		return analysis, nativeErr
	}
	if len(profiles) > len(allTSharkProfiles()) {
		return analysis, invalidInput("too many tshark profiles", nil)
	}
	for _, profile := range profiles {
		summary, err := RunTSharkSummary(ctx, runner, request, profile)
		if err != nil {
			analysis.Native.Partial = true
			analysis.Native.Warnings = append(analysis.Native.Warnings, boundedToolWarning("optional tshark summary unavailable"))
			continue
		}
		analysis.TShark = append(analysis.TShark, summary)
	}
	return analysis, nativeErr
}

// BuildTSharkSummaryRequest creates a fixed argument vector for one profile.
// It reuses P05-U003 validation and never accepts caller-provided filters.
func BuildTSharkSummaryRequest(inventory ToolInventory, request ToolRequest, profile TSharkProfile) (execution.Request, error) {
	if request.ToolID != ToolTShark {
		return execution.Request{}, toolInvalid("tshark summary requests require the tshark adapter", nil)
	}
	result, err := inventory.BuildToolRequest(request)
	if err != nil {
		return execution.Request{}, err
	}
	args, err := tsharkProfileArguments(profile, request.InputPath)
	if err != nil {
		return execution.Request{}, err
	}
	result.Args = args
	return result, nil
}

// RunTSharkSummary executes one fixed profile through the accepted runner and
// parses only bounded private logs.
func RunTSharkSummary(ctx context.Context, runner ToolRunner, request ToolRequest, profile TSharkProfile) (TSharkSummary, error) {
	result := TSharkSummary{Profile: profile, Version: boundedToolValue(sanitizeToolText(request.Version))}
	if runner == nil {
		return result, core.NewError(core.Internal, "tshark summary", "tool runner is unavailable", nil, false)
	}
	executionRequest, err := BuildTSharkSummaryRequest(NewToolInventory(), request, profile)
	if err != nil {
		return result, err
	}
	spec := NewToolInventory().specs[ToolTShark]
	if result.Version != "" && !toolVersionSupported(spec, result.Version) {
		result.Partial = true
		result.Warnings = []string{boundedToolWarning("optional tshark version is unsupported")}
		return result, core.NewError(core.UnsupportedInput, "tshark summary", "optional tshark version is unsupported", nil, false)
	}
	executionResult, err := runner.Run(ctx, executionRequest)
	result.Execution = executionResult
	if err != nil {
		result.Partial = true
		result.Warnings = []string{boundedToolWarning("optional tshark summary did not complete")}
		return result, err
	}
	output, err := readToolOutput(request.LogDir, executionResult)
	if err != nil {
		result.Partial = true
		result.Warnings = []string{boundedToolWarning("optional tshark summary output was unavailable")}
		return result, err
	}
	parsed, err := ParseTSharkSummary(profile, result.Version, request.SourceSHA256, output)
	if err != nil {
		result.Partial = true
		result.Warnings = []string{boundedToolWarning("optional tshark summary output could not be parsed")}
		return result, err
	}
	result.Observations = parsed.Observations
	result.Partial = parsed.Partial
	if result.Version == "" {
		result.Partial = true
		result.Warnings = []string{boundedToolWarning("optional tshark version is unknown")}
	}
	return result, nil
}

// ParseTSharkSummary parses bounded tabular or section-oriented output.
func ParseTSharkSummary(profile TSharkProfile, version, sourceHash string, output []byte) (TSharkSummary, error) {
	result := TSharkSummary{Profile: profile, Version: boundedToolValue(sanitizeToolText(version))}
	if _, ok := tsharkProfileFields(profile); !ok {
		return result, parserError("tshark profile is unsupported", nil)
	}
	if len(output) > maxToolParseBytes {
		result.Partial = true
		return result, parserError("tshark output exceeds the parser bound", nil)
	}
	fields, _ := tsharkProfileFields(profile)
	lines := strings.Split(string(output), "\n")
	for index, line := range lines {
		if index >= maxTSharkRows {
			result.Partial = true
			break
		}
		if len(result.Observations) >= maxToolObservation {
			result.Partial = true
			break
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(fields) > 1 {
			if len(parts) == 1 {
				markTSharkPartial(&result, "malformed tshark tabular row")
				continue
			}
			if len(parts) != len(fields) {
				markTSharkPartial(&result, "tshark tabular row has an unexpected field count")
				if len(parts) > len(fields) {
					parts = parts[:len(fields)]
				}
			}
		}
		for fieldIndex, value := range parts {
			if fieldIndex >= len(fields) || strings.TrimSpace(value) == "" {
				continue
			}
			value, truncated := sanitizeTSharkValue(value)
			if value == "" {
				continue
			}
			if truncated {
				result.Partial = true
			}
			result.Observations = append(result.Observations, ToolObservation{ToolID: ToolTShark, Method: "tshark." + string(profile), Version: result.Version, SourceSHA256: boundedToolValue(sanitizeToolText(sourceHash)), Kind: "tshark-summary", Name: fields[fieldIndex], Value: boundedToolValue(value), Location: "row=" + boundedInteger(int64(index)), Confidence: core.ConfidenceLow, VerificationState: core.VerificationHeuristic})
			if len(result.Observations) >= maxToolObservation {
				result.Partial = true
				break
			}
		}
	}
	if result.Partial {
		for index := range result.Observations {
			result.Observations[index].Partial = true
		}
	}
	return result, nil
}

func markTSharkPartial(result *TSharkSummary, warning string) {
	result.Partial = true
	if len(result.Warnings) < maxTSharkWarnings {
		result.Warnings = append(result.Warnings, boundedToolWarning(warning))
	}
}

func sanitizeTSharkValue(value string) (string, bool) {
	value = tsharkURLCredentials.ReplaceAllString(value, "$1[REDACTED]@")
	sanitized := sanitizeToolText(value)
	return sanitized, len(sanitized) >= maxToolValueBytes && len(value) > maxToolValueBytes
}

func allTSharkProfiles() []TSharkProfile {
	return []TSharkProfile{TSharkPacketFields, TSharkProtocolHierarchy, TSharkTCPConversations, TSharkHTTPDNS, TSharkObjectIndicators}
}

func tsharkProfileFields(profile TSharkProfile) ([]string, bool) {
	switch profile {
	case TSharkPacketFields:
		return []string{"frame.number", "frame.time_epoch", "protocol", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "info"}, true
	case TSharkProtocolHierarchy:
		return []string{"hierarchy"}, true
	case TSharkTCPConversations:
		return []string{"conversations"}, true
	case TSharkHTTPDNS:
		return []string{"frame.number", "protocol", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "http.method", "http.host", "http.uri", "dns.name", "dns.address"}, true
	case TSharkObjectIndicators:
		return []string{"frame.number", "http.uri", "http.content_type", "http.content_length"}, true
	default:
		return nil, false
	}
}

func tsharkProfileArguments(profile TSharkProfile, inputPath string) ([]string, error) {
	if inputPath == "" {
		return nil, toolInvalid("tshark input path is required", nil)
	}
	switch profile {
	case TSharkPacketFields:
		return []string{"-r", inputPath, "-T", "fields", "-E", "separator=\t", "-e", "frame.number", "-e", "frame.time_epoch", "-e", "_ws.col.Protocol", "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst", "-e", "tcp.dstport", "-e", "_ws.col.Info"}, nil
	case TSharkProtocolHierarchy:
		return []string{"-r", inputPath, "-q", "-z", "io,phs"}, nil
	case TSharkTCPConversations:
		return []string{"-r", inputPath, "-q", "-z", "conv,tcp"}, nil
	case TSharkHTTPDNS:
		return []string{"-r", inputPath, "-Y", "http.request || dns", "-T", "fields", "-E", "separator=\t", "-e", "frame.number", "-e", "_ws.col.Protocol", "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst", "-e", "tcp.dstport", "-e", "http.request.method", "-e", "http.host", "-e", "http.request.uri", "-e", "dns.qry.name", "-e", "dns.a"}, nil
	case TSharkObjectIndicators:
		return []string{"-r", inputPath, "-Y", "http.request || http.response", "-T", "fields", "-E", "separator=\t", "-e", "frame.number", "-e", "http.request.uri", "-e", "http.content_type", "-e", "http.content_length"}, nil
	default:
		return nil, toolInvalid("tshark profile is unsupported", nil)
	}
}
