package forensic

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestBuildTSharkSummaryRequestUsesFixedProfiles(t *testing.T) {
	path := makeExecutable(t)
	input := filepath.Join(t.TempDir(), "capture.pcap")
	request := ToolRequest{ToolID: ToolTShark, Executable: path, InputPath: input, SourceSHA256: captureHash, WorkingDir: t.TempDir(), LogDir: privateTestDir(t)}
	for _, profile := range allTSharkProfiles() {
		built, err := BuildTSharkSummaryRequest(NewToolInventory(), request, profile)
		if err != nil {
			t.Fatalf("profile %s error = %v", profile, err)
		}
		joined := strings.Join(built.Args, "\x00")
		if !strings.Contains(joined, input) || strings.Contains(joined, "sh -c") || strings.Contains(joined, "--export") || strings.Contains(joined, "-i") {
			t.Fatalf("profile %s args = %#v, want fixed read-only capture args", profile, built.Args)
		}
	}
	objectArgs, err := tsharkProfileArguments(TSharkObjectIndicators, input)
	if err != nil || strings.Contains(strings.Join(objectArgs, "\x00"), "http.file_data") {
		t.Fatalf("object profile args = %#v, error = %v, want indicator-only fields", objectArgs, err)
	}
}

func TestParseTSharkSummaryIsBoundedSanitizedAndProvenanced(t *testing.T) {
	output := []byte("1\t0.1\tTCP\t10.0.0.1\t1234\t10.0.0.2\t80\tAuthorization: Bearer secret\n")
	result, err := ParseTSharkSummary(TSharkPacketFields, "TShark 4", captureHash, output)
	if err != nil || len(result.Observations) == 0 || result.Observations[0].SourceSHA256 != captureHash || strings.Contains(outputString(result), "secret") {
		t.Fatalf("tshark parse = %#v, error = %v", result, err)
	}
	if _, err := ParseTSharkSummary(TSharkProfile("unknown"), "", captureHash, nil); err == nil || core.KindOf(err) != core.Parser {
		t.Fatalf("unknown profile error = %v, want parser error", err)
	}
	if _, err := ParseTSharkSummary(TSharkPacketFields, "", captureHash, make([]byte, maxToolParseBytes+1)); err == nil || core.KindOf(err) != core.Parser {
		t.Fatalf("oversized tshark output error = %v, want parser error", err)
	}
	urlResult, err := ParseTSharkSummary(TSharkHTTPDNS, "TShark 4", captureHash, []byte("1\tHTTP\t10.0.0.1\t80\t10.0.0.2\t8080\tGET\thttp://user:pass@example.test/path\t/\t\t\n"))
	if err != nil || strings.Contains(outputString(urlResult), "user") || strings.Contains(outputString(urlResult), "pass") {
		t.Fatalf("URL credential redaction = %#v, error = %v", urlResult, err)
	}
	largeValue := strings.Repeat("A", maxToolValueBytes+1)
	truncated, err := ParseTSharkSummary(TSharkPacketFields, "TShark 4", captureHash, []byte(largeValue+"\t0\tTCP\n"))
	if err != nil || !truncated.Partial || len(truncated.Observations) == 0 || len(truncated.Observations[0].Value) > maxToolValueBytes {
		t.Fatalf("field truncation = %#v, error = %v, want bounded partial result", truncated, err)
	}
	malformed, err := ParseTSharkSummary(TSharkPacketFields, "TShark 4", captureHash, []byte("1\n"))
	if err != nil || !malformed.Partial || len(malformed.Observations) != 0 || len(malformed.Warnings) == 0 {
		t.Fatalf("malformed tshark row = %#v, error = %v, want partial warning without false observation", malformed, err)
	}
	extra, err := ParseTSharkSummary(TSharkPacketFields, "TShark 4", captureHash, []byte("1\t0.1\tTCP\t10.0.0.1\t1234\t10.0.0.2\t80\tinfo\textra\n"))
	if err != nil || !extra.Partial || len(extra.Observations) != 8 || len(extra.Warnings) == 0 {
		t.Fatalf("schema-drifted tshark row = %#v, error = %v, want bounded partial warning", extra, err)
	}
}

func TestRunTSharkSummaryAndNativeFirstFallback(t *testing.T) {
	executable := makeExecutable(t)
	input := filepath.Join(t.TempDir(), "capture.pcap")
	if err := os.WriteFile(input, pcapFixture(binaryLittleEndian(), []byte{0xd4, 0xc3, 0xb2, 0xa1}, 1, 4), 0o600); err != nil {
		t.Fatalf("write capture: %v", err)
	}
	request := ToolRequest{ToolID: ToolTShark, Executable: executable, InputPath: input, SourceSHA256: captureHash, Version: "TShark 4", WorkingDir: t.TempDir(), LogDir: privateTestDir(t)}
	runner := &recordingToolRunner{stdout: []byte("1\t0.1\tTCP\t10.0.0.1\t1234\t10.0.0.2\t80\trequest\n")}
	summary, err := RunTSharkSummary(context.Background(), runner, request, TSharkPacketFields)
	if err != nil || len(summary.Observations) == 0 || summary.Partial {
		t.Fatalf("RunTSharkSummary() = %#v, error = %v", summary, err)
	}
	analysis, err := AnalyzeCaptureFile(context.Background(), input, captureHash, CaptureLimits{}, runner, request, []TSharkProfile{TSharkPacketFields})
	if err != nil || analysis.Native.Format != CaptureFormatPCAP || len(analysis.TShark) != 1 {
		t.Fatalf("AnalyzeCaptureFile() = %#v, error = %v", analysis, err)
	}
	failing := &recordingToolRunner{err: core.NewError(core.Timeout, "tshark", "timed out", nil, true)}
	fallback, err := AnalyzeCaptureFile(context.Background(), input, captureHash, CaptureLimits{}, failing, request, []TSharkProfile{TSharkPacketFields})
	if err != nil || fallback.Native.Format != CaptureFormatPCAP || !fallback.Native.Partial || len(fallback.Native.Warnings) == 0 || len(fallback.TShark) != 0 {
		t.Fatalf("fallback = %#v, error = %v, want native metadata and warning", fallback, err)
	}
}

func TestRunTSharkSummaryRejectsUnsupportedVersion(t *testing.T) {
	request := ToolRequest{ToolID: ToolTShark, Executable: makeExecutable(t), InputPath: filepath.Join(t.TempDir(), "capture.pcap"), Version: "ancient", WorkingDir: t.TempDir(), LogDir: privateTestDir(t)}
	runner := &recordingToolRunner{stdout: []byte("ignored")}
	result, err := RunTSharkSummary(context.Background(), runner, request, TSharkPacketFields)
	if err == nil || core.KindOf(err) != core.UnsupportedInput || !result.Partial || runner.request.Executable != "" {
		t.Fatalf("unsupported version result = %#v, error = %v", result, err)
	}
}

func outputString(result TSharkSummary) string {
	var values []string
	for _, observation := range result.Observations {
		values = append(values, observation.Value)
	}
	return strings.Join(values, "\n")
}

func binaryLittleEndian() binary.ByteOrder { return binary.LittleEndian }
