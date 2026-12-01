package forensic

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const captureHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParsePCAPLittleAndBigEndian(t *testing.T) {
	for _, test := range []struct {
		name  string
		order binary.ByteOrder
		magic []byte
	}{
		{name: "little", order: binary.LittleEndian, magic: []byte{0xd4, 0xc3, 0xb2, 0xa1}},
		{name: "big", order: binary.BigEndian, magic: []byte{0xa1, 0xb2, 0xc3, 0xd4}},
	} {
		t.Run(test.name, func(t *testing.T) {
			capture := pcapFixture(test.order, test.magic, 1, 4)
			result, err := ParseCaptureBytes(context.Background(), capture, captureHash, CaptureLimits{MaxBytes: int64(len(capture)), MaxPackets: 4, MaxPacketBytes: 64, MaxInterfaces: 4, MaxObservations: 16})
			if err != nil || result.Format != CaptureFormatPCAP || result.ByteOrder != test.name || result.PacketCount != 1 || result.Snaplen != 64 || result.LinkType != 1 || result.Packets[0].CapturedBytes != 4 || result.SourceSHA256 != captureHash {
				t.Fatalf("ParseCapture() = %#v, error = %v", result, err)
			}
			if result.FirstTimestamp.IsZero() || result.Packets[0].Offset != pcapGlobalHeaderBytes {
				t.Fatalf("packet provenance = %#v, want timestamp and global-header offset", result.Packets[0])
			}
		})
	}
}

func TestParsePCAPNanoAndBounds(t *testing.T) {
	capture := pcapNanoFixture()
	result, err := ParseCaptureBytes(context.Background(), capture, captureHash, CaptureLimits{MaxBytes: int64(len(capture)), MaxPackets: 1, MaxPacketBytes: 64, MaxInterfaces: 4, MaxObservations: 16})
	if err != nil || result.PacketCount != 1 || result.Packets[0].Timestamp.Nanosecond() != 123456789 {
		t.Fatalf("nano ParseCapture() = %#v, error = %v", result, err)
	}
	limited, err := ParseCaptureBytes(context.Background(), capture, captureHash, CaptureLimits{MaxBytes: int64(len(capture)), MaxPackets: 4, MaxPacketBytes: 64, MaxInterfaces: 4, MaxObservations: 16})
	if err != nil || limited.Partial {
		t.Fatalf("single packet at limit = %#v, error = %v, want complete", limited, err)
	}
	if _, err := ParseCaptureBytes(context.Background(), capture, captureHash, CaptureLimits{MaxBytes: int64(len(capture) - 1), MaxPackets: 4, MaxPacketBytes: 64, MaxInterfaces: 4, MaxObservations: 16}); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("oversized capture error = %v, want invalid input", err)
	}
	originalTooLarge := pcapFixture(binary.LittleEndian, []byte{0xd4, 0xc3, 0xb2, 0xa1}, 1, 4)
	put32At(originalTooLarge, binary.LittleEndian, pcapGlobalHeaderBytes+12, 65)
	if result, err := ParseCaptureBytes(context.Background(), originalTooLarge, captureHash, CaptureLimits{MaxBytes: int64(len(originalTooLarge)), MaxPackets: 4, MaxPacketBytes: 64, MaxInterfaces: 4, MaxObservations: 16}); err == nil || !result.Partial || core.KindOf(err) != core.Parser {
		t.Fatalf("oversized original PCAP length = %#v, error = %v, want parser error", result, err)
	}
}

func TestParsePCAPNGAndMalformed(t *testing.T) {
	capture := pcapNGFixture()
	result, err := ParseCaptureBytes(context.Background(), capture, captureHash, CaptureLimits{MaxBytes: int64(len(capture)), MaxPackets: 4, MaxPacketBytes: 1024, MaxInterfaces: 4, MaxObservations: 32})
	if err != nil || result.Format != CaptureFormatPCAPNG || result.ByteOrder != "little" || result.InterfaceCount != 1 || result.PacketCount != 1 || result.Packets[0].InterfaceID != 0 {
		t.Fatalf("PCAPNG ParseCapture() = %#v, error = %v", result, err)
	}
	truncated := capture[:len(capture)-2]
	partial, err := ParseCaptureBytes(context.Background(), truncated, captureHash, CaptureLimits{MaxBytes: int64(len(capture)), MaxPackets: 4, MaxPacketBytes: 1024, MaxInterfaces: 4, MaxObservations: 32})
	if err == nil || !partial.Partial || core.KindOf(err) != core.Parser {
		t.Fatalf("truncated PCAPNG = %#v, error = %v, want partial parser error", partial, err)
	}
}

func TestPCAPNGStructuralValidationAndTimestampResolution(t *testing.T) {
	badSection := append([]byte(nil), pcapNGFixture()...)
	badSection[24] = 0
	if result, err := ParseCaptureBytes(context.Background(), badSection, captureHash, CaptureLimits{}); err == nil || !result.Partial || core.KindOf(err) != core.Parser {
		t.Fatalf("bad section trailer = %#v, error = %v, want parser error", result, err)
	}

	simple := pcapNGSimpleFixture()
	result, err := ParseCaptureBytes(context.Background(), simple, captureHash, CaptureLimits{})
	if err != nil || result.PacketCount != 1 || result.Packets[0].CapturedBytes != 3 {
		t.Fatalf("simple packet = %#v, error = %v, want three-byte packet without padding", result, err)
	}

	unknownInterface := append([]byte(nil), pcapNGFixture()...)
	put32At(unknownInterface, binary.LittleEndian, 56, 2)
	if result, err := ParseCaptureBytes(context.Background(), unknownInterface, captureHash, CaptureLimits{}); err == nil || !result.Partial || core.KindOf(err) != core.Parser {
		t.Fatalf("unknown interface = %#v, error = %v, want parser error", result, err)
	}

	resolution := pcapNGResolutionFixture()
	result, err = ParseCaptureBytes(context.Background(), resolution, captureHash, CaptureLimits{})
	if err != nil || result.PacketCount != 1 || result.Packets[0].Timestamp.Nanosecond() != 1 || result.Interfaces[0].TimestampResolutionBase != 10 || result.Interfaces[0].TimestampResolutionPower != 9 {
		t.Fatalf("timestamp resolution = %#v, error = %v, want one nanosecond", result, err)
	}
	overflow := append([]byte(nil), resolution...)
	overflow[48] = 0
	put32At(overflow, binary.LittleEndian, 72, ^uint32(0))
	put32At(overflow, binary.LittleEndian, 76, ^uint32(0))
	if result, err := ParseCaptureBytes(context.Background(), overflow, captureHash, CaptureLimits{}); err == nil || !result.Partial || core.KindOf(err) != core.Parser {
		t.Fatalf("timestamp overflow = %#v, error = %v, want parser error", result, err)
	}
	originalTooLarge := append([]byte(nil), pcapNGFixture()...)
	put32At(originalTooLarge, binary.LittleEndian, 72, 1025)
	if result, err := ParseCaptureBytes(context.Background(), originalTooLarge, captureHash, CaptureLimits{MaxBytes: int64(len(originalTooLarge)), MaxPackets: 4, MaxPacketBytes: 1024, MaxInterfaces: 4, MaxObservations: 32}); err == nil || !result.Partial || core.KindOf(err) != core.Parser {
		t.Fatalf("oversized original PCAPNG length = %#v, error = %v, want parser error", result, err)
	}
}

func TestParseCaptureCancellationAndInvalidInput(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := ParseCaptureBytes(ctx, pcapFixture(binary.LittleEndian, []byte{0xd4, 0xc3, 0xb2, 0xa1}, 1, 4), captureHash, CaptureLimits{})
	if err == nil || core.KindOf(err) != core.Cancelled || result.Format != "" {
		t.Fatalf("cancelled ParseCapture() = %#v, error = %v", result, err)
	}
	if _, err := ParseCaptureBytes(context.Background(), []byte("not-a-capture"), captureHash, CaptureLimits{}); err == nil || core.KindOf(err) != core.UnsupportedInput {
		t.Fatalf("unsupported capture error = %v, want unsupported input", err)
	}
}

func pcapFixture(order binary.ByteOrder, magic []byte, packetCount uint32, payloadLen int) []byte {
	buffer := bytes.NewBuffer(nil)
	buffer.Write(magic)
	put16(buffer, order, 2)
	put16(buffer, order, 4)
	put32(buffer, order, 0)
	put32(buffer, order, 0)
	put32(buffer, order, 64)
	put32(buffer, order, 1)
	for index := uint32(0); index < packetCount; index++ {
		put32(buffer, order, index+1)
		put32(buffer, order, 2)
		put32(buffer, order, uint32(payloadLen))
		put32(buffer, order, uint32(payloadLen))
		buffer.Write(bytes.Repeat([]byte{'A' + byte(index)}, payloadLen))
	}
	return buffer.Bytes()
}

func pcapNanoFixture() []byte {
	buffer := bytes.NewBuffer(nil)
	order := binary.LittleEndian
	buffer.Write([]byte{0x4d, 0x3c, 0xb2, 0xa1})
	put16(buffer, order, 2)
	put16(buffer, order, 4)
	put32(buffer, order, 0)
	put32(buffer, order, 0)
	put32(buffer, order, 64)
	put32(buffer, order, 1)
	put32(buffer, order, 1)
	put32(buffer, order, 123456789)
	put32(buffer, order, 1)
	put32(buffer, order, 1)
	buffer.WriteByte('X')
	return buffer.Bytes()
}

func pcapNGFixture() []byte {
	order := binary.LittleEndian
	buffer := bytes.NewBuffer(nil)
	put32(buffer, order, 0x0A0D0D0A)
	put32(buffer, order, 28)
	put32(buffer, order, 0x1A2B3C4D)
	put16(buffer, order, 1)
	put16(buffer, order, 0)
	put64(buffer, order, uint64(0xffffffffffffffff))
	put32(buffer, order, 28)
	put32(buffer, order, 1)
	put32(buffer, order, 20)
	put16(buffer, order, 1)
	put16(buffer, order, 0)
	put32(buffer, order, 64)
	put32(buffer, order, 20)
	put32(buffer, order, 6)
	put32(buffer, order, 36)
	put32(buffer, order, 0)
	put32(buffer, order, 0)
	put32(buffer, order, 1000000)
	put32(buffer, order, 4)
	put32(buffer, order, 4)
	buffer.Write([]byte("DATA"))
	put32(buffer, order, 36)
	return buffer.Bytes()
}

func pcapNGSimpleFixture() []byte {
	order := binary.LittleEndian
	buffer := bytes.NewBuffer(nil)
	put32(buffer, order, 0x0A0D0D0A)
	put32(buffer, order, 28)
	put32(buffer, order, 0x1A2B3C4D)
	put16(buffer, order, 1)
	put16(buffer, order, 0)
	put64(buffer, order, uint64(0xffffffffffffffff))
	put32(buffer, order, 28)
	put32(buffer, order, 3)
	put32(buffer, order, 20)
	put32(buffer, order, 3)
	buffer.Write([]byte("ABC"))
	buffer.WriteByte(0)
	put32(buffer, order, 20)
	return buffer.Bytes()
}

func pcapNGResolutionFixture() []byte {
	order := binary.LittleEndian
	buffer := bytes.NewBuffer(nil)
	put32(buffer, order, 0x0A0D0D0A)
	put32(buffer, order, 28)
	put32(buffer, order, 0x1A2B3C4D)
	put16(buffer, order, 1)
	put16(buffer, order, 0)
	put64(buffer, order, uint64(0xffffffffffffffff))
	put32(buffer, order, 28)
	put32(buffer, order, 1)
	put32(buffer, order, 32)
	put16(buffer, order, 1)
	put16(buffer, order, 0)
	put32(buffer, order, 64)
	put16(buffer, order, 9)
	put16(buffer, order, 1)
	buffer.WriteByte(9)
	buffer.Write([]byte{0, 0, 0})
	put16(buffer, order, 0)
	put16(buffer, order, 0)
	put32(buffer, order, 32)
	put32(buffer, order, 6)
	put32(buffer, order, 32)
	put32(buffer, order, 0)
	put32(buffer, order, 0)
	put32(buffer, order, 1)
	put32(buffer, order, 0)
	put32(buffer, order, 0)
	put32(buffer, order, 32)
	return buffer.Bytes()
}

func put32At(buffer []byte, order binary.ByteOrder, offset int, value uint32) {
	order.PutUint32(buffer[offset:offset+4], value)
}

func put16(buffer *bytes.Buffer, order binary.ByteOrder, value uint16) {
	var b [2]byte
	order.PutUint16(b[:], value)
	buffer.Write(b[:])
}
func put32(buffer *bytes.Buffer, order binary.ByteOrder, value uint32) {
	var b [4]byte
	order.PutUint32(b[:], value)
	buffer.Write(b[:])
}
func put64(buffer *bytes.Buffer, order binary.ByteOrder, value uint64) {
	var b [8]byte
	order.PutUint64(b[:], value)
	buffer.Write(b[:])
}

func TestCaptureWarningsAreBounded(t *testing.T) {
	result := CaptureMetadata{}
	for index := 0; index < maxCaptureWarnings+20; index++ {
		addCaptureWarning(&result, strings.Repeat("x", maxToolWarningBytes+10))
	}
	if len(result.Warnings) != maxCaptureWarnings || len(result.Warnings[0]) > maxToolWarningBytes {
		t.Fatalf("warnings = %d/%d, want bounded warnings", len(result.Warnings), len(result.Warnings[0]))
	}
}
