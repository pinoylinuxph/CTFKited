package forensic

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	pcapGlobalHeaderBytes    = 24
	pcapRecordHeaderBytes    = 16
	pcapngBlockHeaderBytes   = 8
	pcapngSectionHeaderBytes = 28
	pcapngByteOrderMagic     = uint32(0x1A2B3C4D)
	maxCaptureBytes          = int64(512 * 1024 * 1024)
	maxCapturePackets        = 100000
	maxCapturePacketBytes    = int64(16 * 1024 * 1024)
	maxCaptureInterfaces     = 256
	maxCaptureWarnings       = 128
	maxCaptureObservations   = 4096
)

// CaptureLimits bounds one native capture parse.
type CaptureLimits struct {
	MaxBytes        int64
	MaxPackets      int64
	MaxPacketBytes  int64
	MaxInterfaces   int
	MaxObservations int
}

// DefaultCaptureLimits returns conservative native capture limits.
func DefaultCaptureLimits() CaptureLimits {
	return CaptureLimits{
		MaxBytes:        maxCaptureBytes,
		MaxPackets:      maxCapturePackets,
		MaxPacketBytes:  maxCapturePacketBytes,
		MaxInterfaces:   maxCaptureInterfaces,
		MaxObservations: maxCaptureObservations,
	}
}

// CaptureFormat identifies one supported capture container.
type CaptureFormat string

const (
	CaptureFormatPCAP   CaptureFormat = "pcap"
	CaptureFormatPCAPNG CaptureFormat = "pcapng"
)

// CaptureInterface is bounded link-layer metadata from a capture.
type CaptureInterface struct {
	Index                    int    `json:"index"`
	LinkType                 uint32 `json:"link_type"`
	Snaplen                  uint32 `json:"snaplen"`
	Name                     string `json:"name,omitempty"`
	TimestampResolutionBase  uint8  `json:"timestamp_resolution_base,omitempty"`
	TimestampResolutionPower uint8  `json:"timestamp_resolution_power,omitempty"`
}

// CapturePacket is bounded packet metadata; payload bytes are never retained.
type CapturePacket struct {
	Index         int64     `json:"index"`
	InterfaceID   int       `json:"interface_id"`
	Offset        int64     `json:"offset"`
	CapturedBytes uint32    `json:"captured_bytes"`
	OriginalBytes uint32    `json:"original_bytes"`
	Timestamp     time.Time `json:"timestamp"`
}

// CaptureObservation is additive, low-confidence evidence from a capture.
type CaptureObservation struct {
	SourceSHA256      string                  `json:"source_sha256,omitempty"`
	Method            string                  `json:"method"`
	Kind              string                  `json:"kind"`
	Name              string                  `json:"name,omitempty"`
	Value             string                  `json:"value,omitempty"`
	Location          string                  `json:"location,omitempty"`
	Confidence        core.Confidence         `json:"confidence"`
	VerificationState core.VerificationStatus `json:"verification_status"`
	Partial           bool                    `json:"partial,omitempty"`
}

// CaptureMetadata is the bounded native result for one PCAP/PCAPNG input.
type CaptureMetadata struct {
	SourceSHA256   string               `json:"source_sha256,omitempty"`
	Format         CaptureFormat        `json:"format"`
	ByteOrder      string               `json:"byte_order"`
	Version        string               `json:"version"`
	Snaplen        uint32               `json:"snaplen,omitempty"`
	LinkType       uint32               `json:"link_type,omitempty"`
	PacketCount    int64                `json:"packet_count"`
	InterfaceCount int                  `json:"interface_count"`
	FirstTimestamp time.Time            `json:"first_timestamp,omitempty"`
	LastTimestamp  time.Time            `json:"last_timestamp,omitempty"`
	Interfaces     []CaptureInterface   `json:"interfaces,omitempty"`
	Packets        []CapturePacket      `json:"packets,omitempty"`
	Observations   []CaptureObservation `json:"observations,omitempty"`
	Warnings       []string             `json:"warnings,omitempty"`
	Partial        bool                 `json:"partial,omitempty"`
}

// ParseCaptureFile parses one already-resolved local capture file.
func ParseCaptureFile(ctx context.Context, path, sourceHash string, limits CaptureLimits) (CaptureMetadata, error) {
	var result CaptureMetadata
	if path == "" {
		return result, invalidInput("the capture path is required", nil)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return result, invalidInput("the capture cannot be inspected", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return result, unsupportedInput("the capture must be a regular file", nil)
	}
	file, err := os.Open(path)
	if err != nil {
		return result, invalidInput("the capture cannot be opened", err)
	}
	defer file.Close()
	return ParseCapture(ctx, file, sourceHash, limits)
}

// ParseCaptureBytes parses a bounded harmless in-memory capture fixture.
func ParseCaptureBytes(ctx context.Context, data []byte, sourceHash string, limits CaptureLimits) (CaptureMetadata, error) {
	return ParseCapture(ctx, bytes.NewReader(data), sourceHash, limits)
}

// ParseCapture parses classic PCAP or PCAPNG metadata from a seekable reader.
// Packet payloads are skipped and never retained.
func ParseCapture(ctx context.Context, reader io.ReadSeeker, sourceHash string, limits CaptureLimits) (CaptureMetadata, error) {
	var result CaptureMetadata
	if ctx == nil {
		return result, invalidInput("a context is required", nil)
	}
	if reader == nil {
		return result, invalidInput("a capture reader is required", nil)
	}
	limits = normalizeCaptureLimits(limits)
	if err := validateCaptureLimits(limits); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, cancellationError(err)
	}
	if _, err := reader.Seek(0, io.SeekStart); err != nil {
		return result, invalidInput("the capture cannot be rewound", err)
	}
	end, err := reader.Seek(0, io.SeekEnd)
	if err != nil || end < 0 {
		return result, invalidInput("the capture size cannot be read", err)
	}
	if end > limits.MaxBytes {
		return result, invalidInput("the capture exceeds the configured size limit", nil)
	}
	if _, err := reader.Seek(0, io.SeekStart); err != nil {
		return result, invalidInput("the capture cannot be rewound", err)
	}
	result.SourceSHA256 = boundedText(sourceHash, maxToolHashBytes)
	var magic [4]byte
	if _, err := readCaptureFull(ctx, reader, magic[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return result, parserError("the capture header is empty", nil)
		}
		return result, captureReadError(err)
	}
	switch {
	case isPCAPMagic(magic[:]):
		return parsePCAP(ctx, reader, magic[:], result, limits)
	case bytes.Equal(magic[:], []byte{0x0a, 0x0d, 0x0d, 0x0a}):
		return parsePCAPNG(ctx, reader, magic[:], result, limits)
	default:
		return result, unsupportedInput("the input is not a supported PCAP or PCAPNG capture", nil)
	}
}

func normalizeCaptureLimits(limits CaptureLimits) CaptureLimits {
	defaults := DefaultCaptureLimits()
	if limits.MaxBytes == 0 {
		limits.MaxBytes = defaults.MaxBytes
	}
	if limits.MaxPackets == 0 {
		limits.MaxPackets = defaults.MaxPackets
	}
	if limits.MaxPacketBytes == 0 {
		limits.MaxPacketBytes = defaults.MaxPacketBytes
	}
	if limits.MaxInterfaces == 0 {
		limits.MaxInterfaces = defaults.MaxInterfaces
	}
	if limits.MaxObservations == 0 {
		limits.MaxObservations = defaults.MaxObservations
	}
	return limits
}

func validateCaptureLimits(limits CaptureLimits) error {
	if limits.MaxBytes <= 0 || limits.MaxBytes > maxCaptureBytes || limits.MaxPackets <= 0 || limits.MaxPackets > maxCapturePackets || limits.MaxPacketBytes <= 0 || limits.MaxPacketBytes > maxCapturePacketBytes || limits.MaxInterfaces <= 0 || limits.MaxInterfaces > maxCaptureInterfaces || limits.MaxObservations <= 0 || limits.MaxObservations > maxCaptureObservations {
		return invalidInput("capture limits are outside the supported bounds", nil)
	}
	return nil
}

func isPCAPMagic(magic []byte) bool {
	return bytes.Equal(magic, []byte{0xd4, 0xc3, 0xb2, 0xa1}) || bytes.Equal(magic, []byte{0xa1, 0xb2, 0xc3, 0xd4}) || bytes.Equal(magic, []byte{0x4d, 0x3c, 0xb2, 0xa1}) || bytes.Equal(magic, []byte{0xa1, 0xb2, 0x3c, 0x4d})
}

func parsePCAP(ctx context.Context, reader io.Reader, magic []byte, result CaptureMetadata, limits CaptureLimits) (CaptureMetadata, error) {
	result.Format = CaptureFormatPCAP
	result.Version = "2.4"
	order, nano := pcapOrder(magic)
	if order == nil {
		return result, unsupportedInput("the PCAP byte order is unsupported", nil)
	}
	result.ByteOrder = byteOrderName(order)
	var header [20]byte
	if _, err := readCaptureFull(ctx, reader, header[:]); err != nil {
		result.Partial = true
		return result, captureReadError(err)
	}
	major, minor := order.Uint16(header[0:2]), order.Uint16(header[2:4])
	if major != 2 || minor != 4 {
		result.Partial = true
		return result, unsupportedInput("the PCAP version is unsupported", nil)
	}
	result.Snaplen, result.LinkType = order.Uint32(header[12:16]), order.Uint32(header[16:20])
	if result.Snaplen == 0 || int64(result.Snaplen) > limits.MaxPacketBytes {
		result.Partial = true
		return result, invalidInput("the PCAP snaplen exceeds the capture limit", nil)
	}
	appendCaptureObservation(&result, "pcap.header", "format", string(result.Format), "offset=0", false, limits)
	appendCaptureObservation(&result, "pcap.header", "snaplen", fmt.Sprint(result.Snaplen), "offset=16", false, limits)
	appendCaptureObservation(&result, "pcap.header", "link_type", fmt.Sprint(result.LinkType), "offset=20", false, limits)
	var offset int64 = pcapGlobalHeaderBytes
	for result.PacketCount < limits.MaxPackets {
		if err := ctx.Err(); err != nil {
			result.Partial = true
			return result, cancellationError(err)
		}
		var record [pcapRecordHeaderBytes]byte
		n, err := readCaptureSome(ctx, reader, record[:])
		if err != nil && errors.Is(err, io.EOF) && n == 0 {
			return result, nil
		}
		if err != nil {
			result.Partial = true
			return result, captureReadError(err)
		}
		incl, orig := order.Uint32(record[8:12]), order.Uint32(record[12:16])
		if incl > result.Snaplen || int64(incl) > limits.MaxPacketBytes || int64(orig) > limits.MaxPacketBytes || orig < incl {
			result.Partial = true
			return result, parserError("the PCAP packet lengths are invalid", nil)
		}
		seconds, fraction := order.Uint32(record[0:4]), order.Uint32(record[4:8])
		if (!nano && fraction >= 1000000) || (nano && fraction >= 1000000000) {
			result.Partial = true
			return result, parserError("the PCAP timestamp fraction is invalid", nil)
		}
		timestamp := time.Unix(int64(seconds), fractionNanos(fraction, nano)).UTC()
		packet := CapturePacket{Index: result.PacketCount, Offset: offset, CapturedBytes: incl, OriginalBytes: orig, Timestamp: timestamp}
		result.Packets = append(result.Packets, packet)
		result.PacketCount++
		updateCaptureTimes(&result, timestamp)
		if result.PacketCount <= int64(limits.MaxObservations) {
			appendCaptureObservation(&result, "pcap.packet", "packet", fmt.Sprint(packet.Index), fmt.Sprintf("offset=%d", offset), false, limits)
		}
		if err := skipCaptureBytes(ctx, reader, int64(incl)); err != nil {
			result.Partial = true
			return result, captureReadError(err)
		}
		offset += pcapRecordHeaderBytes + int64(incl)
	}
	result.Partial = true
	addCaptureWarning(&result, "capture packet limit reached")
	return result, nil
}

func pcapOrder(magic []byte) (binary.ByteOrder, bool) {
	switch {
	case bytes.Equal(magic, []byte{0xd4, 0xc3, 0xb2, 0xa1}):
		return binary.LittleEndian, false
	case bytes.Equal(magic, []byte{0xa1, 0xb2, 0xc3, 0xd4}):
		return binary.BigEndian, false
	case bytes.Equal(magic, []byte{0x4d, 0x3c, 0xb2, 0xa1}):
		return binary.LittleEndian, true
	case bytes.Equal(magic, []byte{0xa1, 0xb2, 0x3c, 0x4d}):
		return binary.BigEndian, true
	default:
		return nil, false
	}
}

func parsePCAPNG(ctx context.Context, reader io.Reader, magic []byte, result CaptureMetadata, limits CaptureLimits) (CaptureMetadata, error) {
	result.Format = CaptureFormatPCAPNG
	result.Version = "1.0"
	var first [8]byte
	if _, err := readCaptureFull(ctx, reader, first[:]); err != nil {
		result.Partial = true
		return result, captureReadError(err)
	}
	if !bytes.Equal(first[4:8], []byte{0x4d, 0x3c, 0x2b, 0x1a}) && !bytes.Equal(first[4:8], []byte{0x1a, 0x2b, 0x3c, 0x4d}) {
		result.Partial = true
		return result, parserError("the PCAPNG byte order marker is invalid", nil)
	}
	var order binary.ByteOrder = binary.LittleEndian
	if bytes.Equal(first[4:8], []byte{0x1a, 0x2b, 0x3c, 0x4d}) {
		order = binary.BigEndian
	}
	result.ByteOrder = byteOrderName(order)
	block := make([]byte, 12)
	copy(block[0:4], magic)
	copy(block[4:8], first[0:4])
	copy(block[8:12], first[4:8])
	total := order.Uint32(block[4:8])
	if total < pcapngSectionHeaderBytes || int64(total) > limits.MaxPacketBytes || total%4 != 0 {
		result.Partial = true
		return result, parserError("the PCAPNG section block length is invalid", nil)
	}
	block = append(block, make([]byte, int(total)-12)...)
	if _, err := readCaptureFull(ctx, reader, block[12:]); err != nil {
		result.Partial = true
		return result, captureReadError(err)
	}
	if err := parsePCAPNGSection(block, order, &result, limits); err != nil {
		result.Partial = true
		return result, err
	}
	if order.Uint32(block[len(block)-4:]) != total {
		result.Partial = true
		return result, parserError("the PCAPNG section trailing block length is invalid", nil)
	}
	appendCaptureObservation(&result, "pcapng.section", "format", string(result.Format), "offset=0", false, limits)
	var offset int64 = int64(total)
	for {
		if err := ctx.Err(); err != nil {
			result.Partial = true
			return result, cancellationError(err)
		}
		header := make([]byte, pcapngBlockHeaderBytes)
		n, err := readCaptureSome(ctx, reader, header)
		if err != nil && errors.Is(err, io.EOF) && n == 0 {
			return result, nil
		}
		if err != nil {
			result.Partial = true
			return result, captureReadError(err)
		}
		blockType, total := order.Uint32(header[0:4]), order.Uint32(header[4:8])
		if total < pcapngBlockHeaderBytes || int64(total) > limits.MaxPacketBytes || total%4 != 0 {
			result.Partial = true
			return result, parserError("the PCAPNG block length is invalid", nil)
		}
		block = append(append([]byte(nil), header...), make([]byte, int(total)-pcapngBlockHeaderBytes)...)
		if _, err := readCaptureFull(ctx, reader, block[8:]); err != nil {
			result.Partial = true
			return result, captureReadError(err)
		}
		if order.Uint32(block[len(block)-4:]) != total {
			result.Partial = true
			return result, parserError("the PCAPNG trailing block length is invalid", nil)
		}
		switch blockType {
		case 0x00000001:
			if err := parsePCAPNGInterface(block, order, &result, limits); err != nil {
				result.Partial = true
				return result, err
			}
		case 0x00000003:
			if err := parsePCAPNGSimplePacket(block, order, &result, offset, limits); err != nil {
				result.Partial = true
				return result, err
			}
		case 0x00000006:
			if err := parsePCAPNGEnhancedPacket(block, order, &result, offset, limits); err != nil {
				result.Partial = true
				return result, err
			}
		case 0x0000000A:
			if err := parsePCAPNGSection(block, order, &result, limits); err != nil {
				result.Partial = true
				return result, err
			}
		}
		offset += int64(total)
		if result.PacketCount >= limits.MaxPackets {
			result.Partial = true
			addCaptureWarning(&result, "capture packet limit reached")
			return result, nil
		}
	}
}

func parsePCAPNGSection(block []byte, order binary.ByteOrder, result *CaptureMetadata, limits CaptureLimits) error {
	if len(block) < pcapngSectionHeaderBytes || order.Uint32(block[8:12]) != pcapngByteOrderMagic {
		return parserError("the PCAPNG section header is invalid", nil)
	}
	major, minor := order.Uint16(block[12:14]), order.Uint16(block[14:16])
	if major != 1 || minor != 0 {
		return unsupportedInput("the PCAPNG version is unsupported", nil)
	}
	result.Version = "1.0"
	return nil
}

func parsePCAPNGInterface(block []byte, order binary.ByteOrder, result *CaptureMetadata, limits CaptureLimits) error {
	if len(block) < 20 {
		return parserError("the PCAPNG interface block is truncated", nil)
	}
	if len(result.Interfaces) >= limits.MaxInterfaces {
		result.Partial = true
		addCaptureWarning(result, "capture interface limit reached")
		return nil
	}
	link, snap := order.Uint16(block[8:10]), order.Uint32(block[12:16])
	if snap == 0 || int64(snap) > limits.MaxPacketBytes {
		return parserError("the PCAPNG interface snaplen exceeds the capture limit", nil)
	}
	resolutionBase, resolutionPower, err := parsePCAPNGInterfaceOptions(block, order)
	if err != nil {
		return err
	}
	result.Interfaces = append(result.Interfaces, CaptureInterface{Index: len(result.Interfaces), LinkType: uint32(link), Snaplen: snap, TimestampResolutionBase: resolutionBase, TimestampResolutionPower: resolutionPower})
	result.InterfaceCount = len(result.Interfaces)
	if result.PacketCount < int64(limits.MaxObservations) {
		appendCaptureObservation(result, "pcapng.interface", "link_type", fmt.Sprint(link), fmt.Sprintf("interface=%d", len(result.Interfaces)-1), false, limits)
	}
	return nil
}

func parsePCAPNGEnhancedPacket(block []byte, order binary.ByteOrder, result *CaptureMetadata, offset int64, limits CaptureLimits) error {
	if len(block) < 32 {
		return parserError("the PCAPNG enhanced packet block is truncated", nil)
	}
	interfaceID := int(order.Uint32(block[8:12]))
	if interfaceID < 0 || interfaceID >= len(result.Interfaces) {
		return parserError("the PCAPNG packet references an unknown interface", nil)
	}
	capLen, origLen := order.Uint32(block[20:24]), order.Uint32(block[24:28])
	if int64(capLen) > limits.MaxPacketBytes || int64(origLen) > limits.MaxPacketBytes || origLen < capLen || 28+int64(capLen) > int64(len(block)-4) {
		return parserError("the PCAPNG packet lengths are invalid", nil)
	}
	if result.PacketCount >= limits.MaxPackets {
		result.Partial = true
		return nil
	}
	ts := uint64(order.Uint32(block[12:16]))<<32 | uint64(order.Uint32(block[16:20]))
	interfaceInfo := result.Interfaces[interfaceID]
	timestamp, err := pcapngTimestamp(ts, interfaceInfo.TimestampResolutionBase, interfaceInfo.TimestampResolutionPower)
	if err != nil {
		return err
	}
	packet := CapturePacket{Index: result.PacketCount, InterfaceID: interfaceID, Offset: offset, CapturedBytes: capLen, OriginalBytes: origLen, Timestamp: timestamp}
	result.Packets = append(result.Packets, packet)
	result.PacketCount++
	updateCaptureTimes(result, timestamp)
	return nil
}

func parsePCAPNGSimplePacket(block []byte, order binary.ByteOrder, result *CaptureMetadata, offset int64, limits CaptureLimits) error {
	if len(block) < 16 {
		return parserError("the PCAPNG simple packet block is truncated", nil)
	}
	origLen := order.Uint32(block[8:12])
	dataBytes := uint64(len(block) - 16)
	paddedLength := (uint64(origLen) + 3) &^ 3
	if paddedLength != dataBytes || int64(origLen) > limits.MaxPacketBytes {
		return parserError("the PCAPNG simple packet lengths are invalid", nil)
	}
	if result.PacketCount >= limits.MaxPackets {
		result.Partial = true
		return nil
	}
	packet := CapturePacket{Index: result.PacketCount, InterfaceID: -1, Offset: offset, CapturedBytes: origLen, OriginalBytes: origLen}
	result.Packets = append(result.Packets, packet)
	result.PacketCount++
	return nil
}

func parsePCAPNGInterfaceOptions(block []byte, order binary.ByteOrder) (uint8, uint8, error) {
	base, power := uint8(10), uint8(6)
	offset := 16
	for offset+4 <= len(block)-4 {
		code := order.Uint16(block[offset : offset+2])
		length := int(order.Uint16(block[offset+2 : offset+4]))
		offset += 4
		if code == 0 {
			if length != 0 {
				return 0, 0, parserError("the PCAPNG interface end option is invalid", nil)
			}
			return base, power, nil
		}
		padded := (length + 3) &^ 3
		if length < 0 || offset+padded > len(block)-4 {
			return 0, 0, parserError("the PCAPNG interface option is truncated", nil)
		}
		if code == 9 {
			if length != 1 {
				return 0, 0, parserError("the PCAPNG timestamp-resolution option is invalid", nil)
			}
			resolution := block[offset]
			if resolution&0x80 != 0 {
				base, power = 2, resolution&0x7f
			} else {
				base, power = 10, resolution
			}
		}
		offset += padded
	}
	if offset != len(block)-4 {
		return 0, 0, parserError("the PCAPNG interface options are malformed", nil)
	}
	return base, power, nil
}

func pcapngTimestamp(raw uint64, base, power uint8) (time.Time, error) {
	if base != 2 && base != 10 {
		base, power = 10, 6
	}
	seconds := raw
	denominator := new(big.Int).Exp(big.NewInt(int64(base)), big.NewInt(int64(power)), nil)
	whole := new(big.Int).SetUint64(seconds)
	whole.Quo(whole, denominator)
	remainder := new(big.Int).SetUint64(seconds)
	remainder.Rem(remainder, denominator)
	nanos := new(big.Int).Mul(remainder, big.NewInt(1000000000))
	nanos.Quo(nanos, denominator)
	if !whole.IsInt64() || !nanos.IsInt64() {
		return time.Time{}, parserError("the PCAPNG timestamp exceeds the supported range", nil)
	}
	return time.Unix(whole.Int64(), nanos.Int64()).UTC(), nil
}

func fractionNanos(fraction uint32, nano bool) int64 {
	if nano {
		return int64(fraction)
	}
	return int64(fraction) * 1000
}

func byteOrderName(order binary.ByteOrder) string {
	if order == binary.BigEndian {
		return "big"
	}
	return "little"
}

func updateCaptureTimes(result *CaptureMetadata, timestamp time.Time) {
	if result.PacketCount == 1 || result.FirstTimestamp.IsZero() || timestamp.Before(result.FirstTimestamp) {
		result.FirstTimestamp = timestamp
	}
	if result.PacketCount == 1 || timestamp.After(result.LastTimestamp) {
		result.LastTimestamp = timestamp
	}
}

func appendCaptureObservation(result *CaptureMetadata, method, name, value, location string, partial bool, limits CaptureLimits) {
	if len(result.Observations) >= limits.MaxObservations {
		result.Partial = true
		return
	}
	result.Observations = append(result.Observations, CaptureObservation{SourceSHA256: result.SourceSHA256, Method: method, Kind: "capture-metadata", Name: name, Value: boundedText(value, maxToolValueBytes), Location: boundedText(location, maxToolValueBytes), Confidence: core.ConfidenceLow, VerificationState: core.VerificationHeuristic, Partial: partial})
}

func addCaptureWarning(result *CaptureMetadata, warning string) {
	if len(result.Warnings) < maxCaptureWarnings {
		result.Warnings = append(result.Warnings, boundedToolWarning(warning))
	}
}

func readCaptureFull(ctx context.Context, reader io.Reader, buffer []byte) (int, error) {
	return io.ReadFull(contextReader{ctx: ctx, reader: reader}, buffer)
}

func readCaptureSome(ctx context.Context, reader io.Reader, buffer []byte) (int, error) {
	return readCaptureFull(ctx, reader, buffer)
}

func skipCaptureBytes(ctx context.Context, reader io.Reader, count int64) error {
	if count < 0 {
		return parserError("capture byte count is invalid", nil)
	}
	_, err := io.CopyN(io.Discard, contextReader{ctx: ctx, reader: reader}, count)
	return err
}

func captureReadError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return cancellationError(err)
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return parserError("the capture is truncated", err)
	}
	return invalidInput("the capture cannot be read", err)
}
