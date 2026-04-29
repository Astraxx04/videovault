// Package container defines the file-level header format embedded in the
// VideoVault manifest frame. All wire values are big-endian.
package container

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
)

const (
	// MagicBytes is the 8-byte ASCII identifier at byte offset 0 of every header.
	MagicBytes = "VVAULT01"

	// CurrentVersion is the only version this implementation can read or write.
	CurrentVersion = uint16(1)

	// MaxFilenameLength is the maximum byte length of the UTF-8 filename field.
	MaxFilenameLength = 1024

	// FlagCompressed indicates the payload was zstd-compressed before encryption.
	FlagCompressed = uint16(1 << 0)

	// FlagRGBMode indicates the video uses direct YUV444p (3 bytes/pixel) mode.
	FlagRGBMode = uint16(1 << 1)

	// FlagLSBMode indicates LSB steganography mode: data is embedded in the
	// least-significant bit of each channel of an animated RGB24 cover video.
	FlagLSBMode = uint16(1 << 2)
)

// castagnoli is the CRC-32C table (Castagnoli polynomial), used for all CRCs
// in VideoVault. Never use the IEEE polynomial — they are not interchangeable.
var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Header holds all file-level metadata stored in the manifest frame.
//
// Wire layout (big-endian, offsets in bytes):
//
//	 0– 7  Magic          8 bytes  "VVAULT01"
//	 8– 9  Version        2 bytes  uint16
//	10–11  Flags          2 bytes  uint16
//	12–43  Salt          32 bytes  KDF salt (plaintext)
//	44–47  Argon2Time     4 bytes  uint32
//	48–51  Argon2Memory   4 bytes  uint32 (KiB)
//	52–55  Argon2Threads  4 bytes  uint32
//	56–63  OriginalSize   8 bytes  uint64
//	64–95  OriginalSHA256 32 bytes SHA-256 of original plaintext
//	96–99  ChunkCount     4 bytes  uint32
//	100–101 ECCDataShards  2 bytes  uint16
//	102–103 ECCParityShards 2 bytes uint16
//	104–105 FilenameLen    2 bytes  uint16 (max 1024)
//	106–…  Filename       variable UTF-8
//	…–…+3 CRC            4 bytes  CRC-32C of all preceding bytes
type Header struct {
	Version         uint16
	Flags           uint16
	Salt            [32]byte
	Argon2Time      uint32
	Argon2Memory    uint32
	Argon2Threads   uint32
	OriginalSize    uint64
	OriginalSHA256  [32]byte
	ChunkCount      uint32
	ECCDataShards   uint16
	ECCParityShards uint16
	Filename        string // UTF-8, max MaxFilenameLength bytes
}

// fixedHeaderSize is the byte count of all fixed-size fields before the
// variable-length filename (magic through FilenameLen inclusive).
const fixedHeaderSize = 8 + 2 + 2 + 32 + 4 + 4 + 4 + 8 + 32 + 4 + 2 + 2 + 2 // = 106

// Marshal serializes the header to its wire format (big-endian) and appends
// a trailing CRC-32C over all preceding bytes.
func (h *Header) Marshal() ([]byte, error) {
	if len(h.Filename) > MaxFilenameLength {
		return nil, fmt.Errorf("container: filename too long (%d bytes, max %d)", len(h.Filename), MaxFilenameLength)
	}

	buf := make([]byte, 0, fixedHeaderSize+len(h.Filename)+4)

	buf = append(buf, []byte(MagicBytes)...)
	buf = binary.BigEndian.AppendUint16(buf, h.Version)
	buf = binary.BigEndian.AppendUint16(buf, h.Flags)
	buf = append(buf, h.Salt[:]...)
	buf = binary.BigEndian.AppendUint32(buf, h.Argon2Time)
	buf = binary.BigEndian.AppendUint32(buf, h.Argon2Memory)
	buf = binary.BigEndian.AppendUint32(buf, h.Argon2Threads)
	buf = binary.BigEndian.AppendUint64(buf, h.OriginalSize)
	buf = append(buf, h.OriginalSHA256[:]...)
	buf = binary.BigEndian.AppendUint32(buf, h.ChunkCount)
	buf = binary.BigEndian.AppendUint16(buf, h.ECCDataShards)
	buf = binary.BigEndian.AppendUint16(buf, h.ECCParityShards)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(h.Filename)))
	buf = append(buf, []byte(h.Filename)...)

	checksum := crc32.Checksum(buf, castagnoli)
	buf = binary.BigEndian.AppendUint32(buf, checksum)

	return buf, nil
}

// Unmarshal parses a header from its wire representation, validating magic
// bytes, version, and the trailing CRC-32C.
func Unmarshal(data []byte) (*Header, error) {
	// Need at least fixedHeaderSize (106) + 0-byte filename + 4-byte CRC.
	if len(data) < fixedHeaderSize+4 {
		return nil, errors.New("container: data too short to be a valid header")
	}

	if string(data[0:8]) != MagicBytes {
		return nil, errors.New("container: not a VideoVault file (bad magic bytes)")
	}

	version := binary.BigEndian.Uint16(data[8:10])
	if version != CurrentVersion {
		return nil, fmt.Errorf("container: unsupported version %d (only version %d is supported)", version, CurrentVersion)
	}

	filenameLen := int(binary.BigEndian.Uint16(data[104:106]))
	if filenameLen > MaxFilenameLength {
		return nil, fmt.Errorf("container: filename length %d exceeds maximum %d", filenameLen, MaxFilenameLength)
	}

	totalLen := fixedHeaderSize + filenameLen + 4
	if len(data) < totalLen {
		return nil, fmt.Errorf("container: data too short (need %d bytes, got %d)", totalLen, len(data))
	}

	payloadEnd := fixedHeaderSize + filenameLen
	storedCRC := binary.BigEndian.Uint32(data[payloadEnd : payloadEnd+4])
	computedCRC := crc32.Checksum(data[:payloadEnd], castagnoli)
	if storedCRC != computedCRC {
		return nil, fmt.Errorf("container: CRC mismatch (stored 0x%08x, computed 0x%08x); header may be corrupted or tampered", storedCRC, computedCRC)
	}

	h := &Header{
		Version:         version,
		Flags:           binary.BigEndian.Uint16(data[10:12]),
		Argon2Time:      binary.BigEndian.Uint32(data[44:48]),
		Argon2Memory:    binary.BigEndian.Uint32(data[48:52]),
		Argon2Threads:   binary.BigEndian.Uint32(data[52:56]),
		OriginalSize:    binary.BigEndian.Uint64(data[56:64]),
		ChunkCount:      binary.BigEndian.Uint32(data[96:100]),
		ECCDataShards:   binary.BigEndian.Uint16(data[100:102]),
		ECCParityShards: binary.BigEndian.Uint16(data[102:104]),
		Filename:        string(data[106 : 106+filenameLen]),
	}
	copy(h.Salt[:], data[12:44])
	copy(h.OriginalSHA256[:], data[64:96])

	return h, nil
}
