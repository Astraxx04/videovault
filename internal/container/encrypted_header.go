package container

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"

	vvcrypto "github.com/Astraxx04/videovault/internal/crypto"
)

const (
	// publicPrefixPayloadLen is the byte count of the public prefix fields before
	// the trailing CRC: magic(8)+version(2)+flags(2)+salt(32)+time(4)+mem(4)+threads(4) = 56.
	publicPrefixPayloadLen = 8 + 2 + 2 + 32 + 4 + 4 + 4 // 56

	// publicPrefixLen is the full public prefix size including its CRC.
	publicPrefixLen = publicPrefixPayloadLen + 4 // 60
)

// PublicPrefix holds the unencrypted fields from a manifest-frame header blob.
// These are the only fields readable without the user's passphrase; they supply
// the salt and KDF parameters needed to derive the decryption key.
type PublicPrefix struct {
	Version   uint16
	Flags     uint16
	Salt      []byte // always 32 bytes
	KDFParams vvcrypto.KDFParams
}

// EncryptedHeaderBytes serialises h into the manifest-frame payload format:
//
//	[public prefix: 60 bytes][uint32 sealed-body-length][sealed body][CRC-32C]
//
// The public prefix is plaintext and carries its own CRC. The body (all
// sensitive fields including the filename) is sealed with chunkIndex=0 as AAD.
// A final CRC-32C covers the entire blob for tamper detection before decryption.
func EncryptedHeaderBytes(h *Header, c *vvcrypto.Cipher) ([]byte, error) {
	if len(h.Filename) > MaxFilenameLength {
		return nil, fmt.Errorf("container: filename too long (%d bytes, max %d)", len(h.Filename), MaxFilenameLength)
	}

	// ── Public prefix (60 bytes) ────────────────────────────────────────────
	prefix := make([]byte, 0, publicPrefixLen)
	prefix = append(prefix, []byte(MagicBytes)...)
	prefix = binary.BigEndian.AppendUint16(prefix, h.Version)
	prefix = binary.BigEndian.AppendUint16(prefix, h.Flags)
	prefix = append(prefix, h.Salt[:]...)
	prefix = binary.BigEndian.AppendUint32(prefix, h.Argon2Time)
	prefix = binary.BigEndian.AppendUint32(prefix, h.Argon2Memory)
	prefix = binary.BigEndian.AppendUint32(prefix, h.Argon2Threads)
	prefix = binary.BigEndian.AppendUint32(prefix, crc32.Checksum(prefix, castagnoli))

	// ── Body (encrypted) ───────────────────────────────────────────────────
	// Serialise all sensitive fields into plaintext before sealing.
	body := make([]byte, 0, 50+len(h.Filename))
	body = binary.BigEndian.AppendUint64(body, h.OriginalSize)
	body = append(body, h.OriginalSHA256[:]...)
	body = binary.BigEndian.AppendUint32(body, h.ChunkCount)
	body = binary.BigEndian.AppendUint16(body, h.ECCDataShards)
	body = binary.BigEndian.AppendUint16(body, h.ECCParityShards)
	body = binary.BigEndian.AppendUint16(body, uint16(len(h.Filename)))
	body = append(body, []byte(h.Filename)...)

	sealed, err := c.Seal(body, 0)
	if err != nil {
		return nil, fmt.Errorf("container: failed to seal header body: %w", err)
	}

	// ── Assemble final blob ─────────────────────────────────────────────────
	out := make([]byte, 0, publicPrefixLen+4+len(sealed)+4)
	out = append(out, prefix...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(sealed)))
	out = append(out, sealed...)
	out = binary.BigEndian.AppendUint32(out, crc32.Checksum(out, castagnoli))

	return out, nil
}

// ReadPublicPrefix parses the unencrypted section of an encrypted header blob
// and verifies its CRC. No passphrase is required. The returned PublicPrefix
// carries everything the caller needs to derive the decryption key.
func ReadPublicPrefix(data []byte) (PublicPrefix, error) {
	if len(data) < publicPrefixLen {
		return PublicPrefix{}, fmt.Errorf("container: data too short for public prefix (need %d, got %d)", publicPrefixLen, len(data))
	}
	if string(data[0:8]) != MagicBytes {
		return PublicPrefix{}, errors.New("container: not a VideoVault file (bad magic bytes)")
	}
	version := binary.BigEndian.Uint16(data[8:10])
	if version != CurrentVersion {
		return PublicPrefix{}, fmt.Errorf("container: unsupported version %d (only version %d supported)", version, CurrentVersion)
	}

	storedCRC := binary.BigEndian.Uint32(data[publicPrefixPayloadLen:publicPrefixLen])
	if crc32.Checksum(data[:publicPrefixPayloadLen], castagnoli) != storedCRC {
		return PublicPrefix{}, errors.New("container: public prefix CRC mismatch — header may be corrupted or tampered")
	}

	return PublicPrefix{
		Version: version,
		Flags:   binary.BigEndian.Uint16(data[10:12]),
		Salt:    append([]byte(nil), data[12:44]...),
		KDFParams: vvcrypto.KDFParams{
			Time:    binary.BigEndian.Uint32(data[44:48]),
			Memory:  binary.BigEndian.Uint32(data[48:52]),
			Threads: uint8(binary.BigEndian.Uint32(data[52:56])),
			KeyLen:  32,
		},
	}, nil
}

// DecryptBody parses the full Header from an encrypted header blob using the
// provided cipher. Call ReadPublicPrefix first to derive the cipher.
//
// A wrong passphrase produces an error containing "incorrect passphrase".
// Tampering with the outer envelope is caught by the CRC before decryption.
func DecryptBody(data []byte, c *vvcrypto.Cipher) (*Header, error) {
	pp, err := ReadPublicPrefix(data)
	if err != nil {
		return nil, err
	}

	if len(data) < publicPrefixLen+4 {
		return nil, errors.New("container: data too short to read sealed body length")
	}
	sealedLen := int(binary.BigEndian.Uint32(data[publicPrefixLen : publicPrefixLen+4]))

	totalLen := publicPrefixLen + 4 + sealedLen + 4
	if len(data) < totalLen {
		return nil, fmt.Errorf("container: data too short for full blob (need %d, got %d)", totalLen, len(data))
	}

	// Verify outer CRC before attempting decryption.
	storedCRC := binary.BigEndian.Uint32(data[totalLen-4 : totalLen])
	if crc32.Checksum(data[:totalLen-4], castagnoli) != storedCRC {
		return nil, errors.New("container: encrypted header CRC mismatch — data may be corrupted")
	}

	sealedStart := publicPrefixLen + 4
	body, err := c.Open(data[sealedStart:sealedStart+sealedLen], 0)
	if err != nil {
		return nil, fmt.Errorf("container: incorrect passphrase or corrupted header: %w", err)
	}

	// ── Parse decrypted body ────────────────────────────────────────────────
	const minBodyLen = 8 + 32 + 4 + 2 + 2 + 2 // 50 bytes before variable filename
	if len(body) < minBodyLen {
		return nil, fmt.Errorf("container: decrypted body too short (%d bytes)", len(body))
	}

	h := &Header{
		Version:       pp.Version,
		Flags:         pp.Flags,
		Argon2Time:    pp.KDFParams.Time,
		Argon2Memory:  pp.KDFParams.Memory,
		Argon2Threads: uint32(pp.KDFParams.Threads),
	}
	copy(h.Salt[:], pp.Salt)

	off := 0
	h.OriginalSize = binary.BigEndian.Uint64(body[off : off+8])
	off += 8
	copy(h.OriginalSHA256[:], body[off:off+32])
	off += 32
	h.ChunkCount = binary.BigEndian.Uint32(body[off : off+4])
	off += 4
	h.ECCDataShards = binary.BigEndian.Uint16(body[off : off+2])
	off += 2
	h.ECCParityShards = binary.BigEndian.Uint16(body[off : off+2])
	off += 2
	fnLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2

	if len(body) < off+fnLen {
		return nil, fmt.Errorf("container: decrypted body too short for filename")
	}
	h.Filename = string(body[off : off+fnLen])

	return h, nil
}
