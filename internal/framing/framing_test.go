package framing

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/Astraxx04/videovault/internal/pixelcodec"
)

func testFrame() Frame {
	payload := make([]byte, 1024)
	for i := range payload {
		payload[i] = byte(i & 0xFF)
	}
	return Frame{
		Index:       42,
		TotalFrames: 100,
		PayloadLen:  1024,
		Payload:     payload,
	}
}

// TestBuildParseRoundTrip verifies that Build then Parse returns the original Frame fields.
func TestBuildParseRoundTrip(t *testing.T) {
	f := testFrame()

	pixels, err := Build(f)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(pixels) != pixelcodec.BytesPerFrameGray {
		t.Fatalf("pixel buffer length: got %d, want %d", len(pixels), pixelcodec.BytesPerFrameGray)
	}

	got, err := Parse(pixels)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if got.Index != f.Index {
		t.Errorf("Index: got %d, want %d", got.Index, f.Index)
	}
	if got.TotalFrames != f.TotalFrames {
		t.Errorf("TotalFrames: got %d, want %d", got.TotalFrames, f.TotalFrames)
	}
	if got.PayloadLen != f.PayloadLen {
		t.Errorf("PayloadLen: got %d, want %d", got.PayloadLen, f.PayloadLen)
	}
	if !bytes.Equal(got.Payload, f.Payload[:f.PayloadLen]) {
		t.Errorf("Payload mismatch")
	}
}

// TestPayloadByteToleranced verifies that a single corrupted payload byte does
// not affect frame header parsing (payload integrity is the ECC layer's job).
func TestPayloadByteTolerance(t *testing.T) {
	f := testFrame()
	pixels, _ := Build(f)

	// Flip a byte deep inside the payload region.
	payloadStart := PayloadRowStart * pixelcodec.FrameWidth
	pixels[payloadStart+500] ^= 0xFF

	got, err := Parse(pixels)
	if err != nil {
		t.Fatalf("Parse should succeed despite payload corruption: %v", err)
	}
	if got.Index != f.Index || got.TotalFrames != f.TotalFrames {
		t.Errorf("header fields changed after payload corruption")
	}
}

// TestSyncCorruptionBeyondTolerance verifies that heavy sync corruption causes
// MatchesSync to return false.
func TestSyncCorruptionBeyondTolerance(t *testing.T) {
	f := testFrame()
	pixels, _ := Build(f)

	// Corrupt every byte in the sync region (way beyond 64-bit tolerance).
	syncEnd := SyncRowCount * pixelcodec.FrameWidth
	for i := 0; i < syncEnd; i++ {
		pixels[i] ^= 0xFF
	}

	if MatchesSync(pixels) {
		t.Error("MatchesSync should return false after heavy sync corruption")
	}
	_, err := Parse(pixels)
	if err == nil {
		t.Error("Parse should fail after sync corruption beyond tolerance")
	}
}

// TestSyncWithinTolerance verifies that a small number of bit-flips (≤64) in
// the sync region still passes MatchesSync.
func TestSyncWithinTolerance(t *testing.T) {
	pixels, _ := Build(testFrame())

	// Introduce exactly syncTolerance bit-flips spread across the sync rows.
	// We do this by flipping individual bits one at a time.
	flipped := 0
	for i := 0; i < SyncRowCount*pixelcodec.FrameWidth && flipped < syncTolerance; i++ {
		if pixels[i] != 0 { // find a byte we can flip a single bit in
			pixels[i] &^= 0x01 // clear LSB → 1 bit-flip
			flipped++
		}
	}

	if !MatchesSync(pixels) {
		t.Errorf("MatchesSync should tolerate %d bit-flips (tolerance is %d)", flipped, syncTolerance)
	}
}

// TestHeaderRepetitionRecovery verifies that ~30% random byte corruption in
// the header region is recovered through majority voting.
func TestHeaderRepetitionRecovery(t *testing.T) {
	f := testFrame()
	pixels, _ := Build(f)

	rng := rand.New(rand.NewSource(42))
	headerStart := SyncRowCount * pixelcodec.FrameWidth
	headerEnd := PayloadRowStart * pixelcodec.FrameWidth
	headerBytes := pixels[headerStart:headerEnd]

	// Corrupt 30% of header bytes.
	corruptCount := int(float64(len(headerBytes)) * 0.30)
	for i := 0; i < corruptCount; i++ {
		idx := rng.Intn(len(headerBytes))
		headerBytes[idx] ^= 0xFF
	}

	got, err := Parse(pixels)
	if err != nil {
		t.Fatalf("Parse failed after 30%% header corruption: %v", err)
	}
	if got.Index != f.Index || got.TotalFrames != f.TotalFrames || got.PayloadLen != f.PayloadLen {
		t.Errorf("header fields wrong after 30%% corruption: got {%d %d %d}, want {%d %d %d}",
			got.Index, got.TotalFrames, got.PayloadLen,
			f.Index, f.TotalFrames, f.PayloadLen)
	}
}

// TestHeaderCRCFailure verifies that tampered header data (beyond majority
// voting recovery) causes a CRC error.
func TestHeaderCRCFailure(t *testing.T) {
	f := testFrame()
	pixels, _ := Build(f)

	// Overwrite all headerRepetitions copies of the Index row with wrong data.
	headerStart := SyncRowCount * pixelcodec.FrameWidth
	for i := 0; i < headerRepetitions*4; i++ {
		pixels[headerStart+i] = 0xDE
	}

	_, err := Parse(pixels)
	if err == nil {
		t.Error("expected CRC error for fully corrupted header row, got nil")
	}
}

// TestBuildZeroPayload verifies a frame with no payload bytes builds and parses cleanly.
func TestBuildZeroPayload(t *testing.T) {
	f := Frame{Index: 0, TotalFrames: 1, PayloadLen: 0, Payload: []byte{}}
	pixels, err := Build(f)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	got, err := Parse(pixels)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got.PayloadLen != 0 || len(got.Payload) != 0 {
		t.Errorf("expected zero payload, got PayloadLen=%d Payload=%v", got.PayloadLen, got.Payload)
	}
}

// TestBuildMaxPayload verifies a full-payload frame round-trips cleanly.
func TestBuildMaxPayload(t *testing.T) {
	payload := make([]byte, PayloadBytes)
	for i := range payload {
		payload[i] = byte(i & 0xFF)
	}
	f := Frame{Index: 1, TotalFrames: 10, PayloadLen: uint32(PayloadBytes), Payload: payload}

	pixels, err := Build(f)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	got, err := Parse(pixels)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !bytes.Equal(got.Payload, payload) {
		t.Errorf("max-payload round-trip mismatch")
	}
}

func TestSyncPatternLength(t *testing.T) {
	p := SyncPattern()
	want := SyncRowCount * pixelcodec.FrameWidth
	if len(p) != want {
		t.Errorf("SyncPattern length: got %d, want %d", len(p), want)
	}
}

func TestBuildPayloadLenTooLarge(t *testing.T) {
	_, err := Build(Frame{PayloadLen: PayloadBytes + 1, Payload: make([]byte, PayloadBytes+1)})
	if err == nil {
		t.Error("expected error for PayloadLen > PayloadBytes")
	}
}

// TestBuildParseRoundTripRGB verifies that BuildMode/ParseMode work correctly
// with RGBMode: the resulting buffer is BytesPerFrameRGB bytes and all frame
// fields survive the round-trip intact.
func TestBuildParseRoundTripRGB(t *testing.T) {
	cap := PayloadCapacity(pixelcodec.RGBMode)
	payload := make([]byte, cap)
	for i := range payload {
		payload[i] = byte(i & 0xFF)
	}
	f := Frame{
		Index:       7,
		TotalFrames: 50,
		PayloadLen:  uint32(cap),
		Payload:     payload,
	}

	pixels, err := BuildMode(f, pixelcodec.RGBMode)
	if err != nil {
		t.Fatalf("BuildMode RGB: %v", err)
	}
	if len(pixels) != pixelcodec.BytesPerFrameRGB {
		t.Fatalf("pixel buffer length: got %d, want %d", len(pixels), pixelcodec.BytesPerFrameRGB)
	}

	got, err := ParseMode(pixels, pixelcodec.RGBMode)
	if err != nil {
		t.Fatalf("ParseMode RGB: %v", err)
	}
	if got.Index != f.Index {
		t.Errorf("Index: got %d, want %d", got.Index, f.Index)
	}
	if got.TotalFrames != f.TotalFrames {
		t.Errorf("TotalFrames: got %d, want %d", got.TotalFrames, f.TotalFrames)
	}
	if got.PayloadLen != f.PayloadLen {
		t.Errorf("PayloadLen: got %d, want %d", got.PayloadLen, f.PayloadLen)
	}
	if !bytes.Equal(got.Payload, payload) {
		t.Errorf("RGB full-payload round-trip mismatch")
	}
}

// TestRGBPayloadLargerThanGrayscale confirms the RGB mode provides roughly
// 3× the payload capacity of grayscale mode.
func TestRGBPayloadLargerThanGrayscale(t *testing.T) {
	grayCapacity := PayloadCapacity(pixelcodec.GrayscaleMode)
	rgbCapacity := PayloadCapacity(pixelcodec.RGBMode)

	ratio := float64(rgbCapacity) / float64(grayCapacity)
	if ratio < 2.9 || ratio > 3.1 {
		t.Errorf("RGB/grayscale payload ratio: got %.3f, want ~3.0 (gray=%d rgb=%d)",
			ratio, grayCapacity, rgbCapacity)
	}
}
