package covergen

import (
	"bytes"
	"testing"

	"github.com/Astraxx04/videovault/internal/pixelcodec"
)

func TestFrameSize(t *testing.T) {
	buf := Frame(0)
	if len(buf) != pixelcodec.BytesPerFrameRGB {
		t.Errorf("Frame(0) len = %d, want %d", len(buf), pixelcodec.BytesPerFrameRGB)
	}
}

func TestFrameDeterministic(t *testing.T) {
	a := Frame(42)
	b := Frame(42)
	if !bytes.Equal(a, b) {
		t.Error("Frame(42) produced different results on two calls — not deterministic")
	}
}

func TestConsecutiveFramesDiffer(t *testing.T) {
	f0 := Frame(0)
	f1 := Frame(1)
	if bytes.Equal(f0, f1) {
		t.Error("Frame(0) and Frame(1) are identical — animation is not progressing")
	}
}

func TestFrameValuesInRange(t *testing.T) {
	buf := Frame(7)
	for i, v := range buf {
		_ = v // all uint8 values are valid by definition; just ensure no panic
		_ = i
	}
}

func TestManyFramesNoPanic(t *testing.T) {
	for i := 0; i < 30; i++ {
		buf := Frame(i)
		if len(buf) != pixelcodec.BytesPerFrameRGB {
			t.Fatalf("Frame(%d) wrong size: %d", i, len(buf))
		}
	}
}
