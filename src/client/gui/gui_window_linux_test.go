//go:build linux

package gui

import (
	"image"
	"testing"

	"github.com/gogpu/gpucontext"
)

func TestPackXImageMatchesVisualMasksAndByteOrder(t *testing.T) {
	image := &image.RGBA{Pix: []byte{0x12, 0x34, 0x56, 0xff}, Stride: 4, Rect: image.Rect(0, 0, 1, 1)}
	const red, green, blue = uint32(0x00ff0000), uint32(0x0000ff00), uint32(0x000000ff)
	little, err := packXImage(image, 1, 1, red, green, blue, 32, 32, true)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := little, []byte{0x56, 0x34, 0x12, 0}; string(got) != string(want) {
		t.Fatalf("little-endian pixels = %x, want %x", got, want)
	}
	big, err := packXImage(image, 1, 1, red, green, blue, 32, 32, false)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := big, []byte{0, 0x12, 0x34, 0x56}; string(got) != string(want) {
		t.Fatalf("big-endian pixels = %x, want %x", got, want)
	}
}

func TestLinuxGUIKeyboardTranslation(t *testing.T) {
	if got := waylandKey(16); got != gpucontext.KeyQ {
		t.Fatalf("Q key = %v", got)
	}
	if got := waylandText(gpucontext.KeyA, gpucontext.ModShift); got != "A" {
		t.Fatalf("shifted letter text = %q", got)
	}
	if got := xText(gpucontext.KeySemicolon, gpucontext.ModShift); got != ":" {
		t.Fatalf("shifted punctuation text = %q", got)
	}
	if got := waylandKey(105); got != gpucontext.KeyLeft {
		t.Fatalf("left arrow key = %v", got)
	}
}
