//go:build darwin || windows

package gui

import (
	"log"

	"github.com/gogpu/gg"
	"github.com/gogpu/gg/integration/ggcanvas"
	"github.com/gogpu/gogpu"
	"github.com/gogpu/gpucontext"
)

type gpuWindow struct {
	app    *gogpu.App
	canvas *ggcanvas.Canvas
}

func guiBackendAvailable() bool { return true }

func newGUIWindow(title string, width, height int) (guiWindow, error) {
	app := gogpu.NewApp(gogpu.DefaultConfig().WithTitle(title).WithSize(width, height))
	return &gpuWindow{app: app}, nil
}

func (w *gpuWindow) Size() (int, int)                          { return w.app.Size() }
func (w *gpuWindow) ScaleFactor() float64                      { return w.app.ScaleFactor() }
func (w *gpuWindow) RequestRedraw()                            { w.app.RequestRedraw() }
func (w *gpuWindow) DarkMode() bool                            { return w.app.DarkMode() }
func (w *gpuWindow) ClipboardRead() (string, error)            { return w.app.ClipboardRead() }
func (w *gpuWindow) ClipboardWrite(text string) error          { return w.app.ClipboardWrite(text) }
func (w *gpuWindow) SetCursor(cursor gpucontext.CursorShape)   { w.app.SetCursor(cursor) }
func (w *gpuWindow) ReduceMotion() bool                        { return w.app.ReduceMotion() }
func (w *gpuWindow) HighContrast() bool                        { return w.app.HighContrast() }
func (w *gpuWindow) FontScale() float32                        { return w.app.FontScale() }
func (w *gpuWindow) SubpixelLayout() gpucontext.SubpixelLayout { return w.app.SubpixelLayout() }
func (w *gpuWindow) FontSmoothing() gpucontext.FontSmoothing   { return w.app.FontSmoothing() }
func (w *gpuWindow) OnKeyPress(fn func(gpucontext.Key, gpucontext.Modifiers)) {
	w.app.EventSource().OnKeyPress(fn)
}
func (w *gpuWindow) OnKeyRelease(fn func(gpucontext.Key, gpucontext.Modifiers)) {
	w.app.EventSource().OnKeyRelease(fn)
}
func (w *gpuWindow) OnTextInput(fn func(string))           { w.app.EventSource().OnTextInput(fn) }
func (w *gpuWindow) OnMouseMove(fn func(float64, float64)) { w.app.EventSource().OnMouseMove(fn) }
func (w *gpuWindow) OnMousePress(fn func(gpucontext.MouseButton, float64, float64)) {
	w.app.EventSource().OnMousePress(fn)
}
func (w *gpuWindow) OnMouseRelease(fn func(gpucontext.MouseButton, float64, float64)) {
	w.app.EventSource().OnMouseRelease(fn)
}
func (w *gpuWindow) OnScroll(fn func(float64, float64)) { w.app.EventSource().OnScroll(fn) }
func (w *gpuWindow) OnResize(fn func(int, int))         { w.app.EventSource().OnResize(fn) }
func (w *gpuWindow) OnFocus(fn func(bool))              { w.app.EventSource().OnFocus(fn) }
func (w *gpuWindow) OnIMECompositionStart(fn func())    { w.app.EventSource().OnIMECompositionStart(fn) }
func (w *gpuWindow) OnIMECompositionUpdate(fn func(gpucontext.IMEState)) {
	w.app.EventSource().OnIMECompositionUpdate(fn)
}
func (w *gpuWindow) OnIMECompositionEnd(fn func(string)) { w.app.EventSource().OnIMECompositionEnd(fn) }

func (w *gpuWindow) Run(draw func(*gg.Context, int, int)) error {
	w.app.OnDraw(func(dc *gogpu.Context) {
		width, height := dc.Width(), dc.Height()
		if width <= 0 || height <= 0 {
			return
		}
		if w.canvas == nil {
			provider := w.app.GPUContextProvider()
			if provider == nil {
				return
			}
			var err error
			w.canvas, err = ggcanvas.New(provider, width, height)
			if err != nil {
				log.Printf("gui: initialize canvas: %v", err)
				return
			}
		}
		cw, ch := w.canvas.Size()
		if cw != width || ch != height {
			if err := w.canvas.Resize(width, height); err != nil {
				log.Printf("gui: resize canvas: %v", err)
			}
			cw, ch = w.canvas.Size()
		}
		w.canvas.Draw(func(cc *gg.Context) { draw(cc, cw, ch) })
		surface := dc.RenderTarget().SurfaceView()
		surfaceWidth, surfaceHeight := dc.SurfaceSize()
		if err := w.canvas.RenderDirect(surface, surfaceWidth, surfaceHeight); err != nil {
			log.Printf("gui: render: %v", err)
		}
	})
	w.app.OnClose(func() { gg.CloseAccelerator() })
	return w.app.Run()
}

func (w *gpuWindow) Close() { w.app.Close() }
