//go:build linux

package gui

import (
	"errors"
	"image"
	"sync"

	"github.com/gogpu/gg"
	"github.com/gogpu/gpucontext"
	"github.com/rajveermalviya/go-wayland/wayland/client"
	xdg "github.com/rajveermalviya/go-wayland/wayland/stable/xdg-shell"
	"golang.org/x/sys/unix"
)

type waylandBuffer struct {
	pool   *client.ShmPool
	buffer *client.Buffer
	fd     int
	pixels []byte
}

type waylandWindow struct {
	display                  *client.Display
	registry                 *client.Registry
	compositor               *client.Compositor
	shm                      *client.Shm
	wm                       *xdg.WmBase
	seat                     *client.Seat
	surface                  *client.Surface
	xsurface                 *xdg.Surface
	toplevel                 *xdg.Toplevel
	keyboard                 *client.Keyboard
	pointer                  *client.Pointer
	buffers                  []*waylandBuffer
	mu                       sync.Mutex
	w, h                     int
	closed                   bool
	resourcesClosed          bool
	theme                    *linuxThemeDetector
	mouseX, mouseY           float64
	modifiers                gpucontext.Modifiers
	draw                     func(*gg.Context, int, int)
	onKeyPress, onKeyRelease []func(gpucontext.Key, gpucontext.Modifiers)
	onText                   []func(string)
	onMove                   []func(float64, float64)
	onPress, onRelease       []func(gpucontext.MouseButton, float64, float64)
	onScroll                 []func(float64, float64)
	onResize                 []func(int, int)
	onFocus                  []func(bool)
	onIMEStart               []func()
	onIMEUpdate              []func(gpucontext.IMEState)
	onIMEEnd                 []func(string)
}

func newWaylandWindow(title string, width, height int) (guiWindow, error) {
	display, err := client.Connect("")
	if err != nil {
		return nil, err
	}
	w := &waylandWindow{display: display, w: width, h: height, theme: newLinuxThemeDetector()}
	w.registry, err = display.GetRegistry()
	if err != nil {
		_ = display.Context().Close()
		return nil, err
	}
	w.registry.SetGlobalHandler(func(e client.RegistryGlobalEvent) {
		switch e.Interface {
		case "wl_compositor":
			w.compositor = client.NewCompositor(display.Context())
			_ = w.registry.Bind(e.Name, e.Interface, minVersion(e.Version, 4), w.compositor)
		case "wl_shm":
			w.shm = client.NewShm(display.Context())
			_ = w.registry.Bind(e.Name, e.Interface, 1, w.shm)
		case "xdg_wm_base":
			w.wm = xdg.NewWmBase(display.Context())
			_ = w.registry.Bind(e.Name, e.Interface, 1, w.wm)
			w.wm.SetPingHandler(func(e xdg.WmBasePingEvent) { _ = w.wm.Pong(e.Serial) })
		case "wl_seat":
			w.seat = client.NewSeat(display.Context())
			_ = w.registry.Bind(e.Name, e.Interface, minVersion(e.Version, 7), w.seat)
			w.seat.SetCapabilitiesHandler(w.seatCapabilities)
		}
	})
	if err := waylandRoundTrip(display); err != nil {
		w.Close()
		return nil, err
	}
	if w.compositor == nil || w.shm == nil || w.wm == nil {
		w.Close()
		return nil, errors.New("wayland compositor lacks compositor, shm, or xdg-shell globals")
	}
	w.surface, err = w.compositor.CreateSurface()
	if err != nil {
		w.Close()
		return nil, err
	}
	w.xsurface, err = w.wm.GetXdgSurface(w.surface)
	if err != nil {
		w.Close()
		return nil, err
	}
	w.xsurface.SetConfigureHandler(func(e xdg.SurfaceConfigureEvent) { _ = w.xsurface.AckConfigure(e.Serial); w.render() })
	w.toplevel, err = w.xsurface.GetToplevel()
	if err != nil {
		w.Close()
		return nil, err
	}
	_ = w.toplevel.SetTitle(title)
	_ = w.toplevel.SetAppId("ipgaze-cli")
	w.toplevel.SetConfigureHandler(func(e xdg.ToplevelConfigureEvent) {
		if e.Width <= 0 || e.Height <= 0 {
			return
		}
		w.mu.Lock()
		changed := w.w != int(e.Width) || w.h != int(e.Height)
		w.w, w.h = int(e.Width), int(e.Height)
		width, height := w.w, w.h
		w.mu.Unlock()
		if changed {
			for _, fn := range w.onResize {
				fn(width, height)
			}
		}
	})
	w.toplevel.SetCloseHandler(func(xdg.ToplevelCloseEvent) { w.mu.Lock(); w.closed = true; w.mu.Unlock() })
	if err := w.surface.Commit(); err != nil {
		w.Close()
		return nil, err
	}
	if err := waylandRoundTrip(display); err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

func minVersion(version, maximum uint32) uint32 {
	if version < maximum {
		return version
	}
	return maximum
}
func waylandRoundTrip(display *client.Display) error {
	callback, err := display.Sync()
	if err != nil {
		return err
	}
	done := false
	callback.SetDoneHandler(func(client.CallbackDoneEvent) { done = true })
	for !done {
		if err := display.Context().Dispatch(); err != nil {
			_ = callback.Destroy()
			return err
		}
	}
	return callback.Destroy()
}

func (w *waylandWindow) seatCapabilities(e client.SeatCapabilitiesEvent) {
	if e.Capabilities&uint32(client.SeatCapabilityPointer) != 0 && w.pointer == nil {
		pointer, err := w.seat.GetPointer()
		if err == nil {
			w.pointer = pointer
			pointer.SetMotionHandler(func(e client.PointerMotionEvent) {
				x, y := float64(e.SurfaceX)/256, float64(e.SurfaceY)/256
				w.mouseX, w.mouseY = x, y
				for _, fn := range w.onMove {
					fn(x, y)
				}
			})
			pointer.SetButtonHandler(func(e client.PointerButtonEvent) {
				button := waylandButton(e.Button)
				if e.State == uint32(client.PointerButtonStatePressed) {
					for _, fn := range w.onPress {
						fn(button, w.mouseX, w.mouseY)
					}
				} else {
					for _, fn := range w.onRelease {
						fn(button, w.mouseX, w.mouseY)
					}
				}
			})
			pointer.SetAxisHandler(func(e client.PointerAxisEvent) {
				dx, dy := 0.0, 0.0
				if e.Axis == uint32(client.PointerAxisHorizontalScroll) {
					dx = float64(e.Value) / 256
				} else {
					dy = float64(e.Value) / 256
				}
				for _, fn := range w.onScroll {
					fn(dx, dy)
				}
			})
		}
	}
	if e.Capabilities&uint32(client.SeatCapabilityKeyboard) != 0 && w.keyboard == nil {
		keyboard, err := w.seat.GetKeyboard()
		if err == nil {
			w.keyboard = keyboard
			keyboard.SetKeyHandler(func(e client.KeyboardKeyEvent) {
				key := waylandKey(e.Key)
				pressed := e.State == uint32(client.KeyboardKeyStatePressed)
				modifier := modifierForWaylandKey(key)
				if pressed {
					w.modifiers |= modifier
					for _, fn := range w.onKeyPress {
						fn(key, w.modifiers)
					}
					if text := waylandText(key, w.modifiers); text != "" {
						for _, fn := range w.onText {
							fn(text)
						}
					}
				} else {
					for _, fn := range w.onKeyRelease {
						fn(key, w.modifiers)
					}
					w.modifiers &^= modifier
				}
			})
			keyboard.SetEnterHandler(func(client.KeyboardEnterEvent) {
				for _, fn := range w.onFocus {
					fn(true)
				}
			})
			keyboard.SetLeaveHandler(func(client.KeyboardLeaveEvent) {
				w.modifiers = 0
				for _, fn := range w.onFocus {
					fn(false)
				}
			})
			keyboard.SetKeymapHandler(func(e client.KeyboardKeymapEvent) { _ = unix.Close(e.Fd) })
		}
	}
}

func waylandButton(button uint32) gpucontext.MouseButton {
	switch button {
	case 0x110:
		return gpucontext.MouseButtonLeft
	case 0x111:
		return gpucontext.MouseButtonRight
	case 0x112:
		return gpucontext.MouseButtonMiddle
	default:
		return gpucontext.MouseButton4
	}
}
func waylandKey(key uint32) gpucontext.Key {
	switch key {
	case 1:
		return gpucontext.KeyEscape
	case 15:
		return gpucontext.KeyTab
	case 14:
		return gpucontext.KeyBackspace
	case 28:
		return gpucontext.KeyEnter
	case 57:
		return gpucontext.KeySpace
	case 105:
		return gpucontext.KeyLeft
	case 106:
		return gpucontext.KeyRight
	case 103:
		return gpucontext.KeyUp
	case 108:
		return gpucontext.KeyDown
	case 42:
		return gpucontext.KeyLeftShift
	case 54:
		return gpucontext.KeyRightShift
	case 29:
		return gpucontext.KeyLeftControl
	case 97:
		return gpucontext.KeyRightControl
	case 56:
		return gpucontext.KeyLeftAlt
	case 100:
		return gpucontext.KeyRightAlt
	case 125:
		return gpucontext.KeyLeftSuper
	case 126:
		return gpucontext.KeyRightSuper
	}
	if letter, ok := map[uint32]byte{16: 'q', 17: 'w', 18: 'e', 19: 'r', 20: 't', 21: 'y', 22: 'u', 23: 'i', 24: 'o', 25: 'p', 30: 'a', 31: 's', 32: 'd', 33: 'f', 34: 'g', 35: 'h', 36: 'j', 37: 'k', 38: 'l', 44: 'z', 45: 'x', 46: 'c', 47: 'v', 48: 'b', 49: 'n', 50: 'm'}[key]; ok {
		return gpucontext.Key(int(gpucontext.KeyA) + int(letter-'a'))
	}
	if key >= 2 && key <= 10 {
		return gpucontext.Key(int(gpucontext.Key1) + int(key-2))
	}
	if key == 11 {
		return gpucontext.Key0
	}
	return gpucontext.KeyUnknown
}

func waylandText(key gpucontext.Key, mods gpucontext.Modifiers) string {
	return xText(key, mods)
}

func modifierForWaylandKey(key gpucontext.Key) gpucontext.Modifiers {
	switch key {
	case gpucontext.KeyLeftShift, gpucontext.KeyRightShift:
		return gpucontext.ModShift
	case gpucontext.KeyLeftControl, gpucontext.KeyRightControl:
		return gpucontext.ModControl
	case gpucontext.KeyLeftAlt, gpucontext.KeyRightAlt:
		return gpucontext.ModAlt
	case gpucontext.KeyLeftSuper, gpucontext.KeyRightSuper:
		return gpucontext.ModSuper
	default:
		return 0
	}
}

func (w *waylandWindow) Size() (int, int)             { w.mu.Lock(); defer w.mu.Unlock(); return w.w, w.h }
func (*waylandWindow) ScaleFactor() float64           { return 1 }
func (w *waylandWindow) RequestRedraw()               { w.render() }
func (w *waylandWindow) DarkMode() bool               { return w.theme.darkMode() }
func (*waylandWindow) ClipboardRead() (string, error) { return "", nil }
func (*waylandWindow) ClipboardWrite(string) error {
	return errors.New("clipboard is unavailable on this Linux backend")
}
func (*waylandWindow) SetCursor(gpucontext.CursorShape)          {}
func (*waylandWindow) ReduceMotion() bool                        { return false }
func (*waylandWindow) HighContrast() bool                        { return false }
func (*waylandWindow) FontScale() float32                        { return 1 }
func (*waylandWindow) SubpixelLayout() gpucontext.SubpixelLayout { return gpucontext.SubpixelNone }
func (*waylandWindow) FontSmoothing() gpucontext.FontSmoothing {
	return gpucontext.FontSmoothingGrayscale
}
func (w *waylandWindow) OnKeyPress(fn func(gpucontext.Key, gpucontext.Modifiers)) {
	w.onKeyPress = append(w.onKeyPress, fn)
}
func (w *waylandWindow) OnKeyRelease(fn func(gpucontext.Key, gpucontext.Modifiers)) {
	w.onKeyRelease = append(w.onKeyRelease, fn)
}
func (w *waylandWindow) OnTextInput(fn func(string))           { w.onText = append(w.onText, fn) }
func (w *waylandWindow) OnMouseMove(fn func(float64, float64)) { w.onMove = append(w.onMove, fn) }
func (w *waylandWindow) OnMousePress(fn func(gpucontext.MouseButton, float64, float64)) {
	w.onPress = append(w.onPress, fn)
}
func (w *waylandWindow) OnMouseRelease(fn func(gpucontext.MouseButton, float64, float64)) {
	w.onRelease = append(w.onRelease, fn)
}
func (w *waylandWindow) OnScroll(fn func(float64, float64)) { w.onScroll = append(w.onScroll, fn) }
func (w *waylandWindow) OnResize(fn func(int, int))         { w.onResize = append(w.onResize, fn) }
func (w *waylandWindow) OnFocus(fn func(bool))              { w.onFocus = append(w.onFocus, fn) }
func (w *waylandWindow) OnIMECompositionStart(fn func())    { w.onIMEStart = append(w.onIMEStart, fn) }
func (w *waylandWindow) OnIMECompositionUpdate(fn func(gpucontext.IMEState)) {
	w.onIMEUpdate = append(w.onIMEUpdate, fn)
}
func (w *waylandWindow) OnIMECompositionEnd(fn func(string)) { w.onIMEEnd = append(w.onIMEEnd, fn) }

func (w *waylandWindow) Run(draw func(*gg.Context, int, int)) error {
	w.draw = draw
	w.render()
	defer w.Close()
	for {
		w.mu.Lock()
		closed := w.closed
		w.mu.Unlock()
		if closed {
			return nil
		}
		if err := w.display.Context().Dispatch(); err != nil {
			return err
		}
	}
}
func (w *waylandWindow) render() {
	w.mu.Lock()
	width, height := w.w, w.h
	closed := w.closed
	w.mu.Unlock()
	if closed || width <= 0 || height <= 0 || w.draw == nil {
		return
	}
	ctx := gg.NewContext(width, height)
	w.draw(ctx, width, height)
	rgba, ok := ctx.Image().(*image.RGBA)
	if !ok {
		_ = ctx.Close()
		return
	}
	stride, size := width*4, width*height*4
	fd, err := unix.MemfdCreate("ipgaze-gui", unix.MFD_CLOEXEC)
	if err != nil {
		_ = ctx.Close()
		return
	}
	if err := unix.Ftruncate(fd, int64(size)); err != nil {
		_ = unix.Close(fd)
		_ = ctx.Close()
		return
	}
	pixels, err := unix.Mmap(fd, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		_ = unix.Close(fd)
		_ = ctx.Close()
		return
	}
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			src := y*rgba.Stride + x*4
			dst := (y*width + x) * 4
			pixels[dst], pixels[dst+1], pixels[dst+2], pixels[dst+3] = rgba.Pix[src+2], rgba.Pix[src+1], rgba.Pix[src], rgba.Pix[src+3]
		}
	}
	pool, err := w.shm.CreatePool(fd, int32(size))
	if err != nil {
		_ = unix.Munmap(pixels)
		_ = unix.Close(fd)
		_ = ctx.Close()
		return
	}
	buffer, err := pool.CreateBuffer(0, int32(width), int32(height), int32(stride), uint32(client.ShmFormatArgb8888))
	if err != nil {
		_ = pool.Destroy()
		_ = unix.Munmap(pixels)
		_ = unix.Close(fd)
		_ = ctx.Close()
		return
	}
	resource := &waylandBuffer{pool: pool, buffer: buffer, fd: fd, pixels: pixels}
	w.buffers = append(w.buffers, resource)
	buffer.SetReleaseHandler(func(client.BufferReleaseEvent) { w.releaseBuffer(resource) })
	_ = w.surface.Attach(buffer, 0, 0)
	_ = w.surface.Damage(0, 0, int32(width), int32(height))
	_ = w.surface.Commit()
	_ = ctx.Close()
}

func (w *waylandWindow) releaseBuffer(resource *waylandBuffer) {
	if resource.buffer != nil {
		_ = resource.buffer.Destroy()
		resource.buffer = nil
	}
	if resource.pool != nil {
		_ = resource.pool.Destroy()
		resource.pool = nil
	}
	if resource.pixels != nil {
		_ = unix.Munmap(resource.pixels)
		resource.pixels = nil
	}
	if resource.fd >= 0 {
		_ = unix.Close(resource.fd)
		resource.fd = -1
	}
}
func (w *waylandWindow) Close() {
	w.mu.Lock()
	if w.resourcesClosed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	w.resourcesClosed = true
	w.mu.Unlock()
	if w.pointer != nil {
		_ = w.pointer.Release()
	}
	if w.keyboard != nil {
		_ = w.keyboard.Release()
	}
	if w.toplevel != nil {
		_ = w.toplevel.Destroy()
	}
	if w.xsurface != nil {
		_ = w.xsurface.Destroy()
	}
	if w.surface != nil {
		_ = w.surface.Destroy()
	}
	if w.seat != nil {
		_ = w.seat.Release()
	}
	if w.wm != nil {
		_ = w.wm.Destroy()
	}
	if w.shm != nil {
		_ = w.shm.Destroy()
	}
	if w.compositor != nil {
		_ = w.compositor.Destroy()
	}
	if w.registry != nil {
		_ = w.registry.Destroy()
	}
	if w.display != nil {
		_ = w.display.Context().Close()
	}
	for _, resource := range w.buffers {
		w.releaseBuffer(resource)
	}
}

var _ guiWindow = (*waylandWindow)(nil)
