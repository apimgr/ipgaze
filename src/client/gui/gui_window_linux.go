//go:build linux

package gui

import (
	"errors"
	"image"
	"os"
	"sync"

	"github.com/gogpu/gg"
	"github.com/gogpu/gpucontext"
	"github.com/jezek/xgb"
	"github.com/jezek/xgb/xproto"
)

type linuxWindow struct {
	conn            *xgb.Conn
	win             xproto.Window
	gc              xproto.Gcontext
	w, h            int
	deleteAtom      xproto.Atom
	keyMap          map[byte]gpucontext.Key
	mu              sync.Mutex
	closed          bool
	resourcesClosed bool
	theme           *linuxThemeDetector
	draw            func(*gg.Context, int, int)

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

func guiBackendAvailable() bool { return true }

func newGUIWindow(title string, width, height int) (guiWindow, error) {
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		return newWaylandWindow(title, width, height)
	}
	conn, err := xgb.NewConn()
	if err != nil {
		return nil, err
	}
	screen := xproto.Setup(conn).DefaultScreen(conn)
	win, err := xproto.NewWindowId(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	mask := uint32(xproto.CwBackPixel | xproto.CwEventMask)
	values := []uint32{screen.WhitePixel, xproto.EventMaskExposure | xproto.EventMaskStructureNotify | xproto.EventMaskKeyPress | xproto.EventMaskKeyRelease | xproto.EventMaskButtonPress | xproto.EventMaskButtonRelease | xproto.EventMaskPointerMotion | xproto.EventMaskFocusChange}
	if err := xproto.CreateWindowChecked(conn, screen.RootDepth, win, screen.Root, 0, 0, uint16(width), uint16(height), 0, xproto.WindowClassInputOutput, screen.RootVisual, mask, values).Check(); err != nil {
		conn.Close()
		return nil, err
	}
	gc, err := xproto.NewGcontextId(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := xproto.CreateGCChecked(conn, gc, xproto.Drawable(win), 0, nil).Check(); err != nil {
		conn.Close()
		return nil, err
	}
	_ = xproto.ChangePropertyChecked(conn, xproto.PropModeReplace, win, xproto.AtomWmName, xproto.AtomString, 8, uint32(len(title)), []byte(title)).Check()
	deleteAtom, atomErr := internAtom(conn, "WM_DELETE_WINDOW")
	if atomErr == nil {
		protocolsAtom, atomErr := internAtom(conn, "WM_PROTOCOLS")
		if atomErr == nil {
			_ = xproto.ChangePropertyChecked(conn, xproto.PropModeReplace, win, protocolsAtom, xproto.AtomAtom, 32, 1, atomWords(deleteAtom)).Check()
		}
	}
	if err := xproto.MapWindowChecked(conn, win).Check(); err != nil {
		conn.Close()
		return nil, err
	}
	keyMap := make(map[byte]gpucontext.Key)
	if mapping, mapErr := xproto.GetKeyboardMapping(conn, 8, 248).Reply(); mapErr == nil {
		for code := 8; code < 256; code++ {
			index := (code - 8) * int(mapping.KeysymsPerKeycode)
			if index < len(mapping.Keysyms) {
				keyMap[byte(code)] = xKey(uint32(mapping.Keysyms[index]))
			}
		}
	}
	return &linuxWindow{conn: conn, win: win, gc: gc, w: width, h: height, deleteAtom: deleteAtom, keyMap: keyMap, theme: newLinuxThemeDetector()}, nil
}

func internAtom(conn *xgb.Conn, name string) (xproto.Atom, error) {
	cookie := xproto.InternAtom(conn, false, uint16(len(name)), name)
	reply, err := cookie.Reply()
	if err != nil {
		return 0, err
	}
	return reply.Atom, nil
}

func atomWords(atom xproto.Atom) []byte {
	return []byte{byte(atom), byte(atom >> 8), byte(atom >> 16), byte(atom >> 24)}
}

func (w *linuxWindow) Size() (int, int)     { w.mu.Lock(); defer w.mu.Unlock(); return w.w, w.h }
func (w *linuxWindow) ScaleFactor() float64 { return 1 }
func (w *linuxWindow) RequestRedraw() {
	if !w.closed {
		_ = xproto.ClearArea(w.conn, false, w.win, 0, 0, 0, 0)
	}
}
func (w *linuxWindow) DarkMode() bool                 { return w.theme.darkMode() }
func (w *linuxWindow) ClipboardRead() (string, error) { return "", nil }
func (w *linuxWindow) ClipboardWrite(string) error {
	return errors.New("clipboard is unavailable on this Linux backend")
}
func (w *linuxWindow) SetCursor(gpucontext.CursorShape)          {}
func (w *linuxWindow) ReduceMotion() bool                        { return false }
func (w *linuxWindow) HighContrast() bool                        { return false }
func (w *linuxWindow) FontScale() float32                        { return 1 }
func (w *linuxWindow) SubpixelLayout() gpucontext.SubpixelLayout { return gpucontext.SubpixelNone }
func (w *linuxWindow) FontSmoothing() gpucontext.FontSmoothing {
	return gpucontext.FontSmoothingGrayscale
}

func (w *linuxWindow) OnKeyPress(fn func(gpucontext.Key, gpucontext.Modifiers)) {
	w.onKeyPress = append(w.onKeyPress, fn)
}
func (w *linuxWindow) OnKeyRelease(fn func(gpucontext.Key, gpucontext.Modifiers)) {
	w.onKeyRelease = append(w.onKeyRelease, fn)
}
func (w *linuxWindow) OnTextInput(fn func(string))           { w.onText = append(w.onText, fn) }
func (w *linuxWindow) OnMouseMove(fn func(float64, float64)) { w.onMove = append(w.onMove, fn) }
func (w *linuxWindow) OnMousePress(fn func(gpucontext.MouseButton, float64, float64)) {
	w.onPress = append(w.onPress, fn)
}
func (w *linuxWindow) OnMouseRelease(fn func(gpucontext.MouseButton, float64, float64)) {
	w.onRelease = append(w.onRelease, fn)
}
func (w *linuxWindow) OnScroll(fn func(float64, float64)) { w.onScroll = append(w.onScroll, fn) }
func (w *linuxWindow) OnResize(fn func(int, int))         { w.onResize = append(w.onResize, fn) }
func (w *linuxWindow) OnFocus(fn func(bool))              { w.onFocus = append(w.onFocus, fn) }
func (w *linuxWindow) OnIMECompositionStart(fn func())    { w.onIMEStart = append(w.onIMEStart, fn) }
func (w *linuxWindow) OnIMECompositionUpdate(fn func(gpucontext.IMEState)) {
	w.onIMEUpdate = append(w.onIMEUpdate, fn)
}
func (w *linuxWindow) OnIMECompositionEnd(fn func(string)) { w.onIMEEnd = append(w.onIMEEnd, fn) }

func (w *linuxWindow) Run(draw func(*gg.Context, int, int)) error {
	w.draw = draw
	defer w.Close()
	for !w.closed {
		event, err := w.conn.WaitForEvent()
		if err != nil {
			return err
		}
		switch e := event.(type) {
		case xproto.ExposeEvent:
			if e.Count == 0 {
				w.render()
			}
		case xproto.ConfigureNotifyEvent:
			w.mu.Lock()
			changed := w.w != int(e.Width) || w.h != int(e.Height)
			w.w, w.h = int(e.Width), int(e.Height)
			width, height := w.w, w.h
			w.mu.Unlock()
			if changed {
				for _, fn := range w.onResize {
					fn(width, height)
				}
				w.render()
			}
		case xproto.MotionNotifyEvent:
			for _, fn := range w.onMove {
				fn(float64(e.EventX), float64(e.EventY))
			}
		case xproto.KeyPressEvent:
			key := w.keyMap[byte(e.Detail)]
			mods := xModifiers(e.State)
			for _, fn := range w.onKeyPress {
				fn(key, mods)
			}
			if text := xText(key, mods); text != "" {
				for _, fn := range w.onText {
					fn(text)
				}
			}
		case xproto.KeyReleaseEvent:
			for _, fn := range w.onKeyRelease {
				fn(w.keyMap[byte(e.Detail)], xModifiers(e.State))
			}
		case xproto.ButtonPressEvent:
			if e.Detail >= 4 && e.Detail <= 7 {
				dx, dy := 0.0, 0.0
				if e.Detail == 6 {
					dx = -1
				}
				if e.Detail == 7 {
					dx = 1
				}
				if e.Detail == 4 {
					dy = -1
				}
				if e.Detail == 5 {
					dy = 1
				}
				for _, fn := range w.onScroll {
					fn(dx, dy)
				}
			} else if button, ok := xButton(byte(e.Detail)); ok {
				for _, fn := range w.onPress {
					fn(button, float64(e.EventX), float64(e.EventY))
				}
			}
		case xproto.ButtonReleaseEvent:
			if button, ok := xButton(byte(e.Detail)); ok {
				for _, fn := range w.onRelease {
					fn(button, float64(e.EventX), float64(e.EventY))
				}
			}
		case xproto.FocusInEvent:
			for _, fn := range w.onFocus {
				fn(true)
			}
		case xproto.FocusOutEvent:
			for _, fn := range w.onFocus {
				fn(false)
			}
		case xproto.ClientMessageEvent:
			if e.Format == 32 && xproto.Atom(e.Data.Data32[0]) == w.deleteAtom {
				w.closed = true
			}
		case xproto.DestroyNotifyEvent:
			w.closed = true
		}
	}
	return nil
}

func (w *linuxWindow) render() {
	w.mu.Lock()
	width, height := w.w, w.h
	w.mu.Unlock()
	if width <= 0 || height <= 0 {
		return
	}
	ctx := gg.NewContext(width, height)
	w.draw(ctx, width, height)
	rgba, ok := ctx.Image().(*image.RGBA)
	if !ok {
		_ = ctx.Close()
		return
	}
	setup := xproto.Setup(w.conn)
	screen := setup.DefaultScreen(w.conn)
	var visual *xproto.VisualInfo
	for _, depth := range screen.AllowedDepths {
		if depth.Depth == screen.RootDepth {
			for i := range depth.Visuals {
				if depth.Visuals[i].VisualId == screen.RootVisual {
					visual = &depth.Visuals[i]
					break
				}
			}
		}
	}
	var format *xproto.Format
	for i := range setup.PixmapFormats {
		if setup.PixmapFormats[i].Depth == screen.RootDepth {
			format = &setup.PixmapFormats[i]
			break
		}
	}
	if visual == nil || format == nil || format.BitsPerPixel%8 != 0 || format.ScanlinePad == 0 {
		_ = ctx.Close()
		return
	}
	data, err := packXImage(rgba, width, height, visual.RedMask, visual.GreenMask, visual.BlueMask, int(format.BitsPerPixel), int(format.ScanlinePad), setup.ImageByteOrder == xproto.ImageOrderLSBFirst)
	if err == nil {
		_ = xproto.PutImageChecked(w.conn, xproto.ImageFormatZPixmap, xproto.Drawable(w.win), w.gc, uint16(width), uint16(height), 0, 0, 0, screen.RootDepth, data).Check()
	}
	_ = ctx.Close()
}

func packXImage(source *image.RGBA, width, height int, redMask, greenMask, blueMask uint32, bitsPerPixel, scanlinePad int, littleEndian bool) ([]byte, error) {
	bytesPerPixel := bitsPerPixel / 8
	if source == nil || width <= 0 || height <= 0 || bytesPerPixel < 2 || bytesPerPixel > 4 || scanlinePad <= 0 {
		return nil, errors.New("unsupported X11 image format")
	}
	rowBits := width * bitsPerPixel
	rowBytes := ((rowBits + scanlinePad - 1) / scanlinePad) * scanlinePad / 8
	data := make([]byte, rowBytes*height)
	redShift, greenShift, blueShift := maskShift(redMask), maskShift(greenMask), maskShift(blueMask)
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			off := y*source.Stride + x*4
			pixel := componentPixel(uint32(source.Pix[off]), redMask, redShift) | componentPixel(uint32(source.Pix[off+1]), greenMask, greenShift) | componentPixel(uint32(source.Pix[off+2]), blueMask, blueShift)
			dst := y*rowBytes + x*bytesPerPixel
			for i := 0; i < bytesPerPixel; i++ {
				shift := 8 * i
				if !littleEndian {
					shift = 8 * (bytesPerPixel - 1 - i)
				}
				data[dst+i] = byte(pixel >> shift)
			}
		}
	}
	return data, nil
}

func maskShift(mask uint32) uint {
	if mask == 0 {
		return 0
	}
	var shift uint
	for mask&(1<<shift) == 0 {
		shift++
	}
	return shift
}
func componentPixel(value, mask uint32, shift uint) uint32 {
	if mask == 0 {
		return 0
	}
	max := mask >> shift
	return ((value*max + 127) / 255 << shift) & mask
}

func xButton(detail byte) (gpucontext.MouseButton, bool) {
	switch detail {
	case 1:
		return gpucontext.MouseButtonLeft, true
	case 2:
		return gpucontext.MouseButtonMiddle, true
	case 3:
		return gpucontext.MouseButtonRight, true
	default:
		return 0, false
	}
}

func xKey(symbol uint32) gpucontext.Key {
	if symbol >= 'a' && symbol <= 'z' {
		return gpucontext.Key(int(gpucontext.KeyA) + int(symbol-'a'))
	}
	if symbol >= 'A' && symbol <= 'Z' {
		return gpucontext.Key(int(gpucontext.KeyA) + int(symbol-'A'))
	}
	if symbol >= '0' && symbol <= '9' {
		return gpucontext.Key(int(gpucontext.Key0) + int(symbol-'0'))
	}
	switch symbol {
	case '-', '_':
		return gpucontext.KeyMinus
	case '=', '+':
		return gpucontext.KeyEqual
	case '[', '{':
		return gpucontext.KeyLeftBracket
	case ']', '}':
		return gpucontext.KeyRightBracket
	case '\\', '|':
		return gpucontext.KeyBackslash
	case ';', ':':
		return gpucontext.KeySemicolon
	case '\'', '"':
		return gpucontext.KeyApostrophe
	case '`', '~':
		return gpucontext.KeyGrave
	case ',', '<':
		return gpucontext.KeyComma
	case '.', '>':
		return gpucontext.KeyPeriod
	case '/', '?':
		return gpucontext.KeySlash
	case 0xff1b:
		return gpucontext.KeyEscape
	case 0xff09:
		return gpucontext.KeyTab
	case 0xff08:
		return gpucontext.KeyBackspace
	case 0xff0d:
		return gpucontext.KeyEnter
	case 0x20:
		return gpucontext.KeySpace
	case 0xff51:
		return gpucontext.KeyLeft
	case 0xff53:
		return gpucontext.KeyRight
	case 0xff52:
		return gpucontext.KeyUp
	case 0xff54:
		return gpucontext.KeyDown
	default:
		return gpucontext.KeyUnknown
	}
}

func xModifiers(state uint16) gpucontext.Modifiers {
	var mods gpucontext.Modifiers
	if state&1 != 0 {
		mods |= gpucontext.ModShift
	}
	if state&4 != 0 {
		mods |= gpucontext.ModControl
	}
	if state&8 != 0 {
		mods |= gpucontext.ModAlt
	}
	if state&64 != 0 {
		mods |= gpucontext.ModSuper
	}
	return mods
}

func xText(key gpucontext.Key, mods gpucontext.Modifiers) string {
	if key >= gpucontext.KeyA && key <= gpucontext.KeyZ {
		letter := rune('a' + int(key-gpucontext.KeyA))
		if mods.HasShift() {
			letter -= 'a' - 'A'
		}
		return string(letter)
	}
	if key >= gpucontext.Key0 && key <= gpucontext.Key9 {
		digit := rune('0' + int(key-gpucontext.Key0))
		if mods.HasShift() {
			return map[rune]string{'0': ")", '1': "!", '2': "@", '3': "#", '4': "$", '5': "%", '6': "^", '7': "&", '8': "*", '9': "("}[digit]
		}
		return string(digit)
	}
	if key >= gpucontext.KeyMinus && key <= gpucontext.KeySlash {
		shifted := map[gpucontext.Key]string{gpucontext.KeyMinus: "_", gpucontext.KeyEqual: "+", gpucontext.KeyLeftBracket: "{", gpucontext.KeyRightBracket: "}", gpucontext.KeyBackslash: "|", gpucontext.KeySemicolon: ":", gpucontext.KeyApostrophe: "\"", gpucontext.KeyGrave: "~", gpucontext.KeyComma: "<", gpucontext.KeyPeriod: ">", gpucontext.KeySlash: "?"}
		plain := map[gpucontext.Key]string{gpucontext.KeyMinus: "-", gpucontext.KeyEqual: "=", gpucontext.KeyLeftBracket: "[", gpucontext.KeyRightBracket: "]", gpucontext.KeyBackslash: "\\", gpucontext.KeySemicolon: ";", gpucontext.KeyApostrophe: "'", gpucontext.KeyGrave: "`", gpucontext.KeyComma: ",", gpucontext.KeyPeriod: ".", gpucontext.KeySlash: "/"}
		if mods.HasShift() {
			return shifted[key]
		}
		return plain[key]
	}
	if key == gpucontext.KeySpace {
		return " "
	}
	return ""
}

func (w *linuxWindow) Close() {
	w.mu.Lock()
	if w.resourcesClosed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	w.resourcesClosed = true
	w.mu.Unlock()
	if w.conn != nil {
		_ = xproto.DestroyWindow(w.conn, w.win).Check()
		w.conn.Close()
		w.conn = nil
	}
}
