// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

// The 64-bit Windows targets only, which is where go-mswin/win32 draws the
// line too. The structure layouts below are 64-bit truths (SP_DEVICE_INTERFACE_DATA
// is 32 bytes here and 28 on 386); windows/386 gets the stub.
//go:build windows && (amd64 || arm64)

package fido

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	authn "github.com/go-authn/fido"
	"golang.org/x/sys/windows"
)

// The DLLs, loaded lazily so that a missing one fails at the call and not at
// import.
var (
	setupapi = windows.NewLazySystemDLL("setupapi.dll")
	hid      = windows.NewLazySystemDLL("hid.dll")

	procEnumDeviceInterfaces = setupapi.NewProc("SetupDiEnumDeviceInterfaces")
	procGetInterfaceDetail   = setupapi.NewProc("SetupDiGetDeviceInterfaceDetailW")

	procGetHidGuid       = hid.NewProc("HidD_GetHidGuid")
	procGetAttributes    = hid.NewProc("HidD_GetAttributes")
	procGetPreparsedData = hid.NewProc("HidD_GetPreparsedData")
	procFreePreparsed    = hid.NewProc("HidD_FreePreparsedData")
	procGetCaps          = hid.NewProc("HidP_GetCaps")
	procGetProductString = hid.NewProc("HidD_GetProductString")
	procGetSerialString  = hid.NewProc("HidD_GetSerialNumberString")
)

const (
	hidpStatusSuccess = 0x00110000 // HIDP_STATUS_SUCCESS
	errorNoMoreItems  = 259
	errorIOPending    = 997
	// maxInterfaces bounds the enumeration: the OS decides how many HID
	// interfaces exist, and this does not trust it to stop.
	maxInterfaces = 4096
	// pollSlice is how long one wait lasts before the context is looked at
	// again. It bounds how long Close waits for a Receive in flight; it is not
	// a timeout, because a person deciding whether to touch the key takes as
	// long as they take.
	pollSlice = 100 // milliseconds
	// writeSlices bounds a write: a key that does not take a 64-byte report in
	// five seconds is gone.
	writeSlices = 50
)

// spDeviceInterfaceData mirrors SP_DEVICE_INTERFACE_DATA (setupapi.h).
type spDeviceInterfaceData struct {
	cbSize   uint32
	class    windows.GUID
	flags    uint32
	reserved uintptr
}

// hiddAttributes mirrors HIDD_ATTRIBUTES (hidsdi.h).
type hiddAttributes struct {
	size                           uint32
	vendorID, productID, versionNo uint16
}

// hidpCaps mirrors HIDP_CAPS (hidpi.h), field for field.
type hidpCaps struct {
	usage, usagePage                      uint16
	inputLen, outputLen, featureLen       uint16
	reserved                              [17]uint16
	linkNodes                             uint16
	inButton, inValue, inData             uint16
	outButton, outValue, outData          uint16
	featureButton, featureValue, featData uint16
}

// Elevated reports whether this process is elevated, which is what Windows
// requires before it lets a process open a FIDO HID device.
func Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// openQuery opens a HID interface with NO access rights, which is enough to
// ask for its attributes and capabilities and is not refused to a process that
// is not elevated.
func openQuery(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
}

func boolean(r uintptr) bool { return r&0xFF != 0 } // BOOLEAN is one byte.

// queryCaps returns the usage page, usage and report lengths of an open handle.
func queryCaps(h windows.Handle) (hidpCaps, error) {
	var pp uintptr
	if r, _, _ := procGetPreparsedData.Call(uintptr(h), uintptr(unsafe.Pointer(&pp))); !boolean(r) {
		return hidpCaps{}, errors.New("fido: HidD_GetPreparsedData failed")
	}
	defer procFreePreparsed.Call(pp)
	var c hidpCaps
	if r, _, _ := procGetCaps.Call(pp, uintptr(unsafe.Pointer(&c))); uint32(r) != hidpStatusSuccess {
		return hidpCaps{}, errors.New("fido: HidP_GetCaps failed")
	}
	return c, nil
}

// hidString reads a product or serial string through one of the HidD_Get*String
// procedures, into a bounded buffer.
func hidString(proc *windows.LazyProc, h windows.Handle) string {
	var buf [maxStringChars]uint16
	r, _, _ := proc.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2))
	if !boolean(r) {
		return ""
	}
	// Whatever the device wrote, the last unit is ours: it terminates the string.
	buf[len(buf)-1] = 0
	return decodeUTF16(buf[:])
}

// Devices lists the security keys attached to this machine.
//
// Listing needs no elevation (interfaces are opened with no access rights);
// opening one for reports does, and says so with [ErrNotElevated].
func Devices() ([]Device, error) {
	var guid windows.GUID
	procGetHidGuid.Call(uintptr(unsafe.Pointer(&guid)))
	set, err := windows.SetupDiGetClassDevsEx(&guid, "", 0, windows.DIGCF_PRESENT|windows.DIGCF_DEVICEINTERFACE, 0, "")
	if err != nil {
		return nil, fmt.Errorf("fido: SetupDiGetClassDevs: %w", err)
	}
	defer windows.SetupDiDestroyDeviceInfoList(set)

	var found []Device
	for i := 0; i < maxInterfaces; i++ {
		data := spDeviceInterfaceData{cbSize: uint32(unsafe.Sizeof(spDeviceInterfaceData{}))}
		r, _, e := procEnumDeviceInterfaces.Call(uintptr(set), 0, uintptr(unsafe.Pointer(&guid)), uintptr(i), uintptr(unsafe.Pointer(&data)))
		if r == 0 {
			if errno, ok := e.(syscall.Errno); ok && errno == errorNoMoreItems {
				break
			}
			return nil, fmt.Errorf("fido: SetupDiEnumDeviceInterfaces: %w", e)
		}
		path, err := interfacePath(set, &data)
		if err != nil {
			continue // one odd interface does not hide the key beside it.
		}
		if d, ok := describe(path); ok {
			found = append(found, d)
		}
	}
	// A stable order, because "the first key" must mean the same thing twice.
	sort.Slice(found, func(i, j int) bool { return found[i].Path < found[j].Path })
	return found, nil
}

// interfacePath runs the two-call pattern of SetupDiGetDeviceInterfaceDetailW.
func interfacePath(set windows.DevInfo, data *spDeviceInterfaceData) (string, error) {
	var required uint32
	procGetInterfaceDetail.Call(uintptr(set), uintptr(unsafe.Pointer(data)), 0, 0, uintptr(unsafe.Pointer(&required)), 0)
	n, err := detailSize(required)
	if err != nil {
		return "", err
	}
	buf := make([]byte, n)
	// cbSize is the size of the FIXED part: 8 on 64-bit (4 + one WCHAR, padded).
	*(*uint32)(unsafe.Pointer(&buf[0])) = 8
	r, _, e := procGetInterfaceDetail.Call(uintptr(set), uintptr(unsafe.Pointer(data)), uintptr(unsafe.Pointer(&buf[0])), uintptr(n), 0, 0)
	if r == 0 {
		return "", fmt.Errorf("fido: SetupDiGetDeviceInterfaceDetail: %w", e)
	}
	return pathFromDetail(buf)
}

// describe asks one interface what it is, and keeps it only if it is CTAPHID.
func describe(path string) (Device, bool) {
	h, err := openQuery(path)
	if err != nil {
		return Device{}, false
	}
	defer windows.CloseHandle(h)
	caps, err := queryCaps(h)
	if err != nil || !speaksCTAP(caps.usagePage, caps.usage) {
		return Device{}, false
	}
	if _, ok := payloadLen(caps.inputLen); !ok {
		return Device{}, false
	}
	if _, ok := payloadLen(caps.outputLen); !ok {
		return Device{}, false
	}
	d := Device{Path: path}
	attr := hiddAttributes{size: uint32(unsafe.Sizeof(hiddAttributes{}))}
	if r, _, _ := procGetAttributes.Call(uintptr(h), uintptr(unsafe.Pointer(&attr))); boolean(r) {
		d.VendorID, d.ProductID = attr.vendorID, attr.productID
	}
	d.Name = hidString(procGetProductString, h)
	d.Serial = hidString(procGetSerialString, h)
	return d, true
}

// op is one overlapped operation. It lives in the heap and in liveOps until it
// has COMPLETED: the kernel holds its address, and a goroutine stack can move.
type op struct {
	ov  windows.Overlapped
	buf []byte
	// n and done: abort found the operation completed (n bytes) despite the
	// cancellation.
	n    uint32
	done bool
}

var liveOps sync.Map

func newOp(n int) (*op, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	o := &op{buf: make([]byte, n)}
	o.ov.HEvent = ev
	liveOps.Store(o, struct{}{})
	return o, nil
}

func (o *op) release() {
	windows.CloseHandle(o.ov.HEvent)
	liveOps.Delete(o)
}

// transport moves CTAPHID reports over a HID handle.
type transport struct {
	dev Device
	h   windows.Handle

	// mu: operations hold it shared, Close holds it exclusively, so the handle
	// is never closed under a call that is using it.
	mu     sync.RWMutex
	closed atomic.Bool

	in, out int // payload sizes, without the report-id byte.
}

// Transport opens the first attached security key.
func Transport() (authn.Transport, error) {
	devs, err := Devices()
	if err != nil {
		return nil, err
	}
	if len(devs) == 0 {
		return nil, ErrNoKey
	}
	return OpenDevice(devs[0])
}

// OpenDevice opens one particular key, for a machine with more than one. It
// needs an elevated process; otherwise it returns [ErrNotElevated].
func OpenDevice(d Device) (authn.Transport, error) {
	p, err := windows.UTF16PtrFromString(d.Path)
	if err != nil {
		return nil, fmt.Errorf("fido: bad device path: %w", err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) {
			return nil, openError(uint32(errno), d, err)
		}
		return nil, fmt.Errorf("fido: opening %s: %w", d, err)
	}
	caps, err := queryCaps(h)
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	in, ok1 := payloadLen(caps.inputLen)
	out, ok2 := payloadLen(caps.outputLen)
	if !speaksCTAP(caps.usagePage, caps.usage) || !ok1 || !ok2 {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("fido: %s is not a CTAPHID interface", d)
	}
	if err := checkReportLens(in, out, d); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &transport{dev: d, h: h, in: in, out: out}, nil
}

// Name is what the device calls itself.
func (t *transport) Name() string { return t.dev.String() }

// wait waits for an issued operation, a slice at a time. stop is asked each
// slice; when it says so the operation is cancelled and waited out, because
// its buffer must not be freed while the kernel may still write to it.
func (t *transport) wait(o *op, slices int, stop func() error) (uint32, error) {
	for i := 0; slices < 0 || i < slices; i++ {
		ev, err := windows.WaitForSingleObject(o.ov.HEvent, pollSlice)
		if err != nil {
			return 0, t.abort(o, fmt.Errorf("fido: waiting on %s: %w", t.dev.Name, err))
		}
		if ev == windows.WAIT_OBJECT_0 {
			var n uint32
			if err := windows.GetOverlappedResult(t.h, &o.ov, &n, false); err != nil {
				return 0, t.failed(err)
			}
			return n, nil
		}
		if err := stop(); err != nil {
			return 0, t.abort(o, err)
		}
	}
	return 0, t.abort(o, fmt.Errorf("fido: %s did not take the report", t.dev.Name))
}

// abort cancels the operation and waits it out. An operation that completed
// just before the cancellation took effect succeeded: abort records its byte
// count in o, and settle then returns it instead of the reason for stopping.
func (t *transport) abort(o *op, why error) error {
	_ = windows.CancelIoEx(t.h, &o.ov)
	var n uint32
	if err := windows.GetOverlappedResult(t.h, &o.ov, &n, true); err == nil {
		o.n, o.done = n, true
	}
	return why
}

// settle turns the outcome of wait into the outcome of the operation: one that
// abort found completed is a success whatever made wait stop.
func settle(o *op, n uint32, err error) (uint32, error) {
	if o.done {
		return o.n, nil
	}
	return n, err
}

func (t *transport) failed(err error) error {
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == windows.ERROR_OPERATION_ABORTED || errno == windows.ERROR_INVALID_HANDLE) && t.closed.Load() {
		return os.ErrClosed
	}
	if errors.As(err, &errno) && (errno == windows.ERROR_DEVICE_NOT_CONNECTED || errno == windows.ERROR_GEN_FAILURE) {
		return fmt.Errorf("fido: %s went away", t.dev.Name)
	}
	return fmt.Errorf("fido: %s: %w", t.dev.Name, err)
}

// issue starts the operation and reports whether it is pending.
func (t *transport) issue(err error) (pending bool, _ error) {
	if err == nil {
		return false, nil // completed at once; the event is signalled.
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == errorIOPending {
		return true, nil
	}
	return false, t.failed(err)
}

// Send writes one report, prefixed with the report-id byte (zero).
func (t *transport) Send(report []byte) error {
	buf, err := frameOut(report, t.out)
	if err != nil {
		return err
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed.Load() {
		return os.ErrClosed
	}
	o, err := newOp(0)
	if err != nil {
		return fmt.Errorf("fido: creating event: %w", err)
	}
	defer o.release()
	o.buf = buf
	var n uint32
	werr := windows.WriteFile(t.h, o.buf, &n, &o.ov)
	if _, err := t.issue(werr); err != nil {
		return err
	}
	// Even an immediate completion is read back through GetOverlappedResult,
	// as Receive does: it is the one place that reports the byte count for an
	// overlapped handle, so the count WriteFile returned is not trusted.
	n, err = t.wait(o, writeSlices, func() error {
		if t.closed.Load() {
			return os.ErrClosed
		}
		return nil
	})
	n, err = settle(o, n, err)
	if err != nil {
		return err
	}
	if int(n) != len(buf) {
		return fmt.Errorf("fido: wrote %d of %d bytes to %s", n, len(buf), t.dev.Name)
	}
	return nil
}

// Receive returns the next report, waiting until one arrives or ctx ends.
func (t *transport) Receive(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed.Load() {
		return nil, os.ErrClosed
	}
	o, err := newOp(t.in + 1)
	if err != nil {
		return nil, fmt.Errorf("fido: creating event: %w", err)
	}
	defer o.release()
	var n uint32
	rerr := windows.ReadFile(t.h, o.buf, &n, &o.ov)
	if _, err := t.issue(rerr); err != nil {
		return nil, err
	}
	// Even an immediate completion is read back through GetOverlappedResult,
	// the one place that reports the byte count for an overlapped handle.
	n, err = t.wait(o, -1, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if t.closed.Load() {
			return os.ErrClosed
		}
		return nil
	})
	n, err = settle(o, n, err)
	if err != nil {
		return nil, err
	}
	return unframeIn(o.buf, int(n), t.in)
}

// Close releases the device. A Receive in flight is cancelled and waited for
// before the handle is closed.
func (t *transport) Close() error {
	if t.closed.Swap(true) {
		return nil
	}
	_ = windows.CancelIoEx(t.h, nil)
	t.mu.Lock()
	defer t.mu.Unlock()
	return windows.CloseHandle(t.h)
}

// Open finds a key and speaks the CTAPHID handshake to it.
func Open(ctx context.Context) (*authn.Key, error) {
	t, err := Transport()
	if err != nil {
		return nil, err
	}
	k, err := authn.Open(ctx, t)
	if err != nil {
		_ = t.Close()
		return nil, err
	}
	return k, nil
}
