// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

// Package fido reaches a FIDO security key on Windows over raw HID, in pure Go
// with CGO_ENABLED=0, and hands it to github.com/go-authn/fido as a transport.
//
// It is a transport and nothing else, like its siblings go-macos/fido and
// go-gnulinux/fido: finding the device and moving 64-byte CTAPHID reports. The
// protocol lives in go-authn/fido.
//
//	k, err := fido.Open(ctx)   // finds the key, speaks the handshake
//	defer k.Close()
//
// # Elevated processes only
//
// Since Windows 10 version 1903 a process that is not elevated cannot open a
// FIDO HID device for reading and writing; the supported route for such a
// process is the WebAuthn API, which is github.com/go-mswin/webauthn. This
// package exists for the case that route cannot serve: a program that must
// talk CTAP itself -- for instance to ask for the fingerprint and never the
// key's PIN, which the Windows dialog does not allow -- and that is running as
// an administrator. It does NOT work around the restriction and it is not a
// transport to ship to ordinary users. A key that is found and cannot be opened
// is reported as [ErrNotElevated], not as [ErrNoKey]; [Elevated] says whether
// this process is the kind that can.
//
// # 64-bit Windows only
//
// amd64 and arm64, where go-mswin/win32 draws the line too. windows/386 and
// every other system get a stub that returns [ErrUnsupported].
package fido

import (
	"errors"
	"fmt"
	"os"
	"unicode/utf16"
)

// ReportSize is the CTAPHID report size, which every FIDO device uses.
const ReportSize = 64

// UsagePageFIDO and UsageCTAPHID identify a HID top-level collection that
// speaks CTAPHID (CTAP 2.1 section 11.2.8.2: "A unique Usage Page is defined
// (0xF1D0) for the FIDO alliance", with CTAPHID as usage 0x01).
const (
	UsagePageFIDO = 0xF1D0
	UsageCTAPHID  = 0x01
)

const (
	// maxReportLen bounds a report payload size taken from a device. CTAPHID
	// uses 64; this leaves room to be wrong without letting a device choose the
	// size of an allocation.
	maxReportLen = 1024

	// maxStringChars bounds a string returned by a device or by the OS, in
	// UTF-16 code units.
	maxStringChars = 512

	// maxDetailSize bounds the buffer asked for an interface detail. A device
	// path is far shorter than this; the OS decides the number, not trusted.
	maxDetailSize = 64 * 1024

	// detailHeader is offsetof(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath):
	// the DWORD cbSize, then the path. It is 4 on 32- and 64-bit alike; only
	// cbSize's VALUE differs (8 on 64-bit, because of trailing padding).
	detailHeader = 4
)

var (
	// ErrNoKey is returned when nothing on this machine speaks CTAP.
	ErrNoKey = errors.New("fido: no security key is attached")

	// ErrNotElevated is returned when a key was FOUND and Windows refused to
	// open it with ERROR_ACCESS_DENIED and this process is not elevated (an
	// elevated process gets [ErrAccessDenied] instead).
	//
	// Since Windows 10 1903 that is the answer to any process that is not
	// elevated. It is deliberately distinct from ErrNoKey: reporting "no key"
	// would send a person to check a cable when the answer is "run as
	// administrator".
	ErrNotElevated = errors.New("fido: a security key is attached but Windows refuses to open it: " +
		"since Windows 10 1903 only an elevated (administrator) process may open a FIDO HID device")

	// ErrAccessDenied is returned when Windows refused to open a key with
	// ERROR_ACCESS_DENIED although this process IS elevated. Elevation is then
	// not the cause: another holder has the device (some security software and
	// the Windows WebAuthn service itself can), or a policy forbids it. It wraps
	// [os.ErrPermission].
	ErrAccessDenied = fmt.Errorf("fido: a security key is attached and this process is elevated, "+
		"but Windows still refuses to open it (another holder or a policy): %w", os.ErrPermission)

	// ErrBusy is returned when another process holds the key exclusively.
	ErrBusy = errors.New("fido: the security key is in use by another process")

	// ErrUnsupported is what this package reports on any system but 64-bit
	// Windows.
	ErrUnsupported = errors.New("fido: only 64-bit Windows (amd64, arm64) is implemented here; " +
		"see go-macos/fido, go-gnulinux/fido and go-authn/fido")
)

// Device is one HID top-level collection that speaks CTAPHID.
type Device struct {
	// Path is the device interface path to open. It is opaque: Windows says
	// not to parse it.
	Path string
	// VendorID and ProductID identify the model (HidD_GetAttributes).
	VendorID, ProductID uint16
	// Name is the product string the device reports, for a person to read.
	Name string
	// Serial is the device's serial number string, empty when it has none.
	Serial string
}

// String names the device the way an error message should.
func (d Device) String() string {
	if d.Name == "" {
		return fmt.Sprintf("%04x:%04x", d.VendorID, d.ProductID)
	}
	return fmt.Sprintf("%s (%04x:%04x)", d.Name, d.VendorID, d.ProductID)
}

// speaksCTAP reports whether a collection's usage page and usage are CTAPHID.
func speaksCTAP(usagePage, usage uint16) bool {
	return usagePage == UsagePageFIDO && usage == UsageCTAPHID
}

// payloadLen turns a HIDP_CAPS report length into a payload size. HIDP_CAPS
// lengths include the report-ID byte, which CTAPHID sets to zero, so a FIDO
// device reports 65 for a 64-byte report. A length with no room for a payload,
// or one that would make a device choose the size of an allocation, is refused.
func payloadLen(byteLength uint16) (int, bool) {
	n := int(byteLength) - 1
	if n < 1 || n > maxReportLen {
		return 0, false
	}
	return n, true
}

// checkReportLens refuses a device whose reports are not the CTAPHID size.
// CTAP 2.1 fixes the report at ReportSize bytes; a device declaring another
// length would be opened and then fail every Send, so OpenDevice refuses it up
// front with a clear error. Devices still lists it, so a person can see it.
func checkReportLens(in, out int, d Device) error {
	if in != ReportSize || out != ReportSize {
		return fmt.Errorf("fido: %s declares %d-byte input and %d-byte output reports, "+
			"CTAPHID requires %d", d, in, out, ReportSize)
	}
	return nil
}

// frameOut builds the buffer WriteFile takes: the report-ID byte (zero) and
// the report. The report must be exactly the size the device declared.
func frameOut(report []byte, out int) ([]byte, error) {
	if out < 1 || out > maxReportLen || len(report) != out {
		return nil, fmt.Errorf("fido: report is %d bytes, the device takes %d", len(report), out)
	}
	buf := make([]byte, out+1) // buf[0] is the report id, zero for CTAPHID.
	copy(buf[1:], report)
	return buf, nil
}

// unframeIn validates what ReadFile returned and strips the report-ID byte.
// got is the byte count ReadFile reported; the buffer holds in+1 bytes.
func unframeIn(buf []byte, got, in int) ([]byte, error) {
	if in < 1 || in > maxReportLen || got != in+1 || len(buf) < got {
		return nil, fmt.Errorf("fido: read %d bytes, expected %d", got, in+1)
	}
	if buf[0] != 0 {
		return nil, fmt.Errorf("fido: report carries id %d, CTAPHID uses none", buf[0])
	}
	return append([]byte(nil), buf[1:got]...), nil
}

// decodeUTF16 reads a NUL-terminated UTF-16 string out of a buffer a device or
// the OS filled. It never reads past the buffer or past maxStringChars, and it
// does not fail: an unpaired surrogate becomes U+FFFD.
func decodeUTF16(u []uint16) string {
	if len(u) > maxStringChars {
		u = u[:maxStringChars]
	}
	for i, c := range u {
		if c == 0 {
			u = u[:i]
			break
		}
	}
	return string(utf16.Decode(u))
}

// detailSize validates the size SetupDiGetDeviceInterfaceDetailW says it needs
// before a buffer of that size is allocated: at least the fixed part plus one
// NUL, and bounded.
func detailSize(required uint32) (int, error) {
	if required < detailHeader+2 || required > maxDetailSize {
		return 0, fmt.Errorf("fido: device interface detail of %d bytes is not credible", required)
	}
	return int(required), nil
}

// pathFromDetail extracts the device path from an SP_DEVICE_INTERFACE_DETAIL_DATA_W
// buffer: a DWORD cbSize, then NUL-terminated UTF-16LE. The terminator must be
// inside the buffer, since the OS wrote it and a short buffer is not to be read
// past.
func pathFromDetail(buf []byte) (string, error) {
	if len(buf) < detailHeader+2 {
		return "", fmt.Errorf("fido: device interface detail is %d bytes", len(buf))
	}
	body := buf[detailHeader:]
	n := len(body) / 2
	if n > maxStringChars {
		n = maxStringChars
	}
	u := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		c := uint16(body[2*i]) | uint16(body[2*i+1])<<8
		if c == 0 {
			return string(utf16.Decode(u)), nil
		}
		u = append(u, c)
	}
	return "", errors.New("fido: device path is not terminated")
}

// Win32 error numbers this package maps, from winerror.h.
const (
	errorAccessDenied     = 5
	errorSharingViolation = 32
)

// isElevated is Elevated, as a variable so a test can answer for a process of
// either kind.
var isElevated = Elevated

// openError turns the error CreateFileW returned into one a caller can act on.
//
// An access-denied answer to an elevated process is not a matter of elevation,
// so it is told apart through isElevated.
func openError(code uint32, d Device, cause error) error {
	switch code {
	case errorAccessDenied:
		if isElevated() {
			return fmt.Errorf("%w: %s", ErrAccessDenied, d)
		}
		return fmt.Errorf("%w: %s", ErrNotElevated, d)
	case errorSharingViolation:
		return fmt.Errorf("%w: %s", ErrBusy, d)
	}
	return fmt.Errorf("fido: opening %s: %w", d, cause)
}
