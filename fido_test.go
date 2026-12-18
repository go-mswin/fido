// Copyright the go-mswin authors. SPDX-License-Identifier: BSD-3-Clause

package fido

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf16"
)

func utf16le(s string, nul bool) []byte {
	var b []byte
	for _, c := range utf16.Encode([]rune(s)) {
		b = append(b, byte(c), byte(c>>8))
	}
	if nul {
		b = append(b, 0, 0)
	}
	return b
}

func TestSpeaksCTAP(t *testing.T) {
	cases := []struct {
		page, usage uint16
		want        bool
	}{
		{0xF1D0, 0x01, true},
		{0xF1D0, 0x20, false},
		{0x0001, 0x01, false},
		{0x0000, 0x00, false},
	}
	for _, c := range cases {
		if got := speaksCTAP(c.page, c.usage); got != c.want {
			t.Errorf("speaksCTAP(%#x,%#x)=%v", c.page, c.usage, got)
		}
	}
}

func TestPayloadLen(t *testing.T) {
	cases := []struct {
		in   uint16
		want int
		ok   bool
	}{
		{65, 64, true}, {2, 1, true}, {1025, 1024, true},
		{0, 0, false}, {1, 0, false}, {1026, 0, false}, {65535, 0, false},
	}
	for _, c := range cases {
		n, ok := payloadLen(c.in)
		if n != c.want || ok != c.ok {
			t.Errorf("payloadLen(%d)=%d,%v", c.in, n, ok)
		}
	}
}

func TestFrameOut(t *testing.T) {
	r := bytes.Repeat([]byte{7}, ReportSize)
	b, err := frameOut(r, ReportSize)
	if err != nil || len(b) != ReportSize+1 || b[0] != 0 || !bytes.Equal(b[1:], r) {
		t.Fatalf("frameOut: %v %v", b, err)
	}
	if _, err := frameOut(r[:10], ReportSize); err == nil {
		t.Fatal("short report accepted")
	}
	if _, err := frameOut(append(r, 1), ReportSize); err == nil {
		t.Fatal("long report accepted")
	}
}

func TestUnframeIn(t *testing.T) {
	buf := make([]byte, 65)
	for i := 1; i < 65; i++ {
		buf[i] = byte(i)
	}
	r, err := unframeIn(buf, 65, 64)
	if err != nil || len(r) != 64 || r[0] != 1 {
		t.Fatalf("unframeIn: %v %v", r, err)
	}
	r[0] = 99
	if buf[1] != 1 {
		t.Fatal("result aliases the read buffer")
	}
	if _, err := unframeIn(buf, 64, 64); err == nil {
		t.Fatal("short read accepted")
	}
	if _, err := unframeIn(buf, 66, 64); err == nil {
		t.Fatal("long read accepted")
	}
	if _, err := unframeIn(buf[:10], 65, 64); err == nil {
		t.Fatal("buffer shorter than the count accepted")
	}
	buf[0] = 3
	if _, err := unframeIn(buf, 65, 64); err == nil {
		t.Fatal("non-zero report id accepted")
	}
}

func TestDecodeUTF16(t *testing.T) {
	if got := decodeUTF16([]uint16{'Y', 'u', 'b', 'i', 0, 'x'}); got != "Yubi" {
		t.Errorf("got %q", got)
	}
	if got := decodeUTF16(nil); got != "" {
		t.Errorf("got %q", got)
	}
	if got := decodeUTF16([]uint16{0xD800}); got != "\uFFFD" {
		t.Errorf("unpaired surrogate: %q", got)
	}
	long := make([]uint16, 5000)
	for i := range long {
		long[i] = 'a'
	}
	if got := decodeUTF16(long); len(got) != maxStringChars {
		t.Errorf("unbounded: %d", len(got))
	}
}

func TestDetailSize(t *testing.T) {
	for _, bad := range []uint32{0, 1, 5, maxDetailSize + 1, 1 << 31, 1<<32 - 1} {
		if _, err := detailSize(bad); err == nil {
			t.Errorf("detailSize(%d) accepted", bad)
		}
	}
	for _, good := range []uint32{6, 100, maxDetailSize} {
		if n, err := detailSize(good); err != nil || n != int(good) {
			t.Errorf("detailSize(%d)=%d,%v", good, n, err)
		}
	}
}

func TestPathFromDetail(t *testing.T) {
	buf := append([]byte{8, 0, 0, 0}, utf16le(`\\?\hid#vid_1050`, true)...)
	got, err := pathFromDetail(buf)
	if err != nil || got != `\\?\hid#vid_1050` {
		t.Fatalf("got %q, %v", got, err)
	}
	// Bytes after the terminator are ignored.
	if got, err := pathFromDetail(append(buf, 'z', 0)); err != nil || got != `\\?\hid#vid_1050` {
		t.Fatalf("trailing: %q, %v", got, err)
	}
	// A buffer too short to hold the fixed part and one character is refused
	// with its size, and never indexed past its end: a panic is reported as a
	// failed assertion, so the guard is held by a test and not by luck.
	for _, n := range []int{0, 3, 4, 5} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%d-byte buffer panicked: %v", n, r)
				}
			}()
			_, err := pathFromDetail(make([]byte, n))
			if err == nil || !strings.Contains(err.Error(), "bytes") {
				t.Errorf("%d-byte buffer: %v", n, err)
			}
		}()
	}
	if _, err := pathFromDetail(make([]byte, 6)); err != nil {
		t.Errorf("6-byte buffer holding the empty path: %v", err)
	}
	if _, err := pathFromDetail(append([]byte{8, 0, 0, 0}, utf16le("abc", false)...)); err == nil {
		t.Error("unterminated path accepted")
	}
	huge := append([]byte{8, 0, 0, 0}, utf16le(strings.Repeat("a", 2000), true)...)
	if _, err := pathFromDetail(huge); err == nil {
		t.Error("path longer than the bound accepted")
	}
	// An odd trailing byte must not be read as half a character.
	odd := append([]byte{8, 0, 0, 0}, utf16le("ab", false)...)
	if _, err := pathFromDetail(append(odd, 'c')); err == nil {
		t.Error("odd unterminated buffer accepted")
	}
}

func TestOpenError(t *testing.T) {
	d := Device{Name: "Key", VendorID: 0x1050, ProductID: 0x0407}
	cause := errors.New("boom")
	defer func(f func() bool) { isElevated = f }(isElevated)
	isElevated = func() bool { return false }
	if err := openError(5, d, cause); !errors.Is(err, ErrNotElevated) || errors.Is(err, ErrAccessDenied) ||
		!strings.Contains(err.Error(), "1050:0407") {
		t.Errorf("access denied, not elevated: %v", err)
	}
	// Elevated: elevation is not the cause, so the answer must not claim it is.
	isElevated = func() bool { return true }
	err := openError(5, d, cause)
	if !errors.Is(err, ErrAccessDenied) || !errors.Is(err, os.ErrPermission) || errors.Is(err, ErrNotElevated) ||
		!strings.Contains(err.Error(), "1050:0407") {
		t.Errorf("access denied, elevated: %v", err)
	}
	for _, el := range []bool{false, true} {
		isElevated = func() bool { return el }
		if err := openError(32, d, cause); !errors.Is(err, ErrBusy) {
			t.Errorf("sharing (elevated=%v): %v", el, err)
		}
		err := openError(2, d, cause)
		if !errors.Is(err, cause) || errors.Is(err, ErrNotElevated) || errors.Is(err, ErrAccessDenied) {
			t.Errorf("other (elevated=%v): %v", el, err)
		}
	}
}

func TestCheckReportLens(t *testing.T) {
	d := Device{Name: "Key", VendorID: 1, ProductID: 2}
	if err := checkReportLens(ReportSize, ReportSize, d); err != nil {
		t.Errorf("64/64 refused: %v", err)
	}
	for _, c := range [][2]int{{ReportSize + 1, ReportSize}, {ReportSize, ReportSize - 1}, {8, 8}, {0, 0}} {
		err := checkReportLens(c[0], c[1], d)
		if err == nil || !strings.Contains(err.Error(), "CTAPHID requires 64") {
			t.Errorf("in=%d out=%d: %v", c[0], c[1], err)
		}
	}
}

func TestNotElevatedNamesElevation(t *testing.T) {
	if !strings.Contains(ErrNotElevated.Error(), "elevat") {
		t.Fatal("ErrNotElevated must name elevation")
	}
}

func TestDeviceString(t *testing.T) {
	if got := (Device{VendorID: 1, ProductID: 2}).String(); got != "0001:0002" {
		t.Errorf("got %q", got)
	}
	if got := (Device{Name: "K", VendorID: 1, ProductID: 2}).String(); got != "K (0001:0002)" {
		t.Errorf("got %q", got)
	}
}

// Found by FuzzFraming: a negative declared size must be refused, not sliced.
func TestFramingRefusesBadSizes(t *testing.T) {
	for _, n := range []int{-24, -1, 0, maxReportLen + 1} {
		if _, err := unframeIn(make([]byte, 8), n+1, n); err == nil {
			t.Errorf("unframeIn accepted size %d", n)
		}
		if _, err := frameOut(nil, n); err == nil {
			t.Errorf("frameOut accepted size %d", n)
		}
	}
}
