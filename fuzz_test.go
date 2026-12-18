// Copyright the go-mswin authors. SPDX-License-Identifier: BSD-3-Clause

package fido

import "testing"

func FuzzPathFromDetail(f *testing.F) {
	f.Add([]byte{8, 0, 0, 0, 'a', 0, 0, 0})
	f.Add([]byte{})
	f.Add([]byte{8, 0, 0, 0, 'a', 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := pathFromDetail(b)
		if err == nil && len(s) > 3*maxStringChars {
			t.Fatalf("path of %d bytes escaped the bound", len(s))
		}
	})
}

func FuzzDecodeUTF16(f *testing.F) {
	f.Add([]byte{'a', 0, 0, 0})
	f.Add([]byte{0x00, 0xD8})
	f.Fuzz(func(t *testing.T, b []byte) {
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		if s := decodeUTF16(u); len(s) > 3*maxStringChars {
			t.Fatalf("string of %d bytes escaped the bound", len(s))
		}
	})
}

func FuzzFraming(f *testing.F) {
	f.Add([]byte{0, 1, 2}, 3, 3)
	f.Add(make([]byte, 65), 65, 64)
	f.Fuzz(func(t *testing.T, b []byte, got, in int) {
		if r, err := unframeIn(b, got, in); err == nil {
			if len(r) != in || got != in+1 {
				t.Fatalf("accepted %d bytes for in=%d", got, in)
			}
		}
		if out, err := frameOut(b, in); err == nil && len(out) != in+1 {
			t.Fatalf("frameOut length %d for out=%d", len(out), in)
		}
	})
}

func FuzzSizes(f *testing.F) {
	f.Add(uint32(100), uint16(65))
	f.Fuzz(func(t *testing.T, required uint32, length uint16) {
		if n, err := detailSize(required); err == nil && (n < 0 || n > maxDetailSize) {
			t.Fatalf("detailSize %d", n)
		}
		if n, ok := payloadLen(length); ok && (n < 1 || n > maxReportLen) {
			t.Fatalf("payloadLen %d", n)
		}
	})
}
