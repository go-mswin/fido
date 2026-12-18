// Copyright the go-mswin authors. SPDX-License-Identifier: BSD-3-Clause

//go:build windows && (amd64 || arm64)

package fido

import (
	"testing"
	"unsafe"
)

// The structs mirror C layouts the kernel fills; a wrong size corrupts memory.
func TestStructLayouts(t *testing.T) {
	if n := unsafe.Sizeof(spDeviceInterfaceData{}); n != 32 {
		t.Errorf("SP_DEVICE_INTERFACE_DATA is %d bytes on 64-bit, want 32", n)
	}
	if n := unsafe.Sizeof(hiddAttributes{}); n != 12 {
		t.Errorf("HIDD_ATTRIBUTES is %d bytes, want 12", n)
	}
	if n := unsafe.Sizeof(hidpCaps{}); n != 64 {
		t.Errorf("HIDP_CAPS is %d bytes, want 64", n)
	}
}

// Enumeration needs no key and no elevation; with none attached it is empty.
func TestDevicesDoesNotFail(t *testing.T) {
	if _, err := Devices(); err != nil {
		t.Fatalf("Devices: %v", err)
	}
}
