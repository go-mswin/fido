// Copyright the go-mswin authors. SPDX-License-Identifier: BSD-3-Clause

//go:build !windows || (windows && !amd64 && !arm64)

package fido

import (
	"context"
	"errors"
	"testing"
)

func TestStubs(t *testing.T) {
	if Elevated() {
		t.Error("Elevated on an unsupported platform")
	}
	if _, err := Devices(); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Devices: %v", err)
	}
	if _, err := Transport(); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Transport: %v", err)
	}
	if _, err := OpenDevice(Device{}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("OpenDevice: %v", err)
	}
	if _, err := Open(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Open: %v", err)
	}
}
