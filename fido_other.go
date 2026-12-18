// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows || (windows && !amd64 && !arm64)

package fido

import (
	"context"

	authn "github.com/go-authn/fido"
)

// Elevated is false off 64-bit Windows.
func Elevated() bool { return false }

// Devices lists nothing off 64-bit Windows.
func Devices() ([]Device, error) { return nil, ErrUnsupported }

// Transport is unavailable off 64-bit Windows.
func Transport() (authn.Transport, error) { return nil, ErrUnsupported }

// OpenDevice is unavailable off 64-bit Windows.
func OpenDevice(Device) (authn.Transport, error) { return nil, ErrUnsupported }

// Open is unavailable off 64-bit Windows.
func Open(context.Context) (*authn.Key, error) { return nil, ErrUnsupported }
