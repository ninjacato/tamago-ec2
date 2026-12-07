// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package main

import (
	"errors"
	"strings"

	"github.com/usbarmory/go-boot/uefi"
	"github.com/usbarmory/go-boot/uefi/x64"
)

// Tailscale vendor GUID for UEFI NVRAM state variables.
var tsVendorGUID = uefi.MustParseGUID("a1b2c3d4-e5f6-4789-abcd-0123456789ab")

// efiStore stores state in UEFI non-volatile
// variables. Each StateKey maps to a UEFI variable named "ts-<key>"
// under tsVendorGUID. Variables persist across reboots and EC2
// stop/start cycles.
type efiStore struct{}

var errStateNotExist = errors.New("no state with given ID")

func (s *efiStore) ReadState(id string) ([]byte, error) {
	name := "ts-" + id
	_, data, err := x64.UEFI.Runtime.GetVariable(name, tsVendorGUID, true)
	if err != nil {
		if errors.Is(err, uefi.ErrEfiNotFound) || strings.Contains(err.Error(), "14") {
			return nil, errStateNotExist
		}
		return nil, err
	}
	return data, nil
}

func (s *efiStore) WriteState(id string, bs []byte) error {
	name := "ts-" + id
	return setEFIVariable(name, tsVendorGUID,
		efiVarNonVolatile|efiVarBootServiceAccess|efiVarRuntimeAccess, bs)
}
