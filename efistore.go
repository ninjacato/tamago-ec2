// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package main

import (
	"github.com/usbarmory/go-boot/uefi"
	"github.com/usbarmory/go-boot/uefi/x64"
)

// efiStore persists named variables under the application's vendor GUID.
type efiStore struct {
	vendorGUID uefi.GUID
}

func (s efiStore) ReadState(name string) ([]byte, error) {
	_, data, err := x64.UEFI.Runtime.GetVariable(name, s.vendorGUID, true)
	return data, err
}

// WriteState writes data to name. An empty value deletes the variable.
func (s efiStore) WriteState(name string, data []byte) error {
	return setEFIVariable(name, s.vendorGUID,
		efiVarNonVolatile|efiVarBootServiceAccess|efiVarRuntimeAccess, data)
}
