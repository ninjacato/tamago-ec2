// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package bootstrap

// read32 performs a forced 32-bit MMIO load at addr.
// Implementation in mmio_amd64.s.
func read32(addr uintptr) uint32

// write32 performs a forced 32-bit MMIO store of v at addr.
// Implementation in mmio_amd64.s.
func write32(addr uintptr, v uint32)
