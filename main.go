// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

package main

import "github.com/ninjacato/tamago-ec2/bootstrap"

var networkService func()

func main() {
	bootstrap.Run(networkService)
}
