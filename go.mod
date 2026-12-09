module github.com/ninjacato/tamago-ec2

go 1.26.2

// Pin the UEFI startup fix compatible with Go 1.26.2.
replace github.com/usbarmory/go-boot => github.com/ninjacato/go-boot v0.0.0-20261207134241-84585594d5fb

// The ENA driver lives in soc/amazon/ena under the github.com/usbarmory/tamago
// import path. The fork at github.com/ninjacato/tamago tracks an "ena" branch
// that has the driver; the replace below pins that exact commit.
replace github.com/usbarmory/tamago => github.com/ninjacato/tamago v0.0.0-20261209135057-8db020a41c6d

// The insomniacslk/dhcp library does not ship a GOOS=tamago build of its
// `interfaces` subpackage. The vendored shim here provides a tamago build
// for what we need from the library; the rest of the dhcpv4 code compiles
// fine on tamago as-is.
replace github.com/insomniacslk/dhcp => ./vendor-dhcp

// github.com/u-root/uio is pulled in transitively by insomniacslk/dhcp for
// transaction-ID generation. Upstream has no tamago build; the vendored
// copy adds one for the rand package.
replace github.com/u-root/uio => ./vendor-uio

// gVisor's TCP processor busy-waits on the endpoint lock and relies on the Go
// scheduler preempting it. TamaGo has no preemption, so the loop can spin
// forever ahead of the lock owner. The fork adds a yield on top of the pinned
// commit (branch tamago-tcp-processor-yield).
replace gvisor.dev/gvisor => github.com/ninjacato/gvisor v0.0.0-20261208225112-f6c7324bda50

require (
	github.com/aws/aws-sdk-go-v2 v1.42.0
	github.com/aws/aws-sdk-go-v2/credentials v1.19.24
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.18.29
	github.com/aws/aws-sdk-go-v2/service/ssm v1.68.3
	github.com/insomniacslk/dhcp v0.0.0-20240129002554-15c9b8791914
	github.com/usbarmory/go-boot v1.6.2
	github.com/usbarmory/tamago v1.26.3-0.20260409140542-814a9cbc1ddf
	github.com/usbarmory/virtio-net v0.0.0-20250916125519-733a429bd100
	gvisor.dev/gvisor v0.0.0-20260224225140-573d5e7127a8
)

require (
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.4.29 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.7.29 // indirect
	github.com/aws/smithy-go v1.27.2 // indirect
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/google/btree v1.1.3 // indirect
	github.com/klauspost/compress v1.18.5 // indirect
	github.com/pierrec/lz4/v4 v4.1.25 // indirect
	github.com/therootcompany/xz v1.0.1 // indirect
	github.com/u-root/u-root v0.15.0 // indirect
	github.com/u-root/uio v0.0.0-20240224005618-d2acac8f3701 // indirect
	github.com/ulikunitz/xz v0.5.15 // indirect
	golang.org/x/exp v0.0.0-20250620022241-b7579e27df2b // indirect
	golang.org/x/sys v0.43.0 // indirect
	golang.org/x/time v0.12.0 // indirect
)
