# tailscale-tamago-ec2

Bare-metal Go ([TamaGo](https://github.com/usbarmory/tamago)) on AWS EC2
with no Linux kernel. The single ~22 MB EFI binary boots directly under
UEFI on a Nitro instance, drives Amazon's ENA NIC, DHCPs an IP from the
VPC, and runs [`tsnet`](https://pkg.go.dev/tailscale.com/tsnet) to join a
Tailscale tailnet. The Tailscale login URL is logged to the EC2 serial
console.

`make all BUCKET=your-s3-bucket` builds the binary, wraps it in a
GPT-partitioned raw disk image, imports it as an EBS snapshot, registers
an AMI, launches an instance, and tails the serial console until the
login URL appears.

## Prerequisites

- A [TamaGo](https://github.com/usbarmory/tamago-go) Go toolchain. The
  Makefile defaults to `TAMAGO=/home/ubuntu/src/github.com/usbarmory/tamago-go/bin/go`;
  override on the command line if yours is elsewhere.
- GNU binutils (`objcopy`), `mtools`, and `gdisk` (for `sgdisk`).
  - Debian/Ubuntu: `sudo apt install binutils mtools gdisk`
  - Fedora: `sudo dnf install binutils mtools gdisk`
  - macOS: `brew install binutils mtools gptfdisk`
- `awscli` v2 and `jq`.
- An S3 bucket in your region for staging the raw disk image.
- AWS credentials with permission to: `s3:PutObject`/`s3:GetObject` on
  that bucket, `ec2:ImportSnapshot`, `ec2:DescribeImportSnapshotTasks`,
  `ec2:RegisterImage`, `ec2:RunInstances`, `ec2:GetConsoleOutput`,
  `ec2:TerminateInstances`, `ec2:DeregisterImage`, `ec2:DeleteSnapshot`.

## Build and boot

```sh
make all BUCKET=your-s3-bucket REGION=us-west-2
```

This runs (in order): `efi → img → upload → snapshot → ami → boot → tail`.
Each step writes a small state file (`.snapshot-id`, `.ami-id`,
`.instance-id`) so subsequent `make` invocations resume from where you
left off rather than redoing work.

`tail` polls `aws ec2 get-console-output` every 10 s, prints the new
serial output, and exits when it sees `https://login.tailscale.com/...`.
The instance is left running so you can complete login and visit the
node over Tailscale. Once logged in, `http://<tailscale-ip>:80` serves a
status page; `/debug/` exposes net/http/pprof.

## Variables

| Variable        | Default                                                    | Notes                                                |
|-----------------|------------------------------------------------------------|------------------------------------------------------|
| `BUCKET`        | (required)                                                 | S3 bucket for `import-snapshot`.                     |
| `REGION`        | `us-west-2`                                                | Both `s3 cp` and every `ec2` call.                   |
| `INSTANCE_TYPE` | `t3.micro`                                                 | Smallest Nitro family with UEFI + ENA + 1 GiB RAM.   |
| `NAME`          | `tailscale-tamago-ec2`                                     | Used for AMI name and instance Name tag.             |
| `IMG_SIZE_MB`   | `64`                                                       | Raw image is sparse; AWS expands to ≥ 1 GiB on boot. |
| `TAMAGO`        | `/home/.../tamago-go/bin/go`                               | Path to the TamaGo `go` binary.                      |
| `OBJCOPY`       | auto                                                       | GNU objcopy; on macOS use `brew --prefix binutils`.  |

## Cleanup

- `make terminate` — terminate the running instance.
- `make deregister` — deregister the AMI and delete its EBS snapshot.
- Manually: `aws s3 rm s3://$BUCKET/tailscale-tamago-ec2.img` to delete
  the staged image.
- `make clean` — local artifacts only.

A `t3.micro` runs at ~$0.01/hour on-demand and the EBS volume is ~1 GiB
gp3 (~$0.08/GB-month). Leaving an instance up overnight costs cents,
but make sure to clean up if you stop iterating.

## What's in here

| File                  | Purpose                                                      |
|-----------------------|--------------------------------------------------------------|
| `main.go`             | The bare-metal binary. DMA setup, ENA bring-up, DHCP, tsnet. |
| `pte.go`+`.s`         | Page-table cache-attribute helpers (force BAR0 = UC).        |
| `isr.go`+`.s`         | Minimal IDT + MSI-X interrupt service routine.               |
| `mmio.go`+`.s`        | Forced 32-bit MMIO load/store helpers (LAPIC / IOAPIC).      |
| `envdump.go`+`.s`     | CPU/MSR/CPUID accessors for the status page.                 |
| `serial.go`+`.s`      | 16550 UART driver at port 0x3f8 (EC2 serial console).        |
| `setvar.go`           | EFI runtime `SetVariable` bridge (go-boot doesn't expose it).|
| `efistore.go`         | `tsnet.Store` backed by UEFI NVRAM variables.                |
| `dhcp/dhcp.go`        | DHCPv4 client speaking raw Ethernet over the ENA NIC.        |
| `Makefile`            | Build + AMI + boot + tail pipeline.                          |

The ENA driver itself lives upstream at
[`github.com/ninjacato/tamago` (branch `ena`)](https://github.com/ninjacato/tamago/tree/ena),
in `soc/amazon/ena/`. A `replace` in `go.mod` pins that fork; the
intent is to upstream to `github.com/usbarmory/tamago` and drop the
replace.
