# tamago-ec2

Bare-metal Go ([TamaGo](https://github.com/usbarmory/tamago)) on AWS EC2
with no Linux kernel. The EFI binary boots under UEFI on a Nitro instance,
obtains a VPC address via DHCP on the ENA interface, and serves HTTP diagnostics.

`make all BUCKET=your-s3-bucket` builds the binary, wraps it in a
GPT-partitioned raw disk image, imports it as an EBS snapshot, registers
an AMI, launches an instance, and tails the serial console until the
HTTP listener reports readiness.

## Prerequisites

- A [TamaGo](https://github.com/usbarmory/tamago-go) Go toolchain. The
  Makefile defaults to `TAMAGO=/home/ubuntu/src/github.com/usbarmory/tamago-go/bin/go`;
  override on the command line if yours is elsewhere.
- GNU binutils (`objcopy`), `mtools`, and `gdisk` (for `sgdisk`).
  - Debian/Ubuntu: `sudo apt install binutils mtools gdisk`
  - Fedora: `sudo dnf install binutils mtools gdisk`
  - macOS: `brew install binutils mtools gptfdisk`
- `awscli` v2 and `jq`.
- An S3 bucket name for staging the raw disk image. Upload checks the bucket
  and creates it in `REGION` if missing. Use a globally unique name for a new bucket.
- AWS credentials with `s3:ListBucket` for the check, `s3:CreateBucket` if
  creation is needed, and permission to: `s3:PutObject`/`s3:GetObject` on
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
serial output, and exits on `RESULT: HTTP_READY url=http://<private-ip>:80/`.
Open the logged URL from a client with a route to the VPC. The instance stays
running. The status page and `/debug/pprof/` share an unauthenticated HTTP
listener. Restrict inbound TCP port 80 in the instance security group to
trusted diagnostic clients. To check reachability, run `curl -f http://<private-ip>/`
from one of those clients.

## Serial boot demo

Set `TAMAGO` to the absolute path of your TamaGo compiler. On Ubuntu install
`qemu-system-x86` and `ovmf` alongside the image prerequisites. Run:

```sh
make serial-img
make qemu-serial
```

QEMU uses KVM, Q35, OVMF, one vCPU, COM1, and no NIC. The demo prints
`RESULT: SERIAL_READY build=<UTC build stamp>` on COM1 before any network
setup. With no NIC it idles. On EC2 it brings up ENA, obtains the private
IPv4 address via DHCP, and prints `RESULT: NETWORK_READY` when the stack
is ready to answer ARP. Serial mode leaves the HTTP listener closed. Press Ctrl-C to stop QEMU. For software emulation use
`make qemu-serial QEMU_ACCEL=tcg`.

Run `make MODE=serial` with your staging bucket and region. Each deployment
builds a uniquely stamped image, uploads it, and registers a new AMI.
The first deployment launches an instance. Later deployments use the saved
running instance ID and replace its root volume from the new AMI. EC2
reboots the guest. The old root volume is retained and may incur storage
charges. Each run records its AMI and snapshot in the printed directory.

The target waits for replacement success and the new build stamp on COM1.
Use `make MODE=serial tail` to resume that wait. A stale or stopped instance
ID stops deployment. Use `make MODE=serial terminate` to retire the current
instance. Run `make MODE=serial deregister` to remove the current AMI and
snapshot, or add `STATE_DIR=.serial-runs/run-XXXXXXXX` to deregister an
older image. Historical refresh directories can refer to the same instance.

The deploying role needs EC2 permissions to describe instances and images
and create and describe root volume replacement tasks.

For a custom VPC, pass `SUBNET_ID=subnet-...` and optionally
`SECURITY_GROUP_ID=sg-...` to the launch command. Both must belong to the
same VPC in the AMI region. The serial demo needs no inbound rule.

## Variables

| Variable        | Default                                                    | Notes                                                |
|-----------------|------------------------------------------------------------|------------------------------------------------------|
| `BUCKET`        | (required)                                                 | S3 bucket for `import-snapshot`.                     |
| `REGION`        | `us-west-2`                                                | Both `s3 cp` and every `ec2` call.                   |
| `INSTANCE_TYPE` | `t3.micro`                                                 | Smallest Nitro family with UEFI + ENA + 1 GiB RAM.   |
| `NAME`          | `tamago-ec2`                                     | Used for AMI name and instance Name tag.             |
| `IMG_SIZE_MB`   | `64`                                                       | Raw image is sparse; AWS expands to ≥ 1 GiB on boot. |
| `TAMAGO`        | `/home/.../tamago-go/bin/go`                               | Path to the TamaGo `go` binary.                      |
| `OBJCOPY`       | auto                                                       | GNU objcopy; on macOS use `brew --prefix binutils`.  |

## Cleanup

- `make terminate` — terminate the running instance.
- `make deregister` — deregister the AMI and delete its EBS snapshot.
- Manually: `aws s3 rm s3://$BUCKET/tamago-ec2.img` to delete
  the staged image.
- `make clean` — local artifacts only.

A `t3.micro` runs at ~$0.01/hour on-demand and the EBS volume is ~1 GiB
gp3 (~$0.08/GB-month). Leaving an instance up overnight costs cents,
but make sure to clean up if you stop iterating.

## What's in here

| File                  | Purpose                                                      |
|-----------------------|--------------------------------------------------------------|
| `main.go`             | The bare-metal binary. DMA setup, ENA bring-up, DHCP, HTTP diagnostics. |
| `pte.go`+`.s`         | Page-table cache-attribute helpers (force BAR0 = UC).        |
| `isr.go`+`.s`         | Minimal IDT + MSI-X interrupt service routine.               |
| `mmio.go`+`.s`        | Forced 32-bit MMIO load/store helpers (LAPIC / IOAPIC).      |
| `envdump.go`+`.s`     | CPU/MSR/CPUID accessors for the status page.                 |
| `serial.go`+`.s`      | 16550 UART driver at port 0x3f8 (EC2 serial console).        |
| `setvar.go`           | EFI runtime `SetVariable` bridge (go-boot doesn't expose it).|
| `efistore.go`         | State storage backed by UEFI NVRAM variables.                |
| `dhcp/dhcp.go`        | DHCPv4 client speaking raw Ethernet over the ENA NIC.        |
| `Makefile`            | Build + AMI + boot + tail pipeline.                          |

The ENA driver itself lives upstream at
[`github.com/ninjacato/tamago` (branch `ena`)](https://github.com/ninjacato/tamago/tree/ena),
in `soc/amazon/ena/`. A `replace` in `go.mod` pins that fork; the
intent is to upstream to `github.com/usbarmory/tamago` and drop the
replace.
