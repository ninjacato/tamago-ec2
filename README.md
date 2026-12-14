# tamago-ec2

Bare-metal Go ([TamaGo](https://github.com/usbarmory/tamago)) on AWS EC2
with no Linux kernel. The EFI binary boots under UEFI on a Nitro instance,
obtains a VPC address via DHCP on the ENA interface, and serves HTTP diagnostics.

`make all` builds the binary, wraps it in a
GPT-partitioned raw disk image, uploads its blocks directly to an EBS snapshot, registers
an AMI, launches an instance, and tails the serial console until the
HTTP listener reports readiness.

## Prerequisites

- The TamaGo Go 1.27.5 toolchain built from branch `tamago-ec2-go1.27.5` of
  [ninjacato/tamago-go](https://github.com/ninjacato/tamago-go). Run
  `make toolchain` to fetch and build it into the user cache, where the
  Makefile looks by default. It needs a Go 1.24.6 or later compiler on
  `PATH` and takes a few minutes. Set `TAMAGO` to the absolute path of
  the compiler if it is built elsewhere.

  Do not use the upstream `tamago-go` toolchain. The 1.26.2 runtime could
  crash at the end of a garbage collection with `TamaGo requested more
  threads than online CPUs` (not rechecked on 1.27.5), and upstream never calls the hook that wakes a
  halted CPU. It compiles this project without a warning, so the build
  checks the toolchain's runtime source and stops if the changes are
  missing (`scripts/check-toolchain.sh`).
- GNU binutils (`objcopy`), `mtools`, and `gdisk` (for `sgdisk`).
  - Debian/Ubuntu: `sudo apt install binutils mtools gdisk`
  - Fedora: `sudo dnf install binutils mtools gdisk`
  - macOS: `brew install binutils mtools gptfdisk`
- `awscli` v2 and `jq`.
- Python 3 with boto3 on the deployment host.
- The deploying identity needs `ebs:StartSnapshot`, `ebs:PutSnapshotBlock`,
  `ebs:CompleteSnapshot`, and `ec2:DescribeSnapshots`. A customer-managed
  encryption key also requires the applicable KMS permissions.
- EC2 permissions for the deployment and cleanup steps, including
  `ec2:RegisterImage`, `ec2:RunInstances`, `ec2:GetConsoleOutput`,
  `ec2:TerminateInstances`, `ec2:DeregisterImage`, `ec2:DeleteSnapshot`.

## Build and boot

```sh
make all REGION=us-west-2
```

This runs (in order): `efi → img → snapshot → ami → boot → tail`.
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

## TLS trust at boot

After DHCP and DNS are ready, every networked EC2 boot reads the instance region
from IMDSv2 and downloads the regional RDS CA bundle over HTTPS. In commercial
regions the guest needs outbound TCP 443 to `truststore.pki.rds.amazonaws.com`.
A private subnet needs a route for that traffic. An SSM endpoint alone is
insufficient. The public download requires no IAM permission.

Bootstrap authenticates the download using the embedded Amazon Root CA 1, then
installs that root and the regional RDS roots together for Go TLS clients. A
service connecting to an RDS database in the same region can use the normal
database hostname and `sslmode=verify-full`. Look for `RESULT: RDS_ROOTS_OK` on
the serial console before HTTP or service startup. If region discovery or the
bounded download fails, the guest logs `RESULT: RDS_ROOTS_FAIL` and halts.

## Multicore boot

Once the secondary CPUs acknowledge startup, the bootstrap installs the
runtime thread hook and sets `GOMAXPROCS` to the online CPU count. The pinned
toolchain records `runtime.NumCPU()` before CPU discovery, so it reports one.

The networking bootstrap reserves ENA DMA before handoff. After exiting Boot
Services, it configures the network BARs and interrupt controller on the boot
CPU before enabling additional Go workers. Runtime and application output goes
to COM1. The status page uses the memory map captured at handoff. Look for
`RESULT: SMP_READY` followed by DHCP and HTTP readiness for the same boot.
The ENA path currently targets xAPIC with boot APIC ID zero. Firmware can
supply enabled CPU IDs through EFI MP Services or the ACPI MADT.

## Serial boot demo

Build the toolchain first (`make toolchain`, see Prerequisites). On Ubuntu install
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

Run `make MODE=serial` with your region. Each deployment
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
| `REGION`        | `us-west-2`                                                | Region for EBS and EC2 calls.                   |
| `INSTANCE_TYPE` | `t3.micro`                                                 | Smallest Nitro family with UEFI + ENA + 1 GiB RAM.   |
| `NAME`          | `tamago-ec2`                                     | Used for AMI name and instance Name tag.             |
| `IMG_SIZE_MB`   | `64`                                                       | Raw image is sparse; AWS expands to ≥ 1 GiB on boot. |
| `TAMAGO`        | `$(TAMAGO_GO_DIR)/bin/go`                                  | Path to the TamaGo `go` binary.                      |
| `TAMAGO_GO_DIR` | `${XDG_CACHE_HOME:-$HOME/.cache}/tamago-go/tamago-go-ec2`  | Where `make toolchain` builds the toolchain.         |
| `TAMAGO_GO_REPO`| `https://github.com/ninjacato/tamago-go`                   | Toolchain source.                                    |
| `TAMAGO_GO_REF` | `tamago-ec2`                                               | Branch or tag of the toolchain source.               |
| `OBJCOPY`       | auto                                                       | GNU objcopy; on macOS use `brew --prefix binutils`.  |

## Cleanup

- `make terminate` — terminate the running instance.
- `make deregister` — deregister the AMI and delete its EBS snapshot.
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

The module replacements in `go.mod` select two published forks for this build.
[go-boot at `8458559`](https://github.com/ninjacato/go-boot/commit/84585594d5fbdddc09a1088b5fe87cc5a880813d)
reserves UEFI memory before the Go runtime starts.
[TamaGo at `788b869`](https://github.com/ninjacato/tamago/tree/788b8691491fefb4b566358f3ad24190d49b7e06/soc/amazon/ena)
provides the EC2 ENA driver. Go fetches both modules during the build.
