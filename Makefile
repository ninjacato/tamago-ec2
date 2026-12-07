# tamago-ec2: bare-metal Go on AWS EC2 via UEFI.
#
# `make all BUCKET=your-s3-bucket` produces an AMI and a running EC2
# instance whose serial console reports HTTP readiness.
#
# Configurable variables (override on the make command line):
#
#   BUCKET         S3 bucket for staging the raw disk image (required).
#                  AWS imports snapshots from S3 objects.
#   REGION         AWS region (default: us-west-2).
#   INSTANCE_TYPE  EC2 instance type (default: t3.micro — smallest Nitro
#                  family with UEFI + ENA).
#   NAME           Tag + AMI base name (default: tamago-ec2).
#   IMG_SIZE_MB    Raw disk-image size in MiB (default: 64).
#   TAMAGO         Path to the tamago Go toolchain `go` binary.
#   OBJCOPY        GNU objcopy (used to convert the Go ELF to PE32+).

BUCKET        ?=
REGION        ?= us-west-2
INSTANCE_TYPE ?= t3.micro
SUBNET_ID     ?=
SECURITY_GROUP_ID ?=
NAME          ?= tamago-ec2
IMG_SIZE_MB   ?= 64
TAMAGO        ?= ../tamago/bin/go
OBJCOPY       ?= $(shell command -v objcopy 2>/dev/null || command -v gobjcopy 2>/dev/null)

MODE ?= http
ifeq ($(MODE),serial)
SUFFIX := -serial
READY_MARKER := RESULT: SERIAL_READY build=
else ifeq ($(MODE),http)
SUFFIX :=
READY_MARKER := RESULT: HTTP_READY url=
else
$(error unsupported MODE=$(MODE))
endif

EFI_BIN  := $(NAME)$(SUFFIX).efi
ELF_BIN  := $(NAME)$(SUFFIX)
IMG      := $(NAME)$(SUFFIX).img

UEFI_TAGS    := linkcpuinit,linkramsize,linkramstart,linkprintk
BUILD_STAMP ?= $$(date -u +%Y%m%dT%H%M%SZ)
BOOT_PKG := github.com/ninjacato/tamago-ec2/bootstrap
UEFI_LDFLAGS := -X $(BOOT_PKG).bootMode=$(MODE) -s -w -E cpuinit -T 0x10010000 -R 0x1000
GOENV := GOTOOLCHAIN=local GOOS=tamago GOOSPKG=github.com/usbarmory/tamago GOARCH=amd64

# AWS commands all carry --region to avoid depending on ambient default.
AWS := aws --region $(REGION)

# State files written by sub-targets so successive `make ...` invocations
# can resume without redoing earlier steps.
# Before the first per-run serial deployment, use the original ID files.
ifeq ($(MODE),serial)
STATE_DIR ?= $(if $(wildcard .serial-runs/latest),.serial-runs/latest,.)
else
STATE_DIR ?= .
endif
SNAPSHOT_ID_FILE := $(STATE_DIR)/.snapshot-id$(SUFFIX)
AMI_ID_FILE      := $(STATE_DIR)/.ami-id$(SUFFIX)
INSTANCE_ID_FILE := $(STATE_DIR)/.instance-id$(SUFFIX)

.PHONY: all efi img bucket upload snapshot ami boot tail terminate deregister clean help

ifeq ($(MODE),serial)
all:
	@REGION="$(REGION)" bash scripts/deploy-serial.sh "$(INSTANCE_ID_FILE)" "$(MAKE_COMMAND)"
else
all: tail
endif

help:
	@echo "Targets (build pipeline runs in order):"
	@echo "  efi         build $(EFI_BIN) PE32+ EFI app"
	@echo "  img         build $(IMG) raw GPT disk image"
	@echo "  bucket      check or create the S3 staging bucket"
	@echo "  upload      upload $(IMG) to s3://\$$BUCKET/"
	@echo "  snapshot    import as EBS snapshot (writes $(SNAPSHOT_ID_FILE))"
	@echo "  ami         register AMI from snapshot (writes $(AMI_ID_FILE))"
	@echo "  boot        run an EC2 instance from the AMI (writes $(INSTANCE_ID_FILE))"
	@echo "  tail        poll EC2 serial console until HTTP is ready"
	@echo "  terminate   terminate the running instance"
	@echo "  deregister  deregister the AMI + delete its snapshot"
	@echo "  clean       remove local build artifacts and state files"
	@echo ""
	@echo "Vars:  BUCKET=$(BUCKET)  REGION=$(REGION)  INSTANCE_TYPE=$(INSTANCE_TYPE)"

# -- build ------------------------------------------------------------

efi: $(EFI_BIN)

BOOT_SOURCES := $(wildcard ../go-boot/go.mod ../go-boot/uefi/*.go ../go-boot/uefi/*.s ../go-boot/uefi/x64/*.go ../go-boot/uefi/x64/*.s)

$(ELF_BIN): certs/*.go certs/amazon-root-ca-1.pem *.go bootstrap/*.go bootstrap/*.s dhcp/*.go Makefile go.mod go.sum $(BOOT_SOURCES)
	@if [ ! -x "$(TAMAGO)" ]; then echo "error: TAMAGO=$(TAMAGO) not executable"; exit 1; fi
	$(GOENV) $(TAMAGO) build -tags $(UEFI_TAGS) -trimpath \
	    -ldflags "$(UEFI_LDFLAGS) -X $(BOOT_PKG).buildStamp=$(BUILD_STAMP)" \
	    -o $(ELF_BIN) .
	$(GOENV) $(TAMAGO) build -tags $(UEFI_TAGS) -trimpath \
	    -ldflags "$(UEFI_LDFLAGS) -X $(BOOT_PKG).buildStamp=$(BUILD_STAMP) -X $(BOOT_PKG).binarySizeStr=$$(stat -c%s $(ELF_BIN))" \
	    -o $(ELF_BIN) .

# objcopy turns the Go-produced ELF into a PE32+ efi-app. The two-byte
# patch at offset 150 (0x96) sets the IMAGE_FILE_HEADER Characteristics
# field to 0x0226 (IMAGE_FILE_EXECUTABLE_IMAGE | LINE_NUMS_STRIPPED |
# LARGE_ADDRESS_AWARE | DEBUG_STRIPPED), matching upstream go-boot.
$(EFI_BIN): $(ELF_BIN)
	@if [ -z "$(OBJCOPY)" ]; then echo "error: GNU objcopy not found on PATH"; exit 1; fi
	$(OBJCOPY) \
	    --strip-debug \
	    --output-target efi-app-x86_64 \
	    --subsystem=efi-app \
	    --image-base 0x10000000 \
	    --stack=0x10000 \
	    $(ELF_BIN) $(EFI_BIN)
	printf '\046\002' | dd of=$(EFI_BIN) bs=1 seek=150 count=2 conv=notrunc 2>/dev/null
	@ls -lh $(EFI_BIN)

# The same serial disk is used by QEMU and the EC2 import pipeline.
.PHONY: serial-img qemu-serial
serial-img:
	$(MAKE) MODE=serial img

QEMU_ACCEL ?= kvm
OVMF_CODE ?= /usr/share/OVMF/OVMF_CODE_4M.fd
OVMF_VARS ?= /usr/share/OVMF/OVMF_VARS_4M.fd

qemu-serial: serial-img
	qemu-system-x86_64 -machine q35 -cpu qemu64,+rdrand -accel $(QEMU_ACCEL) -smp 1 -m 1G \
	    -drive if=pflash,format=raw,readonly=on,file="$(OVMF_CODE)" \
	    -drive if=pflash,format=raw,snapshot=on,file="$(OVMF_VARS)" \
	    -drive format=raw,snapshot=on,file="$(NAME)-serial.img" \
	    -nic none -display none -serial stdio -monitor none

# -- disk image -------------------------------------------------------

# Raw GPT disk image with a single EFI System Partition (FAT32, type
# EF00) containing /EFI/BOOT/BOOTX64.EFI. Uses sgdisk + mtools so it
# works without root and without loop-mounting.
img: $(IMG)

$(IMG): $(EFI_BIN)
	@for c in sgdisk mformat mmd mcopy; do \
	    if ! command -v $$c >/dev/null; then \
	        echo "error: $$c not found (install gdisk + mtools)"; exit 1; \
	    fi; \
	done
	truncate -s $(IMG_SIZE_MB)M $(IMG)
	sgdisk --clear \
	    --new=1:2048:0 \
	    --typecode=1:EF00 \
	    --change-name=1:"EFI System Partition" \
	    $(IMG) >/dev/null
	@offset=$$(( $$(sgdisk --info=1 $(IMG) | awk '/First sector/{print $$3}') * 512 )); \
	 sectors=$$(( $$(sgdisk --info=1 $(IMG) | awk '/Last sector/{print $$3}') - \
	             $$(sgdisk --info=1 $(IMG) | awk '/First sector/{print $$3}') + 1 )); \
	 mformat -i $(IMG)@@$$offset -F -T $$sectors :: ; \
	 mmd     -i $(IMG)@@$$offset ::/EFI ::/EFI/BOOT ; \
	 mcopy   -i $(IMG)@@$$offset $(EFI_BIN) ::/EFI/BOOT/BOOTX64.EFI
	@ls -lh $(IMG)

# -- AWS pipeline -----------------------------------------------------

bucket:
	@if [ -z "$(BUCKET)" ]; then echo "error: set BUCKET=your-s3-bucket"; exit 1; fi
	@set -eu; \
	if message=$$($(AWS) s3api head-bucket --bucket "$(BUCKET)" 2>&1); then \
	    exit 0; \
	fi; \
	case "$$message" in \
	    *"(404)"*|*"(NoSuchBucket)"*) ;; \
	    *) printf '%s\n' "$$message" >&2; exit 1 ;; \
	esac; \
	$(AWS) s3 mb "s3://$(BUCKET)"

upload: $(IMG) | bucket
	$(AWS) s3 cp $(IMG) s3://$(BUCKET)/$(IMG)

snapshot: $(SNAPSHOT_ID_FILE)

# Import the uploaded raw disk image as an EBS snapshot. Poll
# describe-import-snapshot-tasks until completion.
$(SNAPSHOT_ID_FILE):
	@$(MAKE) upload
	@echo "starting import-snapshot..."
	@set -eu; task_id=$$($(AWS) ec2 import-snapshot \
	    --disk-container "Url=s3://$(BUCKET)/$(IMG)" \
	    --description "$(NAME) import" \
	    --query ImportTaskId --output text); \
	 echo "import task: $$task_id"; \
	 while :; do \
	    detail=$$($(AWS) ec2 describe-import-snapshot-tasks --import-task-ids "$$task_id" \
	        --query 'ImportSnapshotTasks[0].SnapshotTaskDetail' --output json); \
	    status=$$(printf '%s\n' "$$detail" | jq -er '.Status'); \
	    prog=$$(printf '%s\n' "$$detail" | jq -r '.Progress // empty'); \
	    echo "  status=$$status progress=$$prog"; \
	    case "$$status" in \
	        completed) snap_id=$$(printf '%s\n' "$$detail" | jq -er '.SnapshotId | select(test("^snap-[0-9a-f]+$$"))'); \
	            printf '%s\n' "$$snap_id" > "$@"; break ;; \
	        active|pending) ;; \
	        *) echo "import failed: $$detail" >&2; exit 1 ;; \
	    esac; \
	    sleep 5; \
	 done
	@echo "snapshot: $$(cat $@)"

ami: $(AMI_ID_FILE)

# Register an AMI from the imported EBS snapshot, with UEFI boot mode
# and ENA support enabled.
$(AMI_ID_FILE): $(SNAPSHOT_ID_FILE)
	@set -eu; snap=$$(cat $(SNAPSHOT_ID_FILE)); \
	 case "$$snap" in snap-?*) ;; *) echo "invalid ID in $(SNAPSHOT_ID_FILE)" >&2; exit 1;; esac; \
	 stamp=$$(date -u +%Y%m%dT%H%M%SZ); \
	 echo "registering AMI from $$snap..."; \
	 ami_id=$$($(AWS) ec2 register-image \
	    --name "$(NAME)$(SUFFIX)-$$stamp" \
	    --architecture x86_64 \
	    --root-device-name /dev/sda \
	    --ena-support \
	    --imds-support v2.0 \
	    --boot-mode uefi-preferred \
	    --block-device-mappings "DeviceName=/dev/sda,Ebs={SnapshotId=$$snap,VolumeSize=1}" \
	    --query ImageId --output text); \
	 case "$$ami_id" in ami-?*) ;; *) echo "invalid AMI ID: $$ami_id" >&2; exit 1;; esac; \
	 echo "$$ami_id" > "$@"; \
	 echo "AMI: $$ami_id"

boot: $(INSTANCE_ID_FILE)

# Select a subnet explicitly in accounts without a default VPC.
$(INSTANCE_ID_FILE): $(AMI_ID_FILE)
	@set -eu; ami=$$(cat $(AMI_ID_FILE)); \
	 case "$$ami" in ami-?*) ;; *) echo "invalid ID in $(AMI_ID_FILE)" >&2; exit 1;; esac; \
	 echo "launching $(INSTANCE_TYPE) from $$ami..."; \
	 id=$$($(AWS) ec2 run-instances \
	    --image-id $$ami \
	    --instance-type $(INSTANCE_TYPE) \
	    $(if $(SUBNET_ID),--subnet-id "$(SUBNET_ID)") \
	    $(if $(SECURITY_GROUP_ID),--security-group-ids "$(SECURITY_GROUP_ID)") \
	    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$(NAME)}]" \
	    --query 'Instances[0].InstanceId' --output text); \
	 case "$$id" in i-?*) ;; *) echo "invalid instance ID: $$id" >&2; exit 1;; esac; \
	 echo "$$id" > "$@"; \
	 echo "instance: $$id"

# Poll EC2 serial console output every 10 s and stream new bytes to
# stdout until the guest reports that its HTTP listener is ready.
tail: $(INSTANCE_ID_FILE)
	@set -eu; id=$$(cat $(INSTANCE_ID_FILE)); \
	 case "$$id" in i-?*) ;; *) echo "invalid ID in $(INSTANCE_ID_FILE)" >&2; exit 1;; esac; \
	 marker='$(READY_MARKER)'; \
	 if [ "$(MODE)" = serial ] && [ -f "$(STATE_DIR)/build-stamp" ]; then \
	    marker="$$marker$$(cat "$(STATE_DIR)/build-stamp")"; \
	 fi; \
	 if [ "$(MODE)" = serial ] && [ -f "$(STATE_DIR)/replacement-task" ]; then \
	    task=$$(cat "$(STATE_DIR)/replacement-task"); \
	    while :; do \
	        state=$$($(AWS) ec2 describe-replace-root-volume-tasks --replace-root-volume-task-ids "$$task" \
	            --query 'ReplaceRootVolumeTasks[0].TaskState' --output text); \
	        case "$$state" in succeeded) break ;; pending|in-progress) sleep 5 ;; \
	            *) echo "Root replacement $$task: $$state" >&2; exit 1 ;; esac; \
	    done; \
	 fi; \
	 echo "tailing console for $$id (Ctrl-C to stop; the instance stays up)"; \
	 echo "waiting for $$marker..."; \
	 prev_len=0; \
	 while :; do \
	    out=$$($(AWS) ec2 get-console-output --instance-id $$id --latest --query Output --output text); \
	    new_len=$${#out}; \
	    if [ $$new_len -gt $$prev_len ]; then \
	        echo "$$out" | tail -c +$$((prev_len + 1)); \
	        prev_len=$$new_len; \
	    fi; \
	    if printf '%s\n' "$$out" | grep -Fq "$$marker"; then \
	        exit 0; \
	    fi; \
	    if [ ! -f "$(STATE_DIR)/replacement-task" ] && printf '%s\n' "$$out" | grep -Fq 'could not initialize EFI services'; then \
	        echo "Guest EFI initialization failed (instance $$id). See console output above." >&2; \
	        exit 1; \
	    fi; \
	    sleep 10; \
	 done

terminate:
	@if [ ! -f $(INSTANCE_ID_FILE) ]; then echo "no $(INSTANCE_ID_FILE)"; exit 0; fi
	@id=$$(cat $(INSTANCE_ID_FILE)); \
	 echo "terminating $$id"; \
	 $(AWS) ec2 terminate-instances --instance-ids $$id >/dev/null; \
	 rm -f $(INSTANCE_ID_FILE)

# Deregister the AMI and delete its underlying snapshot. Useful between
# iterations when you don't want to accumulate AMIs.
deregister:
	@if [ -f $(AMI_ID_FILE) ]; then \
	    ami=$$(cat $(AMI_ID_FILE)); \
	    echo "deregister $$ami"; \
	    $(AWS) ec2 deregister-image --image-id $$ami >/dev/null; \
	    rm -f $(AMI_ID_FILE); \
	 fi
	@if [ -f $(SNAPSHOT_ID_FILE) ]; then \
	    snap=$$(cat $(SNAPSHOT_ID_FILE)); \
	    echo "delete-snapshot $$snap"; \
	    $(AWS) ec2 delete-snapshot --snapshot-id $$snap >/dev/null; \
	    rm -f $(SNAPSHOT_ID_FILE); \
	 fi

clean:
	rm -f $(ELF_BIN) $(EFI_BIN) $(IMG)
	rm -f $(SNAPSHOT_ID_FILE) $(AMI_ID_FILE) $(INSTANCE_ID_FILE)
