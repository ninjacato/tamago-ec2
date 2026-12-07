"""Upload the raw guest disk to a new EBS snapshot on the deployment host."""

import base64
import hashlib
import os
import sys
import tempfile
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BLOCK_SIZE = 512 * 1024
VOLUME_SIZE = 1024 ** 3  # RegisterImage uses a 1 GiB root volume.
ZERO_BLOCK = bytes(BLOCK_SIZE)


def upload(image, ebs, ec2):
    with image.open("rb") as disk:
        size = os.fstat(disk.fileno()).st_size
        if not 0 < size <= VOLUME_SIZE:
            raise ValueError("image must fit the 1 GiB root volume and contain data")

        snapshot = ebs.start_snapshot(
            VolumeSize=1, Description=image.name, ClientToken=str(uuid.uuid4())
        )["SnapshotId"]
        print(f"Uploading {image} to {snapshot}", flush=True)

        def put_block(index):
            size_here = min(BLOCK_SIZE, size - index * BLOCK_SIZE)
            data = os.pread(disk.fileno(), size_here, index * BLOCK_SIZE)
            if len(data) != size_here:
                raise OSError("short read from disk image")
            data = data.ljust(BLOCK_SIZE, b"\0")
            if data == ZERO_BLOCK:
                return 0
            checksum = base64.b64encode(hashlib.sha256(data).digest()).decode("ascii")
            ebs.put_snapshot_block(
                SnapshotId=snapshot, BlockIndex=index, BlockData=data,
                DataLength=BLOCK_SIZE, ChecksumAlgorithm="SHA256", Checksum=checksum,
            )
            return 1

        blocks = (size + BLOCK_SIZE - 1) // BLOCK_SIZE
        with ThreadPoolExecutor(max_workers=4) as pool:
            written = sum(pool.map(put_block, range(blocks)))

    ebs.complete_snapshot(SnapshotId=snapshot, ChangedBlocksCount=written)
    print(f"Uploaded {written} blocks. Waiting for {snapshot} to complete.", flush=True)
    ec2.get_waiter("snapshot_completed").wait(
        SnapshotIds=[snapshot], WaiterConfig={"Delay": 5, "MaxAttempts": 720}
    )
    return snapshot


def main():
    try:
        import boto3
        from botocore.config import Config
    except ImportError:
        sys.exit("Direct upload requires boto3 in the deployment host's python3 environment")
    image, region, output = sys.argv[1:]
    session = boto3.Session(region_name=region)
    config = Config(retries={"mode": "standard", "total_max_attempts": 8})
    snapshot = upload(Path(image), session.client("ebs", config=config),
                      session.client("ec2", config=config))
    with tempfile.NamedTemporaryFile(mode="w", dir=Path(output).parent, delete=False) as tmp:
        print(snapshot, file=tmp)
    os.replace(tmp.name, output)
    print(f"snapshot: {snapshot}")


if __name__ == "__main__":
    main()
