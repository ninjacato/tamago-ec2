#!/usr/bin/env bash
set -euo pipefail

# Called by make with its AWS CLI/region and deployment settings exported.
mkdir -p .serial-runs
exec 9>.serial-runs/launch.lock
flock -n 9 || { echo "Another serial deployment is in progress" >&2; exit 1; }
aws_cli=(aws --region "$REGION")
old_id_file=$1
make_bin=$2
id=
if [[ -e $old_id_file ]]; then
    id=$(cat "$old_id_file")
    [[ $id =~ ^i-[0-9a-f]+$ ]] || { echo "Invalid instance ID in $old_id_file" >&2; exit 1; }
    state=$("${aws_cli[@]}" ec2 describe-instances --instance-ids "$id" \
        --query 'Reservations[0].Instances[0].State.Name' --output text)
    [[ $state == running ]] || { echo "$id is $state; refresh requires a running instance" >&2; exit 1; }
fi

run=$(mktemp -d .serial-runs/run-XXXXXXXX)
stamp=$(date -u +%Y%m%dT%H%M%SZ)-${run##*/run-}
echo "Serial deployment state: $run (build $stamp)"
deploy_make=("$make_bin" MODE=serial STATE_DIR="$run" SNAPSHOT_ID_FILE="$run/.snapshot-id-serial"
    AMI_ID_FILE="$run/.ami-id-serial" INSTANCE_ID_FILE="$run/.instance-id-serial")
# Force a unique stamp even for a redeployment of identical source.
"${deploy_make[@]}" -W main.go BUILD_STAMP="$stamp" img
printf '%s\n' "$stamp" > "$run/build-stamp"
snapshot_start=$SECONDS
"${deploy_make[@]}" snapshot
printf 'EBS snapshot ready in %ds\n' "$((SECONDS - snapshot_start))"
"${deploy_make[@]}" ami
ami=$(cat "$run/.ami-id-serial")
"${aws_cli[@]}" ec2 wait image-available --image-ids "$ami"

if [[ -n $id ]]; then
    echo "Refreshing $id from $ami"
    task=$("${aws_cli[@]}" ec2 create-replace-root-volume-task \
        --instance-id "$id" --image-id "$ami" --client-token "$stamp" \
        --query 'ReplaceRootVolumeTask.ReplaceRootVolumeTaskId' --output text)
    [[ $task == replacevol-?* ]] || { echo "Invalid replacement task: $task" >&2; exit 1; }
    printf '%s\n' "$task" > "$run/replacement-task"
    printf '%s\n' "$id" > "$run/.instance-id-serial"
else
    "${deploy_make[@]}" boot
fi

ln -s "${run##*/}" "$run.link"
mv -Tf "$run.link" .serial-runs/latest
"${deploy_make[@]}" tail
