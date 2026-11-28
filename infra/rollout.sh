#!/usr/bin/env bash
# ==============================================================================
# CyberDesk Zero-Downtime Rolling Deployment Script (infra/rollout.sh)
# Used by: AWS CLOUD / CI/CD ONLY (invoked by `.github/workflows/deploy.yml`)
#
# Usage:
#   AWS_REGION=eu-north-1 infra/rollout.sh <image-tag>
#
# How it achieves zero-downtime without SSH:
#   1. Discovers all running EC2 instances tagged `Project=CyberDesk`.
#   2. Waits until the AWS SSM Agent is Online on every instance.
#   3. Sends `/usr/local/bin/cyberdesk-deploy.sh <tag>` via SSM Run Command
#      with `--max-concurrency 1` (one instance at a time so the ALB always
#      has a healthy target) and `--max-errors 0` (stop immediately on failure).
#   4. Polls invocation status until all instances succeed, then prints logs.
# ==============================================================================

# Strict Bash mode:
#   -e : exit immediately on any failing command
#   -u : treat unset variables as errors
#   -o pipefail : fail a pipeline if any command in it fails (not just the last)
set -euo pipefail

# ------------------------------------------------------------------------------
# 1. ARGUMENT & ENVIRONMENT VALIDATION
# ------------------------------------------------------------------------------
TAG="${1:?usage: rollout.sh <image-tag>}"
# Reject unexpected characters before interpolating $TAG into the JSON command payload.
[[ "$TAG" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "invalid tag: $TAG"; exit 1; }
REGION="${AWS_REGION:?AWS_REGION not set}"

# ------------------------------------------------------------------------------
# 2. DISCOVER RUNNING CYBERDESK INSTANCES
# ------------------------------------------------------------------------------
# Queries EC2 for running instances carrying `Project=CyberDesk` (the same tag
# enforced by the IAM ABAC policy in `infra/cyberdesk-cicd.yaml`).
mapfile -t IDS < <(aws ec2 describe-instances --region "$REGION" \
  --filters Name=tag:Project,Values=CyberDesk Name=instance-state-name,Values=running \
  --query 'Reservations[].Instances[].InstanceId' --output text | tr '\t' '\n' | sed '/^$/d')

if [ "${#IDS[@]}" -eq 0 ]; then
  echo "::error::No running CyberDesk instances - is the CyberDesk stack deployed?"
  exit 1
fi
echo "Instances: ${IDS[*]}"

# ------------------------------------------------------------------------------
# 3. WAIT FOR SSM AGENT READINESS (Up to 10 minutes)
# ------------------------------------------------------------------------------
# Brand-new EC2 instances (e.g., on the very first deploy or after an ASG scale-out)
# need a few minutes to boot and register with AWS Systems Manager.
echo "Waiting for the SSM agent on all instances (fresh instances need a few minutes)..."
for _ in $(seq 1 60); do
  online=$(aws ssm describe-instance-information --region "$REGION" \
    --filters "Key=InstanceIds,Values=$(IFS=,; echo "${IDS[*]}")" \
    --query "length(InstanceInformationList[?PingStatus=='Online'])" --output text)
  [ "$online" -eq "${#IDS[@]}" ] && break
  sleep 10
done
[ "$online" -eq "${#IDS[@]}" ] || { echo "::error::Only $online/${#IDS[@]} instances reachable via SSM"; exit 1; }

# ------------------------------------------------------------------------------
# 4. DISPATCH ROLLING SSM RUN COMMAND
# ------------------------------------------------------------------------------
# Step A: `cloud-init status --wait` ensures UserData finished installing Docker
#         and writing `/usr/local/bin/cyberdesk-deploy.sh` on brand-new instances.
# Step B: Runs `cyberdesk-deploy.sh $TAG`, which pulls the ECR image, fetches
#         fresh secrets from Secrets Manager, restarts the container, and checks `/health`.
COMMANDS="[\"cloud-init status --wait >/dev/null || true\",\"/usr/local/bin/cyberdesk-deploy.sh $TAG\"]"

CMD_ID=$(aws ssm send-command --region "$REGION" \
  --document-name AWS-RunShellScript \
  --instance-ids "${IDS[@]}" \
  --max-concurrency 1 --max-errors 0 \
  --timeout-seconds 900 \
  --comment "CyberDesk deploy $TAG" \
  --parameters "{\"commands\":$COMMANDS,\"executionTimeout\":[\"900\"]}" \
  --query Command.CommandId --output text)
echo "SSM command: $CMD_ID"

# ------------------------------------------------------------------------------
# 5. POLL ROLLOUT STATUS (Up to 20 minutes)
# ------------------------------------------------------------------------------
for _ in $(seq 1 120); do
  sleep 10
  mapfile -t STATES < <(aws ssm list-command-invocations --region "$REGION" --command-id "$CMD_ID" \
    --query 'CommandInvocations[].[InstanceId,Status]' --output text)
  echo "${STATES[*]:-pending}"

  pending=0; failed=0
  for line in "${STATES[@]}"; do
    # Extract the status word (rightmost whitespace-separated token on each line).
    case "${line##*[[:space:]]}" in
      Success) ;;
      Pending|InProgress|Delayed) pending=1 ;;
      *) failed=1 ;;
    esac
  done
  # With `--max-concurrency 1`, SSM may not create the second instance's invocation
  # record until the first finishes; keep waiting until all instances are accounted for.
  if [ "${#STATES[@]}" -lt "${#IDS[@]}" ]; then pending=1; fi
  if [ "$failed" -eq 1 ] || [ "$pending" -eq 0 ]; then break; fi
done

# ------------------------------------------------------------------------------
# 6. PRINT PER-INSTANCE OUTPUT & VERIFY FINAL STATUS
# ------------------------------------------------------------------------------
# Dumps stdout from `cyberdesk-deploy.sh` into GitHub Actions logs for auditing/debugging.
aws ssm list-command-invocations --region "$REGION" --command-id "$CMD_ID" --details \
  --query 'CommandInvocations[].{instance:InstanceId,status:Status,output:CommandPlugins[0].Output}' --output text || true

[ "$failed" -eq 0 ] && [ "$pending" -eq 0 ] || { echo "::error::Rollout of $TAG failed"; exit 1; }
echo "Rollout of $TAG finished on ${#IDS[@]} instance(s)."
