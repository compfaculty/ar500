#!/usr/bin/env bash
# Generate infra/ansible/.ssh/ar500_lab_ed25519 and print ssh-copy-id for inventory host.
# Complexity: O(1); one keygen if missing.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEYDIR="${ROOT}/.ssh"
KEY="${KEYDIR}/ar500_lab_ed25519"
INV="${ROOT}/inventory/hosts.yml"

if [[ ! -f "$INV" ]]; then
  echo "Missing inventory: $INV" >&2
  exit 1
fi

mkdir -m 700 -p "$KEYDIR"

if [[ ! -f "$KEY" ]]; then
  ssh-keygen -t ed25519 -f "$KEY" -N "" -C "ar500-lab ($(hostname -s 2>/dev/null || echo control))"
  echo "Generated Ed25519 key: $KEY"
else
  echo "Key already exists: $KEY"
fi

host=$(grep -E '^\s+ansible_host:' "$INV" | head -1 | sed 's/.*ansible_host:\s*//' | tr -d '\r"'"'"' ')
user=$(grep -E '^\s+ansible_user:' "$INV" | head -1 | sed 's/.*ansible_user:\s*//' | tr -d '\r"'"'"' ')

if [[ -z "$host" || -z "$user" ]]; then
  echo "Could not parse ansible_host / ansible_user from $INV" >&2
  exit 1
fi

echo ""
echo "Public key:"
cat "${KEY}.pub"
echo ""
echo "Install on the target (authorized lab only), then run: make iac-apply"
echo "  ssh-copy-id -i \"${KEY}.pub\" -o StrictHostKeyChecking=accept-new ${user}@${host}"
echo ""
echo "If ssh-copy-id is unavailable, on the target append the line above to ~${user}/.ssh/authorized_keys (mode 600 dir 700)."
