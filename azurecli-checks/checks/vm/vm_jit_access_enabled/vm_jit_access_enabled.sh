#!/usr/bin/env bash
# vm_jit_access_enabled
# PASS when the VM is listed in any Defender for Cloud JIT network access
# policy of the subscription (ids compared case-insensitively).
source "${AZCC_LIB:?}/common.sh"

vms=$(az_tsv vm list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")
[[ -z "${vms//[[:space:]]/}" ]] && exit 0

declare -A jit=()
jit_ids=$(az_tsv security jit-policy list --subscription "$SUBSCRIPTION_ID" \
  --query "[].virtualMachines[].id")
while IFS= read -r vid; do
  [[ -n "$vid" ]] && jit[${vid,,}]=1
done <<<"$jit_ids"

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  if [[ -n "${jit[${id,,}]:-}" ]]; then
    emit PASS "$id" "$name" "$loc" "VM $name has JIT (Just-in-Time) access enabled."
  else
    emit FAIL "$id" "$name" "$loc" "VM $name does not have JIT (Just-in-Time) access enabled."
  fi
done < <(tsv_safe <<<"$vms")
