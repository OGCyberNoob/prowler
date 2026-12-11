#!/usr/bin/env bash
# vm_desired_sku_size
# PASS when the VM size (hardwareProfile.vmSize) is in desired_vm_sku_sizes.
source "${AZCC_LIB:?}/common.sh"

rows=$(az_tsv vm list --subscription "$SUBSCRIPTION_ID" \
  --query "[].[id, name, location, hardwareProfile.vmSize || '']")

while IFS="$US" read -r id name loc size; do
  [[ -z "${id:-}" ]] && continue
  if [[ -n "$size" ]] && cfg_contains desired_vm_sku_sizes "$size"; then
    emit PASS "$id" "$name" "$loc" "VM $name is using desired SKU size $size."
  else
    emit FAIL "$id" "$name" "$loc" "VM $name is using ${size:-an unknown size} which is not a desired SKU size."
  fi
done < <(tsv_safe <<<"$rows")
