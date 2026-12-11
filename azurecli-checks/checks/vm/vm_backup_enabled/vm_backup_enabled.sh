#!/usr/bin/env bash
# vm_backup_enabled
# PASS when the VM appears as a protected item (workloadType "VM") in any
# Recovery Services vault of the subscription. Like Prowler, a protected item
# is matched to a VM by name: the last ";"-separated segment of the item name
# (e.g. "VM;iaasvmcontainerv2;rg;vmname"), case-insensitive.
# Vaults and protected items are read through ARM (no az extension needed).
# All vaults are considered, even outside --resource-groups, so a VM backed up
# to a vault in another resource group is not reported as unprotected.
source "${AZCC_LIB:?}/common.sh"

vms=$(az_tsv vm list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")
[[ -z "${vms//[[:space:]]/}" ]] && exit 0

declare -A protected_by=()
vaults=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.RecoveryServices/vaults?api-version=2023-04-01" \
  "value[].[id, name]")
while IFS="$US" read -r vault_id vault_name; do
  [[ -z "${vault_id:-}" ]] && continue
  items=$(arm_rows "${vault_id}/backupProtectedItems?api-version=2023-04-01" \
    "value[?properties.workloadType == 'VM'].[name]")
  while IFS= read -r item; do
    [[ -z "$item" ]] && continue
    key="${item##*;}"; key="${key,,}"
    [[ -n "${protected_by[$key]:-}" ]] || protected_by[$key]="$vault_name"
  done <<<"$items"
done < <(tsv_safe <<<"$vaults")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  vault="${protected_by[${name,,}]:-}"
  if [[ -n "$vault" ]]; then
    emit PASS "$id" "$name" "$loc" "VM $name is protected by Azure Backup (vault: $vault)."
  else
    emit FAIL "$id" "$name" "$loc" "VM $name is not protected by Azure Backup."
  fi
done < <(tsv_safe <<<"$vms")
