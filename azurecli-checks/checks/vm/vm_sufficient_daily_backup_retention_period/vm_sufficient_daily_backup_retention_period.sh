#!/usr/bin/env bash
# vm_sufficient_daily_backup_retention_period
# For each VM protected by Azure Backup (protected item with workloadType "VM"
# in a Recovery Services vault, matched by VM name like Prowler), compare the
# daily retention count of its backup policy with
# vm_backup_min_daily_retention_days (default 7).
# VMs without backup, or whose policy has no daily retention, are not reported
# (same as Prowler). Policy retention: properties.retentionPolicy.dailySchedule
# .retentionDuration.count, or for AzureWorkload policies the "Full"
# subProtectionPolicy entry.
source "${AZCC_LIB:?}/common.sh"

min_days=$(cfg vm_backup_min_daily_retention_days 7)
[[ "$min_days" =~ ^[0-9]+$ ]] || min_days=7

vms=$(az_tsv vm list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")
[[ -z "${vms//[[:space:]]/}" ]] && exit 0

declare -A item_policy=()   # vm name (lower) -> "vault_id|policy_id" (first match wins)
declare -A retention=()     # policy id (lower) -> daily retention count
vaults=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.RecoveryServices/vaults?api-version=2023-04-01" \
  "value[].[id]")
while IFS="$US" read -r vault_id; do
  [[ -z "${vault_id:-}" ]] && continue
  items=$(arm_rows "${vault_id}/backupProtectedItems?api-version=2023-04-01" \
    "value[?properties.workloadType == 'VM'].[name, properties.policyId || '']")
  [[ -z "${items//[[:space:]]/}" ]] && continue
  while IFS="$US" read -r item policy_id; do
    [[ -z "${item:-}" ]] && continue
    key="${item##*;}"; key="${key,,}"
    [[ -n "${item_policy[$key]+x}" ]] || item_policy[$key]="${policy_id}"
  done < <(tsv_safe <<<"$items")
  policies=$(arm_rows "${vault_id}/backupPolicies?api-version=2023-04-01" \
    "value[].[id, to_string(properties.retentionPolicy.dailySchedule.retentionDuration.count || (properties.subProtectionPolicy[?policyType == 'Full'].retentionPolicy.dailySchedule.retentionDuration.count)[0] || '')]")
  while IFS="$US" read -r pid days; do
    [[ -z "${pid:-}" ]] && continue
    retention[${pid,,}]="$days"
  done < <(tsv_safe <<<"$policies")
done < <(tsv_safe <<<"$vaults")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  [[ -n "${item_policy[${name,,}]+x}" ]] || continue
  pid="${item_policy[${name,,}]}"
  [[ -z "$pid" ]] && continue
  days="${retention[${pid,,}]:-}"
  [[ "$days" =~ ^[0-9]+$ ]] && (( days > 0 )) || continue
  if (( days >= min_days )); then
    emit PASS "$id" "$name" "$loc" "VM $name has a daily backup retention period of $days days (minimum required: $min_days)."
  else
    emit FAIL "$id" "$name" "$loc" "VM $name has insufficient daily backup retention period of $days days (minimum required: $min_days)."
  fi
done < <(tsv_safe <<<"$vms")
