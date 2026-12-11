#!/usr/bin/env bash
# recovery_vault_backup_policy_retention_adequate
# Every backup policy of every Recovery Services vault must keep daily backups
# for at least 30 days (Prowler's fixed MINIMUM_RETENTION_DAYS). One finding per
# policy (resource = policy id, name = vault/policy); FAIL for a vault with no
# policies. Retention = retentionPolicy.dailySchedule.retentionDuration.count, or
# for AzureWorkload policies (SQL/SAP HANA in VM) the "Full" sub-protection
# policy's daily retention. A vault whose policies cannot be read is reported
# on stderr and makes the check exit non-zero (ERROR) after the other vaults.
source "${AZCC_LIB:?}/common.sh"

MIN_DAYS=30
API="api-version=2024-04-01"

# arm_rows_checked PATH ROWS_QUERY: like arm_rows (all pages) but returns
# non-zero when any az call fails, even when called from an `if` / `||`
# context (where bash ignores errexit, so arm_rows would silently succeed).
arm_rows_checked() {
  local url="${ARM_URL}$1" query="[[['__AZCC_NEXT__', nextLink]], $2][]" out line next
  while [[ -n "$url" ]]; do
    out=$(az rest --method get --url "$url" --query "$query" --only-show-errors -o tsv) || return 1
    next=""
    while IFS= read -r line; do
      if [[ "$line" == __AZCC_NEXT__* ]]; then
        next="${line#__AZCC_NEXT__}"
        next="${next#$'\t'}"
        [[ "$next" == "None" ]] && next=""
      elif [[ -n "$line" ]]; then
        printf '%s\n' "$line"
      fi
    done <<<"$out"
    url="$next"
  done
}
vaults=$(az_tsv backup vault list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

failed=0
while IFS="$US" read -r vault_id vault_name vault_loc; do
  [[ -z "${vault_id:-}" ]] && continue
  rg_selected "$vault_id" || continue
  if ! policies=$(arm_rows_checked "${vault_id}/backupPolicies?${API}" "value[].[
        id, name,
        to_string(not_null(properties.retentionPolicy,
                           properties.subProtectionPolicy[?policyType == 'Full'] | [0].retentionPolicy
                          ).dailySchedule.retentionDuration.count || '-')
      ]"); then
    echo "ERROR: could not read backup policies of vault ${vault_name}" >&2
    failed=1
    continue
  fi
  if [[ -z "$policies" ]]; then
    emit FAIL "$vault_id" "$vault_name" "$vault_loc" "Recovery vault '${vault_name}' has no backup policies configured."
    continue
  fi
  while IFS="$US" read -r pol_id pol_name days; do
    [[ -z "${pol_id:-}" ]] && continue
    if ! [[ "${days:-}" =~ ^[0-9]+$ ]]; then
      emit FAIL "$pol_id" "${vault_name}/${pol_name}" "$vault_loc" "Backup policy '${pol_name}' in vault '${vault_name}' has no daily retention configured."
    elif ((days < MIN_DAYS)); then
      emit FAIL "$pol_id" "${vault_name}/${pol_name}" "$vault_loc" "Backup policy '${pol_name}' in vault '${vault_name}' has ${days}-day retention (minimum: ${MIN_DAYS})."
    else
      emit PASS "$pol_id" "${vault_name}/${pol_name}" "$vault_loc" "Backup policy '${pol_name}' in vault '${vault_name}' has ${days}-day retention."
    fi
  done < <(tsv_safe <<<"$policies")
done < <(tsv_safe <<<"$vaults")
exit "$failed"
