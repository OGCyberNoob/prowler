#!/usr/bin/env bash
# recovery_vault_has_protected_items
# PASS when the Recovery Services vault has at least one backup protected item.
# Vaults come from `az backup vault list` (core); protected items from ARM
# (one call per vault, all pages). A vault whose items cannot be read is
# reported on stderr and makes the check exit non-zero (ERROR) after the other
# vaults are evaluated, instead of a misleading FAIL.
source "${AZCC_LIB:?}/common.sh"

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
  if ! items=$(arm_rows_checked "${vault_id}/backupProtectedItems?${API}" "value[].id"); then
    echo "ERROR: could not read backup protected items of vault ${vault_name}" >&2
    failed=1
    continue
  fi
  count=$(grep -c . <<<"$items" || true)
  if ((count > 0)); then
    emit PASS "$vault_id" "$vault_name" "$vault_loc" "Recovery Services vault '${vault_name}' has ${count} protected items."
  else
    emit FAIL "$vault_id" "$vault_name" "$vault_loc" "Recovery Services vault '${vault_name}' has no protected items configured."
  fi
done < <(tsv_safe <<<"$vaults")
exit "$failed"
