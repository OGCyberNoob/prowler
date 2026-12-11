#!/usr/bin/env bash
# app_function_access_keys_configured
# Function apps (kind functionapp*): PASS when the function app has at least
# one function key (host keys "functionKeys"). Uses `az functionapp keys list`
# (read-only listkeys action; only the number of keys is read, never values).
# Functions whose keys cannot be listed are skipped, as in Prowler.
source "${AZCC_LIB:?}/common.sh"

functions=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" \
  "value[?starts_with(kind || '', 'functionapp')].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  rg=$(rg_from_id "$id")
  count=$(az functionapp keys list --subscription "$SUBSCRIPTION_ID" -g "$rg" -n "$name" \
    --query "(functionKeys == null && 'None') || to_string(length(functionKeys))" \
    --only-show-errors -o tsv 2>/dev/null) || continue
  [[ "$count" =~ ^[0-9]+$ ]] || continue
  if (( count > 0 )); then
    emit PASS "$id" "$name" "$loc" "Function $name has function keys configured."
  else
    emit FAIL "$id" "$name" "$loc" "Function $name does not have function keys configured."
  fi
done < <(tsv_safe <<<"$functions")
