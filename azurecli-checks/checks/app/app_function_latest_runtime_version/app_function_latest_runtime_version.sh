#!/usr/bin/env bash
# app_function_latest_runtime_version
# Function apps (kind functionapp*): PASS when the FUNCTIONS_EXTENSION_VERSION
# app setting is "~4". Functions whose app settings cannot be read are skipped,
# as in Prowler.
source "${AZCC_LIB:?}/common.sh"

functions=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" \
  "value[?starts_with(kind || '', 'functionapp')].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  rg=$(rg_from_id "$id")
  # "__unset__" distinguishes a missing setting from a failed call.
  runtime=$(az functionapp config appsettings list --subscription "$SUBSCRIPTION_ID" -g "$rg" -n "$name" \
    --query "[?name == 'FUNCTIONS_EXTENSION_VERSION'].value | [0] || '__unset__'" \
    --only-show-errors -o tsv 2>/dev/null) || continue
  [[ -z "$runtime" ]] && continue
  [[ "$runtime" == "__unset__" ]] && runtime=""
  if [[ "$runtime" == "~4" ]]; then
    emit PASS "$id" "$name" "$loc" "Function $name is using the latest runtime."
  else
    emit FAIL "$id" "$name" "$loc" "Function $name is not using the latest runtime. The current runtime is '$runtime' and should be '~4'."
  fi
done < <(tsv_safe <<<"$functions")
