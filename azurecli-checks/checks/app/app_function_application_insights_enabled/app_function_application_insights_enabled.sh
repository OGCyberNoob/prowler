#!/usr/bin/env bash
# app_function_application_insights_enabled
# Function apps (kind functionapp*): PASS when the app settings contain a
# non-empty APPINSIGHTS_INSTRUMENTATIONKEY or APPLICATIONINSIGHTS_CONNECTION_STRING.
# Only the count of matching settings is printed, never their values.
# Functions whose app settings cannot be read are skipped, as in Prowler.
source "${AZCC_LIB:?}/common.sh"

functions=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Web/sites?api-version=2023-12-01" \
  "value[?starts_with(kind || '', 'functionapp')].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  rg=$(rg_from_id "$id")
  count=$(az functionapp config appsettings list --subscription "$SUBSCRIPTION_ID" -g "$rg" -n "$name" \
    --query "length([?(name == 'APPINSIGHTS_INSTRUMENTATIONKEY' || name == 'APPLICATIONINSIGHTS_CONNECTION_STRING') && value])" \
    --only-show-errors -o tsv 2>/dev/null) || continue
  [[ "$count" =~ ^[0-9]+$ ]] || continue
  if (( count > 0 )); then
    emit PASS "$id" "$name" "$loc" "Function $name is using Application Insights."
  else
    emit FAIL "$id" "$name" "$loc" "Function $name is not using Application Insights."
  fi
done < <(tsv_safe <<<"$functions")
