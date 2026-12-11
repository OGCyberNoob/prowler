#!/usr/bin/env bash
# monitor_diagnostic_settings_exists
# PASS (reported on the first setting) when the subscription has at least one
# subscription-level diagnostic setting (Activity Log export).
source "${AZCC_LIB:?}/common.sh"

setting=$(az_tsv monitor diagnostic-settings subscription list --subscription "$SUBSCRIPTION_ID" \
  --query "value[0:1].[id, name]")
setting="${setting%%$'\n'*}"

if [[ -n "$setting" ]]; then
  IFS="$US" read -r set_id set_name < <(tsv_safe <<<"$setting")
  emit PASS "$set_id" "$set_name" "global" \
    "Diagnostic setting ${set_name} found in the subscription."
else
  emit FAIL "/subscriptions/${SUBSCRIPTION_ID}" "$SUBSCRIPTION_ID" "global" \
    "No diagnostic settings found in the subscription."
fi
