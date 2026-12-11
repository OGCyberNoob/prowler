#!/usr/bin/env bash
# monitor_diagnostic_setting_with_appropriate_categories
# PASS (reported on the first compliant setting) when a subscription
# diagnostic setting has the Administrative, Security, Alert and Policy log
# categories enabled.
source "${AZCC_LIB:?}/common.sh"

setting=$(az_tsv monitor diagnostic-settings subscription list --subscription "$SUBSCRIPTION_ID" \
  --query "value[?length((logs || \`[]\`)[?enabled == \`true\` && category == 'Administrative']) > \`0\`
              && length((logs || \`[]\`)[?enabled == \`true\` && category == 'Security']) > \`0\`
              && length((logs || \`[]\`)[?enabled == \`true\` && category == 'Alert']) > \`0\`
              && length((logs || \`[]\`)[?enabled == \`true\` && category == 'Policy']) > \`0\`
             ] | [0:1].[id, name]")
setting="${setting%%$'\n'*}"

if [[ -n "$setting" ]]; then
  IFS="$US" read -r set_id set_name < <(tsv_safe <<<"$setting")
  emit PASS "$set_id" "$set_name" "global" \
    "Diagnostic setting ${set_name} captures appropriate categories in the subscription."
else
  emit FAIL "/subscriptions/${SUBSCRIPTION_ID}" "$SUBSCRIPTION_ID" "global" \
    "No diagnostic setting captures all appropriate categories (Administrative, Security, Alert, Policy) in the subscription."
fi
