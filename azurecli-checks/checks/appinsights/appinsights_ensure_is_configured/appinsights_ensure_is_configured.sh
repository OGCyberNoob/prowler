#!/usr/bin/env bash
# appinsights_ensure_is_configured
# Subscription-level: PASS when at least one Application Insights component
# exists (in the selected resource groups, if any). Uses ARM because
# `az monitor app-insights` is an extension.
source "${AZCC_LIB:?}/common.sh"

components=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Insights/components?api-version=2020-02-02" \
  "value[].id")

count=0
while IFS= read -r cid; do
  [[ -z "${cid:-}" ]] && continue
  rg_selected "$cid" || continue
  count=$((count + 1))
done <<<"$components"

if (( count > 0 )); then
  emit PASS "/subscriptions/${SUBSCRIPTION_ID}" "$SUBSCRIPTION_ID" "global" "There is at least one AppInsight configured."
else
  emit FAIL "/subscriptions/${SUBSCRIPTION_ID}" "$SUBSCRIPTION_ID" "global" "There are no AppInsight configured."
fi
