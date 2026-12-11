#!/usr/bin/env bash
# defender_ensure_iot_hub_defender_is_on
# PASS for each IoT Security Solution whose status is 'Enabled'; FAIL on the
# subscription when there is no IoT Security Solution at all.
source "${AZCC_LIB:?}/common.sh"

rows=$(az_tsv security iot-solution list --subscription "$SUBSCRIPTION_ID" --query "[].[
  (status == 'Enabled' && 'PASS') || 'FAIL',
  id, name, 'global',
  join('', ['The security solution ', name, ' is ', (status == 'Enabled' && 'enabled.') || 'disabled.'])
]")

if [[ -n "$rows" ]]; then
  emit_rows <<<"$rows"
else
  emit FAIL "/subscriptions/$SUBSCRIPTION_ID" "$SUBSCRIPTION_ID" "global" \
    "No IoT Security Solutions found in the subscription."
fi
