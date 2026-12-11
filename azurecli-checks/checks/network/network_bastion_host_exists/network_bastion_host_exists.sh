#!/usr/bin/env bash
# network_bastion_host_exists
# PASS for every Bastion Host in the subscription; one FAIL for the
# subscription when there is none. ARM is used because `az network bastion`
# needs the bastion extension.
source "${AZCC_LIB:?}/common.sh"

hosts=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Network/bastionHosts?api-version=2024-05-01" \
  "value[].['PASS', id, name, location, join('', ['Bastion Host ', name, ' exists in the subscription.'])]")

if [[ -n "$hosts" ]]; then
  emit_rows <<<"$hosts"
else
  emit FAIL "/subscriptions/${SUBSCRIPTION_ID}" "$SUBSCRIPTION_ID" "global" \
    "Bastion Host from the subscription does not exist"
fi
