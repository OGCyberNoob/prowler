#!/usr/bin/env bash
# defender_ensure_defender_for_server_is_on
# PASS when the VirtualMachines Defender plan is on the Standard tier. No finding when the
# plan is not returned by the pricings API (same as Prowler).
source "${AZCC_LIB:?}/common.sh"

az_tsv security pricing list --subscription "$SUBSCRIPTION_ID" --query "value[?name=='VirtualMachines'].[
  (pricingTier == 'Standard' && 'PASS') || 'FAIL',
  id, 'Defender plan Servers', 'global',
  join('', ['Defender plan Defender for Servers is set to ',
            (pricingTier == 'Standard' && 'ON (pricing tier standard).') || 'OFF (pricing tier not standard).'])
]" | emit_rows
