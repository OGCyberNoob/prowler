#!/usr/bin/env bash
# policy_ensure_asc_enforcement_enabled
# Looks for the policy assignment named 'SecurityCenterBuiltIn' (Microsoft
# Defender for Cloud default initiative) among all assignments that apply to
# the subscription (same unfiltered list as Prowler's SDK call). PASS when its
# enforcementMode is 'Default'. No assignment -> no finding (Prowler behaviour).
source "${AZCC_LIB:?}/common.sh"
shopt -s inherit_errexit

row=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Authorization/policyAssignments?api-version=2022-06-01" \
  "value[?name == 'SecurityCenterBuiltIn'].[
    (properties.enforcementMode == 'Default' && 'PASS') || 'FAIL',
    id, name, 'global',
    (properties.enforcementMode == 'Default'
      && join('', ['Policy assignment \'', id, '\' is configured with enforcement mode \'', properties.enforcementMode, '\'.']))
      || join('', ['Policy assignment \'', id, '\' is not configured with enforcement mode Default.'])
  ]")
# Prowler keys assignments by name, so a single SecurityCenterBuiltIn finding.
printf '%s\n' "${row%%$'\n'*}" | emit_rows
