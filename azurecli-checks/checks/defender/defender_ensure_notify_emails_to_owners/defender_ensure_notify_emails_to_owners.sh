#!/usr/bin/env bash
# defender_ensure_notify_emails_to_owners
# PASS for each security contact configuration whose notificationsByRole state
# is 'On' and whose roles include 'Owner'.
# Uses the same securityContacts REST api-version as Prowler (2023-12-01-preview).
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Security/securityContacts?api-version=2023-12-01-preview" "value[].[
  ((contains(['on','On','ON'], properties.notificationsByRole.state || 'Off') && contains(properties.notificationsByRole.roles || \`[]\`, 'Owner')) && 'PASS') || 'FAIL',
  id || '', name || 'Security Contact', 'global',
  ((contains(['on','On','ON'], properties.notificationsByRole.state || 'Off') && contains(properties.notificationsByRole.roles || \`[]\`, 'Owner')) && 'The Owner role is notified.') || 'The Owner role is not notified.'
]" | emit_rows
