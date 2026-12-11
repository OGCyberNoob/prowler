#!/usr/bin/env bash
# defender_additional_email_configured_with_a_security_contact
# PASS for each security contact configuration that has at least one email
# address configured (properties.emails, ';'-separated).
# Uses the same securityContacts REST api-version as Prowler (2023-12-01-preview).
# Note: Prowler splits "" into [""] and therefore always passes; here an empty
# emails value is a FAIL (the documented intent of the check).
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Security/securityContacts?api-version=2023-12-01-preview" "value[].[
  (length(properties.emails || '') > \`0\` && 'PASS') || 'FAIL',
  id || '', name || 'Security Contact', 'global',
  (length(properties.emails || '') > \`0\` && 'There is another correct email configured.') || 'There is not another correct email configured.'
]" | emit_rows
