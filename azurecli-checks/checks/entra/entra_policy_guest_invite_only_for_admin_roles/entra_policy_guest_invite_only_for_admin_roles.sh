#!/usr/bin/env bash
# entra_policy_guest_invite_only_for_admin_roles  (tenant scope, Microsoft Graph)
# PASS when allowInvitesFrom is adminsAndGuestInviters or none (missing = everyone).
# Graph application permission (pipeline service principal): Policy.Read.All
source "${AZCC_LIB:?}/common.sh"

rest_tsv "${GRAPH_URL}/v1.0/policies/authorizationPolicy" "[[
  (contains(['adminsAndGuestInviters', 'none'], allowInvitesFrom || 'everyone') && 'PASS') || 'FAIL',
  id, displayName || 'Authorization Policy', 'global',
  (contains(['adminsAndGuestInviters', 'none'], allowInvitesFrom || 'everyone') && 'Guest invitations are restricted to users with specific administrative roles only.')
    || 'Guest invitations are not restricted to users with specific administrative roles only.'
]]" | emit_rows
