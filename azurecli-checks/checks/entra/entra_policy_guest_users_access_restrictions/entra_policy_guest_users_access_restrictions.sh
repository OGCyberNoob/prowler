#!/usr/bin/env bash
# entra_policy_guest_users_access_restrictions  (tenant scope, Microsoft Graph)
# PASS when guestUserRoleId is the 'Restricted Guest User' role (2af84b1e-32c8-42b7-82bc-daa82404023b).
# Graph application permission (pipeline service principal): Policy.Read.All
source "${AZCC_LIB:?}/common.sh"

RESTRICTED='2af84b1e-32c8-42b7-82bc-daa82404023b'
rest_tsv "${GRAPH_URL}/v1.0/policies/authorizationPolicy" "[[
  (guestUserRoleId == '${RESTRICTED}' && 'PASS') || 'FAIL',
  id, displayName || 'Authorization Policy', 'global',
  (guestUserRoleId == '${RESTRICTED}' && 'Guest user access is restricted to properties and memberships of their own directory objects')
    || 'Guest user access is not restricted to properties and memberships of their own directory objects'
]]" | emit_rows
