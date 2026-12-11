#!/usr/bin/env bash
# entra_user_with_vm_access_has_mfa  (SUBSCRIPTION scope: ARM + Microsoft Graph)
# Users (principalType 'User') holding, at or above the subscription scope
# (atScope(), same as Prowler), one of: Owner, Contributor, Virtual Machine
# Contributor, Virtual Machine Administrator Login, Virtual Machine User Login,
# Virtual Machine Local User Login, Windows Admin Center Administrator Login.
# One finding per user per subscription: PASS when the user is MFA capable
# (userRegistrationDetails.isMfaCapable). Principals that are not users of the
# tenant (deleted, foreign) are skipped, like Prowler.
# Deviation from Prowler: when Graph refuses the registration details (HTTP
# 403: tenant without Entra ID P1/P2 or missing permission) Prowler silently
# reports FAIL; here the user gets a MANUAL finding.
# Permissions: Azure RBAC Reader (roleAssignments/read) on the subscription;
# Graph application permissions: User.Read.All, AuditLog.Read.All.
source "${AZCC_LIB:?}/common.sh"
shopt -s inherit_errexit

VM_ROLE_IDS=(
  8e3af657-a8ff-443c-a75c-2fe8c4bcb635 # Owner
  b24988ac-6180-42a0-ab88-20f7382dd24c # Contributor
  9980e02c-c2be-4d73-94e8-173b1dc7cf3c # Virtual Machine Contributor
  1c0163c0-47e6-4577-8991-ea5c82e286e4 # Virtual Machine Administrator Login
  fb879df8-f326-4884-b1cf-06f3ad86be52 # Virtual Machine User Login
  602da2ba-a5c2-41da-b01d-5360126ab525 # Virtual Machine Local User Login
  a6333a3e-0164-44c3-b281-7a577aff287f # Windows Admin Center Administrator Login
)
role_filter=""
for r in "${VM_ROLE_IDS[@]}"; do
  role_filter+="${role_filter:+ || }ends_with(properties.roleDefinitionId, '/${r}')"
done

# _try OUT ERR CMD...: run CMD (errexit on) capturing stdout/stderr; sets TRY_RC.
_try() {
  local o="$1" e="$2"
  shift 2
  set +e
  (set -e; "$@") >"$o" 2>"$e"
  TRY_RC=$?
  set -e
}
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&\$filter=atScope()" \
  "value[?properties.principalType == 'User' && (${role_filter})].properties.principalId" >"$TMPD/principals"

while IFS= read -r pid; do
  [[ -z "${pid:-}" ]] && continue
  # User lookup: 404 -> not a user of this tenant -> skipped.
  _try "$TMPD/user" "$TMPD/err" rest_tsv "${GRAPH_URL}/v1.0/users/${pid}?\$select=id,displayName" "[[id, displayName || '']]"
  if (( TRY_RC != 0 )); then
    if grep -q "Not Found\|Request_ResourceNotFound" "$TMPD/err"; then continue; fi
    cat "$TMPD/err" >&2
    exit 1
  fi
  IFS="$US" read -r uid uname < <(tsv_safe <"$TMPD/user")

  _try "$TMPD/reg" "$TMPD/err" rest_tsv "${GRAPH_URL}/v1.0/reports/authenticationMethods/userRegistrationDetails/${pid}" "to_string(isMfaCapable)"
  if (( TRY_RC != 0 )); then
    if grep -q "Not Found\|ResourceNotFound" "$TMPD/err"; then
      cap=false
    elif grep -q "Forbidden" "$TMPD/err"; then
      reason=$(grep -o '"code":"[^"]*"' "$TMPD/err" | head -n1 | cut -d'"' -f4)
      emit MANUAL "$uid" "$uname" global "User ${uname} can access VMs in this subscription, but Microsoft Graph did not return its authentication method registration details (HTTP 403 ${reason}). Verify Entra ID P1/P2 licensing and the AuditLog.Read.All permission, or review the user's MFA manually."
      continue
    else
      cat "$TMPD/err" >&2
      exit 1
    fi
  else
    cap=$(head -n1 "$TMPD/reg")
  fi

  if [[ "$cap" == true ]]; then
    emit PASS "$uid" "$uname" global "User ${uname} can access VMs in this subscription but it has MFA."
  else
    emit FAIL "$uid" "$uname" global "User ${uname} without MFA can access VMs in this subscription."
  fi
done < <(tr 'A-Z' 'a-z' <"$TMPD/principals" | sort -u)
