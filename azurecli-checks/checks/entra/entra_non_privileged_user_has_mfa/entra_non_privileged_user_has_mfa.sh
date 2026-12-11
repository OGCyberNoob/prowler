#!/usr/bin/env bash
# entra_non_privileged_user_has_mfa  (tenant scope, Microsoft Graph)
# Every enabled user that is not a direct member of any activated directory role
# is non-privileged (Prowler's is_privileged_user). PASS when the user is MFA
# capable (userRegistrationDetails.isMfaCapable).
# Deviation from Prowler: when Graph refuses the registration details (tenant
# without Entra ID P1/P2, or missing permission) Prowler silently treats every
# user as "no MFA" (FAIL); here one tenant-level MANUAL finding is emitted.
# Graph application permissions (pipeline service principal):
#   User.Read.All, RoleManagement.Read.Directory (or Directory.Read.All),
#   AuditLog.Read.All (userRegistrationDetails; needs Entra ID P1/P2),
#   Domain.Read.All or Directory.Read.All (tenant domain in MANUAL message).
source "${AZCC_LIB:?}/common.sh"
shopt -s inherit_errexit

# _try OUT ERR CMD...: run CMD (errexit on) capturing stdout/stderr; sets TRY_RC.
# Local helper: lets the script tell a Graph 403 (licence / permission, which
# Prowler reports as MANUAL) from other failures (which must ERROR).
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

# 1. Users
users=$(graph_rows "/v1.0/users?\$select=id,displayName,accountEnabled&\$top=999" \
  "value[].[id, displayName || '', to_string(accountEnabled)]")

# 2. Privileged = direct user members of any activated directory role
declare -A PRIV=()
roles=$(graph_rows "/v1.0/directoryRoles?\$select=id" "value[].[id]")
while IFS= read -r rid; do
  [[ -z "${rid:-}" ]] && continue
  members=$(graph_rows "/v1.0/directoryRoles/${rid}/members/microsoft.graph.user?\$select=id" "value[].[id]")
  while IFS= read -r m; do if [[ -n "$m" ]]; then PRIV["$m"]=1; fi; done <<<"$members"
done <<<"$roles"

# 3. MFA capability (registration details)
_try "$TMPD/reg" "$TMPD/err" graph_rows "/v1.0/reports/authenticationMethods/userRegistrationDetails" \
  "value[].[id, to_string(isMfaCapable)]"
if (( TRY_RC != 0 )); then
  if grep -q "Forbidden" "$TMPD/err"; then
    domain=$(az rest --method get --url "${GRAPH_URL}/v1.0/domains?\$select=id,isDefault" \
      --query "value[?isDefault].id | [0]" --only-show-errors -o tsv 2>/dev/null || true)
    [[ -z "$domain" || "$domain" == "None" ]] && domain="$TENANT_ID"
    reason=$(grep -o '"code":"[^"]*"' "$TMPD/err" | head -n1 | cut -d'"' -f4)
    emit MANUAL "$TENANT_ID" "$domain" global "Cannot evaluate MFA for the tenant's non-privileged users for tenant ${domain}: Microsoft Graph did not return the users' authentication method registration details (HTTP 403 ${reason}). Verify that the tenant has Entra ID P1/P2 licensing and the scanning identity has the AuditLog.Read.All permission."
    exit 0
  fi
  cat "$TMPD/err" >&2
  exit 1
fi
declare -A MFA=()
while IFS="$US" read -r uid cap; do if [[ -n "${uid:-}" ]]; then MFA["$uid"]="$cap"; fi; done < <(tsv_safe <"$TMPD/reg")

while IFS="$US" read -r uid uname enabled; do
  [[ -z "${uid:-}" ]] && continue
  priv=${PRIV["$uid"]:-0}
  [[ "$enabled" == true && "$priv" == 0 ]] || continue
  if [[ "${MFA["$uid"]:-false}" == true ]]; then
    emit PASS "$uid" "$uname" global "Non-privileged user ${uname} has MFA."
  else
    emit FAIL "$uid" "$uname" global "Non-privileged user ${uname} does not have MFA."
  fi
done < <(tsv_safe <<<"$users")
