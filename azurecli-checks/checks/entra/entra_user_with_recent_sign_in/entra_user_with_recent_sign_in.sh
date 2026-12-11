#!/usr/bin/env bash
# entra_user_with_recent_sign_in  (tenant scope, Microsoft Graph)
# For every enabled user: PASS when signInActivity.lastSignInDateTime is within
# the last 90 days; FAIL when older or never recorded. When Graph refuses
# signInActivity (HTTP 403: tenant without Entra ID P1/P2 or missing
# AuditLog.Read.All) one tenant-level MANUAL finding is emitted, as in Prowler.
# Graph application permissions (pipeline service principal):
#   User.Read.All, AuditLog.Read.All (signInActivity; needs Entra ID P1/P2),
#   Domain.Read.All or Directory.Read.All (tenant domain in MANUAL message).
source "${AZCC_LIB:?}/common.sh"
shopt -s inherit_errexit

STALE_THRESHOLD_DAYS=90

# _try OUT ERR CMD...: run CMD (errexit on) capturing stdout/stderr; sets TRY_RC.
# Local helper: lets the script tell a Graph 403 (MANUAL in Prowler) from
# other failures (which must ERROR).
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

_try "$TMPD/users" "$TMPD/err" graph_rows "/v1.0/users?\$select=id,displayName,accountEnabled,signInActivity" \
  "value[?accountEnabled == \`true\`].[id, displayName || '', signInActivity.lastSignInDateTime || '']"
if (( TRY_RC != 0 )); then
  if grep -q "Forbidden" "$TMPD/err"; then
    domain=$(az rest --method get --url "${GRAPH_URL}/v1.0/domains?\$select=id,isDefault" \
      --query "value[?isDefault].id | [0]" --only-show-errors -o tsv 2>/dev/null || true)
    [[ -z "$domain" || "$domain" == "None" ]] && domain="$TENANT_ID"
    reason=$(grep -o '"code":"[^"]*"' "$TMPD/err" | head -n1 | cut -d'"' -f4)
    emit MANUAL "$TENANT_ID" "$domain" global "Cannot evaluate sign-in activity for tenant ${domain}: Microsoft Graph did not return sign-in activity (HTTP 403 ${reason}). Verify that the tenant has Entra ID P1/P2 licensing and the scanning application has the AuditLog.Read.All permission."
    exit 0
  fi
  cat "$TMPD/err" >&2
  exit 1
fi

now=$(date -u +%s)
while IFS="$US" read -r uid uname last; do
  [[ -z "${uid:-}" ]] && continue
  if [[ -z "${last:-}" || "$last" == "None" ]]; then
    emit FAIL "$uid" "$uname" global "User ${uname} has no recorded sign-in activity."
    continue
  fi
  ts=$(_epoch "$last") || { emit FAIL "$uid" "$uname" global "User ${uname} has an unparsable last sign-in date (${last})."; continue; }
  days=$(((now - ts) / 86400))
  if (( days > STALE_THRESHOLD_DAYS )); then
    emit FAIL "$uid" "$uname" global "User ${uname} has not signed in for ${days} days."
  else
    emit PASS "$uid" "$uname" global "User ${uname} signed in ${days} days ago."
  fi
done < <(tsv_safe <"$TMPD/users")
