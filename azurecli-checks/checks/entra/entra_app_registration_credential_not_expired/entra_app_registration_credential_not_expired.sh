#!/usr/bin/env bash
# entra_app_registration_credential_not_expired  (tenant scope, Microsoft Graph)
# One finding per app registration credential (password secrets first, then
# certificates). FAIL when expired, expiring within 30 days, or no end date.
# Apps without credentials are skipped.
# Graph application permission (pipeline service principal): Application.Read.All
source "${AZCC_LIB:?}/common.sh"
shopt -s inherit_errexit

EXPIRY_WARNING_DAYS=30
# JMESPath cannot reference the parent app from a nested credential list, so
# each app row carries its credentials packed with ASCII record (RS) / group
# (GS) separators: RS between credentials, GS between type, name and end date.
RS=$'\x1e'
GS=$'\x1d'
rows=$(graph_rows "/v1.0/applications?\$select=id,displayName,passwordCredentials,keyCredentials&\$top=999" \
  "value[?length(passwordCredentials || \`[]\`) > \`0\` || length(keyCredentials || \`[]\`) > \`0\`].[
    id, displayName || '',
    join('${RS}', [
      map(&join('${GS}', ['password', displayName || '', endDateTime || '']), passwordCredentials || \`[]\`),
      map(&join('${GS}', ['certificate', displayName || '', endDateTime || '']), keyCredentials || \`[]\`)
    ][])
  ]")

now=$(date -u +%s)
while IFS="$US" read -r app_id app_name creds; do
  [[ -z "${app_id:-}" ]] && continue
  [[ "$app_name" == "None" ]] && app_name=""
  IFS="$RS" read -r -a _creds <<<"$creds"
  for c in "${_creds[@]}"; do
    IFS="$GS" read -r ctype cname cend <<<"$c"
    [[ -z "${ctype:-}" ]] && continue
    rname="${app_name} (${ctype}: ${cname:-unnamed})"
    if [[ -z "${cend:-}" ]]; then
      emit FAIL "$app_id" "$rname" global "App '${app_name}' has a ${ctype} credential with no expiration date."
      continue
    fi
    end=$(_epoch "$cend") || { emit FAIL "$app_id" "$rname" global "App '${app_name}' has a ${ctype} credential with an unparsable expiration date (${cend})."; continue; }
    if (( end <= now )); then
      emit FAIL "$app_id" "$rname" global "App '${app_name}' has a ${ctype} credential that expired $(((now - end) / 86400)) days ago."
    elif (( (end - now) / 86400 <= EXPIRY_WARNING_DAYS )); then
      emit FAIL "$app_id" "$rname" global "App '${app_name}' has a ${ctype} credential expiring in $(((end - now) / 86400)) days (within the ${EXPIRY_WARNING_DAYS}-day rotation threshold); rotate it soon."
    else
      emit PASS "$app_id" "$rname" global "App '${app_name}' has a ${ctype} credential valid for $(((end - now) / 86400)) more days (beyond the ${EXPIRY_WARNING_DAYS}-day rotation threshold)."
    fi
  done
done < <(tsv_safe <<<"$rows")
