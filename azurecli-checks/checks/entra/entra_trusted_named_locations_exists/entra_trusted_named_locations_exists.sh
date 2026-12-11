#!/usr/bin/env bash
# entra_trusted_named_locations_exists  (tenant scope, Microsoft Graph)
# PASS for every named location that is trusted and has IP ranges; one FAIL
# for the tenant when there is none.
# Graph application permissions (pipeline service principal):
#   Policy.Read.All (named locations), Domain.Read.All or Directory.Read.All
#   (tenant default domain for the FAIL finding name; falls back to tenant id).
source "${AZCC_LIB:?}/common.sh"
shopt -s inherit_errexit

rows=$(graph_rows "/v1.0/identity/conditionalAccess/namedLocations" \
  "value[?isTrusted == \`true\` && length(ipRanges || \`[]\`) > \`0\`].[id, displayName, join(',', ipRanges[].cidrAddress || \`[]\`)]")

found=0
while IFS="$US" read -r lid lname cidrs; do
  [[ -z "${lid:-}" ]] && continue
  found=1
  # Same rendering as Prowler's Python list: ['10.0.0.0/8', '1.2.3.4/32']
  list="[]"
  if [[ -n "$cidrs" ]]; then list="['${cidrs//,/\', \'}']"; fi
  emit PASS "$lid" "$lname" global "Trusted location ${lname} exists with trusted IP ranges: ${list}"
done < <(tsv_safe <<<"$rows")

if (( found == 0 )); then
  domain=$(az rest --method get --url "${GRAPH_URL}/v1.0/domains?\$select=id,isDefault" \
    --query "value[?isDefault].id | [0]" --only-show-errors -o tsv 2>/dev/null || true)
  [[ -z "$domain" || "$domain" == "None" ]] && domain="$TENANT_ID"
  emit FAIL "$TENANT_ID" "$domain" global "There is no trusted location with IP ranges defined."
fi
