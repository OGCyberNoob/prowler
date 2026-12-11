#!/usr/bin/env bash
# entra_users_cannot_create_microsoft_365_groups  (tenant scope, Microsoft Graph)
# Looks at the first tenant group setting named 'Group.Unified': PASS when its
# EnableGroupCreation value is not "true". No Group.Unified setting means the
# tenant default (users can create groups) -> FAIL.
# Graph application permissions (pipeline service principal):
#   Directory.Read.All (groupSettings; also covers the default-domain lookup).
source "${AZCC_LIB:?}/common.sh"
shopt -s inherit_errexit

row=$(graph_rows "/v1.0/groupSettings" "value[?displayName == 'Group.Unified'].[
  id, displayName,
  (length(values[?name == 'EnableGroupCreation' && value != 'true'] || \`[]\`) > \`0\` && 'PASS') || 'FAIL']")
row=${row%%$'\n'*}

if [[ -n "$row" ]]; then
  IFS="$US" read -r sid sname status < <(tsv_safe <<<"$row")
  if [[ "$status" == PASS ]]; then
    emit PASS "$sid" "$sname" global "Users cannot create Microsoft 365 groups."
  else
    emit FAIL "$sid" "$sname" global "Users can create Microsoft 365 groups."
  fi
else
  domain=$(az rest --method get --url "${GRAPH_URL}/v1.0/domains?\$select=id,isDefault" \
    --query "value[?isDefault].id | [0]" --only-show-errors -o tsv 2>/dev/null || true)
  [[ -z "$domain" || "$domain" == "None" ]] && domain="$TENANT_ID"
  emit FAIL "$TENANT_ID" "$domain" global "Users can create Microsoft 365 groups."
fi
