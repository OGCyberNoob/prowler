#!/usr/bin/env bash
# postgresql_flexible_server_entra_id_authentication_enabled
# PASS when authConfig.activeDirectoryAuth is Enabled and at least one
# Microsoft Entra administrator is configured.
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv postgres flexible-server list --subscription "$SUBSCRIPTION_ID" \
  --query "[].[id, name, location, authConfig.activeDirectoryAuth || 'Disabled']")

while IFS="$US" read -r id name loc ad_auth; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if [[ "${ad_auth^^}" != "ENABLED" ]]; then
    emit FAIL "$id" "$name" "$loc" "Flexible Postgresql server ${name} has Microsoft Entra ID authentication disabled"
    continue
  fi
  # Prowler treats a failure listing admins as "no admins".
  count=$(az_tsv_soft postgres flexible-server microsoft-entra-admin list --subscription "$SUBSCRIPTION_ID" \
    -g "$(rg_from_id "$id")" -s "$name" --query "length(@)")
  [[ "${count:-}" =~ ^[0-9]+$ ]] || count=0
  if ((count == 0)); then
    emit FAIL "$id" "$name" "$loc" "Flexible Postgresql server ${name} has Microsoft Entra ID authentication enabled but no Entra ID administrators configured"
  else
    word=administrators
    ((count == 1)) && word=administrator
    emit PASS "$id" "$name" "$loc" "Flexible Postgresql server ${name} has Microsoft Entra ID authentication enabled with ${count} ${word} configured"
  fi
done < <(tsv_safe <<<"$servers")
