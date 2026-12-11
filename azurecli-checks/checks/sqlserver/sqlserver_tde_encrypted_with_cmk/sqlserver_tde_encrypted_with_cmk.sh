#!/usr/bin/env bash
# sqlserver_tde_encrypted_with_cmk
# For SQL servers with at least one user database (master is ignored): PASS when
# the TDE protector is a customer-managed key (serverKeyType AzureKeyVault) and
# TDE is Enabled on every user database.
source "${AZCC_LIB:?}/common.sh"

servers=$(az_tsv sql server list --subscription "$SUBSCRIPTION_ID" --query "[].[id, name, location]")

rc=0
while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  rg=$(rg_from_id "$id")
  if ! dbs=$(az_tsv sql db list --subscription "$SUBSCRIPTION_ID" -g "$rg" -s "$name" --query "[].name"); then
    rc=1
    continue
  fi
  user_dbs=()
  while IFS= read -r db; do
    [[ -z "$db" || "${db,,}" == "master" ]] && continue
    user_dbs+=("$db")
  done <<<"$dbs"
  ((${#user_dbs[@]} == 0)) && continue

  if ! key_type=$(az_tsv sql server tde-key show --subscription "$SUBSCRIPTION_ID" -g "$rg" -s "$name" --query "serverKeyType"); then
    rc=1
    continue
  fi
  if [[ "$key_type" != "AzureKeyVault" ]]; then
    emit FAIL "$id" "$name" "$loc" "SQL Server ${name} has TDE disabled without CMK."
    continue
  fi
  status=PASS msg="SQL Server ${name} has TDE enabled with CMK."
  for db in "${user_dbs[@]}"; do
    if ! state=$(az_tsv sql db tde show --subscription "$SUBSCRIPTION_ID" -g "$rg" -s "$name" -d "$db" --query "state"); then
      rc=1
      status=""
      break
    fi
    if [[ "$state" != "Enabled" ]]; then
      status=FAIL msg="SQL Server ${name} has TDE disabled with CMK."
      break
    fi
  done
  [[ -n "$status" ]] && emit "$status" "$id" "$name" "$loc" "$msg"
done < <(tsv_safe <<<"$servers")
exit "$rc"
