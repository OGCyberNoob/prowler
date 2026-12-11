#!/usr/bin/env bash
# storage_ensure_soft_delete_is_enabled
# PASS when container soft delete (containerDeleteRetentionPolicy) is enabled, as in Prowler.
# Blob service properties are read through ARM (management plane), so no
# data-plane access or storage firewall exception is needed. Accounts whose
# kind does not support blob (FileStorage) are skipped, as in Prowler.
source "${AZCC_LIB:?}/common.sh"

accounts=$(az_tsv storage account list --subscription "$SUBSCRIPTION_ID" \
  --query "[?kind != 'FileStorage'].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! out=$(az rest --method get --url "${ARM_URL}${id}/blobServices/default?api-version=2023-05-01" \
    --only-show-errors -o tsv --query "[[
      ((properties.containerDeleteRetentionPolicy.enabled == \`true\`) && 'PASS') || 'FAIL',
      '${id}', '${name}', '${loc}',
      ((properties.containerDeleteRetentionPolicy.enabled == \`true\`) && 'Storage account ${name} has soft delete enabled.') || 'Storage account ${name} has soft delete disabled.'
    ]]" 2>&1); then
    [[ "$out" == *"not supported for the account"* ]] && continue
    emit MANUAL "$id" "$name" "$loc" "Could not read blob service properties of storage account ${name}: ${out:0:300}"
    continue
  fi
  printf '%s\n' "$out" | emit_rows
done < <(tsv_safe <<<"$accounts")
