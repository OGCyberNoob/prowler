#!/usr/bin/env bash
# storage_ensure_file_shares_soft_delete_is_enabled
# PASS when file share soft delete (shareDeleteRetentionPolicy) is enabled.
# File service properties are read through ARM (management plane). Accounts
# whose kind does not support Azure Files (BlockBlobStorage, BlobStorage) are
# skipped, as in Prowler. The finding resource is the account's file service.
source "${AZCC_LIB:?}/common.sh"

accounts=$(az_tsv storage account list --subscription "$SUBSCRIPTION_ID" \
  --query "[?kind != 'BlockBlobStorage' && kind != 'BlobStorage'].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! out=$(az rest --method get --url "${ARM_URL}${id}/fileServices/default?api-version=2023-05-01" \
    --only-show-errors -o tsv --query "[[
      (properties.shareDeleteRetentionPolicy.enabled == \`true\` && 'PASS') || 'FAIL',
      id, '${name}', '${loc}',
      (properties.shareDeleteRetentionPolicy.enabled == \`true\`
        && join('', ['File share soft delete is enabled for storage account ${name} with a retention period of ',
                     to_string(properties.shareDeleteRetentionPolicy.days || \`0\`), ' days.']))
      || 'File share soft delete is not enabled for storage account ${name}.'
    ]]" 2>&1); then
    [[ "$out" == *"not supported for the account"* ]] && continue
    emit MANUAL "$id" "$name" "$loc" "Could not read file service properties of storage account ${name}: ${out:0:300}"
    continue
  fi
  printf '%s\n' "$out" | emit_rows
done < <(tsv_safe <<<"$accounts")
