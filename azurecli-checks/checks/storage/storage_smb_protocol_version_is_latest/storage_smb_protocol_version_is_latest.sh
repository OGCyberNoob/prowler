#!/usr/bin/env bash
# storage_smb_protocol_version_is_latest
# PASS when the account's file service allows only the latest SMB version
# (SMB3.1.1). Accounts with no explicit SMB version list are skipped, as in
# Prowler. File service properties are read through ARM (management plane).
# Accounts whose kind does not support Azure Files are skipped.
source "${AZCC_LIB:?}/common.sh"

LATEST_SMB_VERSION="SMB3.1.1"

accounts=$(az_tsv storage account list --subscription "$SUBSCRIPTION_ID" \
  --query "[?kind != 'BlockBlobStorage' && kind != 'BlobStorage'].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! out=$(az rest --method get --url "${ARM_URL}${id}/fileServices/default?api-version=2023-05-01" \
    --only-show-errors -o tsv --query "[[id, properties.protocolSettings.smb.versions || '']]" 2>&1); then
    [[ "$out" == *"not supported for the account"* ]] && continue
    emit MANUAL "$id" "$name" "$loc" "Could not read file service properties of storage account ${name}: ${out:0:300}"
    continue
  fi
  IFS="$US" read -r fs_id raw < <(tsv_safe <<<"$out")
  [[ "$raw" == "None" || -z "$raw" ]] && continue
  IFS=';' read -r -a versions <<<"${raw%;}"
  if ((${#versions[@]} == 1)) && [[ "${versions[0]}" == "$LATEST_SMB_VERSION" ]]; then
    emit PASS "$fs_id" "$name" "$loc" "Storage account ${name} allows only the latest SMB protocol version (${LATEST_SMB_VERSION}) for file shares."
  else
    pretty=$(IFS=','; printf '%s' "${versions[*]}")
    emit FAIL "$fs_id" "$name" "$loc" "Storage account ${name} allows SMB protocol versions: ${pretty//,/, }. Only the latest SMB protocol version (${LATEST_SMB_VERSION}) should be allowed."
  fi
done < <(tsv_safe <<<"$accounts")
