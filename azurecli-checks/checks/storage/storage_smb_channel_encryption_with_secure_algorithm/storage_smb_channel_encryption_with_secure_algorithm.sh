#!/usr/bin/env bash
# storage_smb_channel_encryption_with_secure_algorithm
# PASS when every SMB channel encryption algorithm allowed on the account's file
# service is in the recommended list (config recommended_smb_channel_encryption_algorithms,
# default AES-256-GCM). No channel encryption configured -> FAIL.
# File service properties are read through ARM (management plane). Accounts
# whose kind does not support Azure Files (BlockBlobStorage, BlobStorage) are
# skipped, as in Prowler. The finding resource is the account's file service.
source "${AZCC_LIB:?}/common.sh"

recommended=$(cfg recommended_smb_channel_encryption_algorithms "AES-256-GCM")
AZCC_CFG_RECOMMENDED_SMB_CHANNEL_ENCRYPTION_ALGORITHMS="$recommended"
pretty_recommended="${recommended//,/, }"

accounts=$(az_tsv storage account list --subscription "$SUBSCRIPTION_ID" \
  --query "[?kind != 'BlockBlobStorage' && kind != 'BlobStorage'].[id, name, location]")

while IFS="$US" read -r id name loc; do
  [[ -z "${id:-}" ]] && continue
  rg_selected "$id" || continue
  if ! out=$(az rest --method get --url "${ARM_URL}${id}/fileServices/default?api-version=2023-05-01" \
    --only-show-errors -o tsv --query "[[id, properties.protocolSettings.smb.channelEncryption || '']]" 2>&1); then
    [[ "$out" == *"not supported for the account"* ]] && continue
    emit MANUAL "$id" "$name" "$loc" "Could not read file service properties of storage account ${name}: ${out:0:300}"
    continue
  fi
  IFS="$US" read -r fs_id raw < <(tsv_safe <<<"$out")
  [[ "$raw" == "None" ]] && raw=""
  IFS=';' read -r -a algos <<<"${raw%;}"
  current=() insecure=0
  for a in "${algos[@]}"; do
    [[ -z "$a" ]] && continue
    current+=("$a")
    cfg_contains recommended_smb_channel_encryption_algorithms "$a" || insecure=1
  done
  pretty_current=$(IFS=','; printf '%s' "${current[*]:-}")
  pretty_current="${pretty_current//,/, }"
  if ((${#current[@]} == 0)); then
    emit FAIL "$fs_id" "$name" "$loc" "Storage account ${name} does not have SMB channel encryption enabled for file shares."
  elif ((insecure == 0)); then
    emit PASS "$fs_id" "$name" "$loc" "Storage account ${name} only allows secure algorithms for SMB channel encryption on file shares since it supports ${pretty_current}."
  else
    emit FAIL "$fs_id" "$name" "$loc" "Storage account ${name} allows insecure algorithms for SMB channel encryption on file shares since it supports ${pretty_current} and only ${pretty_recommended} is recommended."
  fi
done < <(tsv_safe <<<"$accounts")
