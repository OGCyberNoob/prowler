#!/usr/bin/env bash
# vm_ensure_using_approved_images
# PASS when storageProfile.imageReference.id is a custom managed image
# (/subscriptions/.../providers/Microsoft.Compute/images/<name>).
source "${AZCC_LIB:?}/common.sh"

rows=$(az_tsv vm list --subscription "$SUBSCRIPTION_ID" \
  --query "[].[id, name, location, storageProfile.imageReference.id || '']")

while IFS="$US" read -r id name loc image_id; do
  [[ -z "${id:-}" ]] && continue
  if [[ "$image_id" == /subscriptions/* && "$image_id" == */providers/Microsoft.Compute/images/* ]]; then
    emit PASS "$id" "$name" "$loc" "VM $name is using an approved machine image: ${image_id##*/}."
  else
    emit FAIL "$id" "$name" "$loc" "VM $name is not using an approved machine image."
  fi
done < <(tsv_safe <<<"$rows")
