#!/usr/bin/env bash
# monitor_storage_account_with_activity_logs_is_private
# For every subscription diagnostic setting that exports to a storage account,
# the storage account (matched by name within the subscription, as Prowler
# does) must have blob public access disabled (allowBlobPublicAccess).
# One finding per (diagnostic setting, matching storage account).
source "${AZCC_LIB:?}/common.sh"

targets=$(az_tsv monitor diagnostic-settings subscription list --subscription "$SUBSCRIPTION_ID" \
  --query "value[?storageAccountId].storageAccountId")
[[ -z "$targets" ]] && exit 0

accounts=$(az_tsv storage account list --subscription "$SUBSCRIPTION_ID" \
  --query "[].[id, name, location, (allowBlobPublicAccess == \`true\` && 'true') || 'false']")

while IFS= read -r target; do
  [[ -z "$target" ]] && continue
  target_name="${target##*/}"
  while IFS="$US" read -r sa_id sa_name sa_loc public_access; do
    [[ -z "${sa_id:-}" || "$sa_name" != "$target_name" ]] && continue
    if [[ "$public_access" == "true" ]]; then
      emit FAIL "$sa_id" "$sa_name" "$sa_loc" \
        "Blob public access enabled in storage account ${sa_name} storing activity logs in the subscription."
    else
      emit PASS "$sa_id" "$sa_name" "$sa_loc" \
        "Blob public access disabled in storage account ${sa_name} storing activity logs in the subscription."
    fi
  done < <(tsv_safe <<<"$accounts")
done < <(tsv_safe <<<"$targets")
