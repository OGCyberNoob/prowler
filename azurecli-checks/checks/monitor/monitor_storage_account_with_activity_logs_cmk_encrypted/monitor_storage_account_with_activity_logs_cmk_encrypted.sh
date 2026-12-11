#!/usr/bin/env bash
# monitor_storage_account_with_activity_logs_cmk_encrypted
# For every subscription diagnostic setting that exports to a storage account,
# the storage account (matched by name within the subscription, as Prowler
# does) must not use Microsoft-managed keys (encryption.keySource).
# One finding per (diagnostic setting, matching storage account).
source "${AZCC_LIB:?}/common.sh"

targets=$(az_tsv monitor diagnostic-settings subscription list --subscription "$SUBSCRIPTION_ID" \
  --query "value[?storageAccountId].storageAccountId")
[[ -z "$targets" ]] && exit 0

accounts=$(az_tsv storage account list --subscription "$SUBSCRIPTION_ID" \
  --query "[].[id, name, location, encryption.keySource || '-']")

while IFS= read -r target; do
  [[ -z "$target" ]] && continue
  target_name="${target##*/}"
  while IFS="$US" read -r sa_id sa_name sa_loc key_source; do
    [[ -z "${sa_id:-}" || "$sa_name" != "$target_name" ]] && continue
    if [[ "$key_source" == "Microsoft.Storage" ]]; then
      emit FAIL "$sa_id" "$sa_name" "$sa_loc" \
        "Storage account ${sa_name} storing activity log in the subscription is not encrypted with Customer Managed Key."
    else
      emit PASS "$sa_id" "$sa_name" "$sa_loc" \
        "Storage account ${sa_name} storing activity log in the subscription is encrypted with Customer Managed Key or not necessary."
    fi
  done < <(tsv_safe <<<"$accounts")
done < <(tsv_safe <<<"$targets")
