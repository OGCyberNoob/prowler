#!/usr/bin/env bash
# keyvault_logging_enabled
# PASS when at least one diagnostic setting of the vault enables the AuditEvent
# log category, or enables both the "audit" and "allLogs" category groups.
# Vaults are listed through ARM; diagnostic settings via az monitor (core).
source "${AZCC_LIB:?}/common.sh"

vaults=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" \
  "value[].[id, name, location]")

while IFS="$US" read -r vault_id vault_name vault_loc; do
  [[ -z "${vault_id:-}" ]] && continue
  rg_selected "$vault_id" || continue
  if ! n=$(az monitor diagnostic-settings list --resource "$vault_id" --only-show-errors -o tsv --query "length([?
        length((logs || \`[]\`)[?category == 'AuditEvent' && enabled == \`true\`]) > \`0\`
        || (length((logs || \`[]\`)[?categoryGroup == 'audit' && enabled == \`true\`]) > \`0\`
            && length((logs || \`[]\`)[?categoryGroup == 'allLogs' && enabled == \`true\`]) > \`0\`)
      ])" 2>&1); then
    emit MANUAL "$vault_id" "$vault_name" "$vault_loc" "Could not read the diagnostic settings of Key Vault ${vault_name}: ${n:0:300}"
    continue
  fi
  if [[ "$n" =~ ^[0-9]+$ ]] && ((n > 0)); then
    emit PASS "$vault_id" "$vault_name" "$vault_loc" "Key Vault ${vault_name} has a diagnostic setting with audit logging."
  else
    emit FAIL "$vault_id" "$vault_name" "$vault_loc" "Key Vault ${vault_name} does not have a diagnostic setting with audit logging."
  fi
done < <(tsv_safe <<<"$vaults")
