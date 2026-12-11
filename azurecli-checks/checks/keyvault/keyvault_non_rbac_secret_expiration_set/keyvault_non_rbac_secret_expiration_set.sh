#!/usr/bin/env bash
# keyvault_non_rbac_secret_expiration_set
# For every Key Vault using access policies (not RBAC), each enabled secret must have an expiration date.
# Vaults are listed through ARM (`az keyvault list` omits the vault
# properties) and their secrets are read through ARM too, so no data-plane access
# (and no vault firewall exception) is needed.
source "${AZCC_LIB:?}/common.sh"

vaults=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" \
  "value[?properties.enableRbacAuthorization != \`true\`].[id, name, location]")

while IFS="$US" read -r vault_id vault_name vault_loc; do
  [[ -z "${vault_id:-}" ]] && continue
  rg_selected "$vault_id" || continue
  arm_rows "${vault_id}/secrets?api-version=2023-07-01" "value[?properties.attributes.enabled == \`true\`].[
      (properties.attributes.exp != null && 'PASS') || 'FAIL',
      id, name, location || '',
      join('', ['Secret ', name, ' in Key Vault ${vault_name} ',
                (properties.attributes.exp != null && 'has an expiration date set.') || 'does not have an expiration date set.'])
    ]" | emit_rows ||
    emit MANUAL "$vault_id" "$vault_name" "${vault_loc:-}" "Could not list the secrets of Key Vault ${vault_name} through ARM."
done < <(tsv_safe <<<"$vaults")
