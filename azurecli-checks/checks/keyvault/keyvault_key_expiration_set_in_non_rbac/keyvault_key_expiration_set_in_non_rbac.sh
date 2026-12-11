#!/usr/bin/env bash
# keyvault_key_expiration_set_in_non_rbac
# For every Key Vault using access policies (not RBAC), each enabled key must
# have an expiration date. Vaults and keys are read through ARM (management
# plane): `az keyvault list` does not return properties, and ARM needs no
# data-plane access or vault firewall exception.
source "${AZCC_LIB:?}/common.sh"

vaults=$(arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" \
  "value[?properties.enableRbacAuthorization != \`true\`].[id, name]")

while IFS="$US" read -r vault_id vault_name; do
  [[ -z "${vault_id:-}" ]] && continue
  rg_selected "$vault_id" || continue
  arm_rows "${vault_id}/keys?api-version=2023-07-01" "value[?properties.attributes.enabled != \`false\`].[
      (properties.attributes.exp != null && 'PASS') || 'FAIL',
      id, name, location || '',
      join('', ['Key ', name, ' in Key Vault ${vault_name} ',
                (properties.attributes.exp != null && 'has an expiration date set.') || 'does not have an expiration date set.'])
    ]" | emit_rows
done < <(tsv_safe <<<"$vaults")
