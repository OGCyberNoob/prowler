# keyvault_key_expiration_set_in_non_rbac
# For every Key Vault using access policies (not RBAC), each enabled key must
# have an expiration date. Vaults and keys are read through ARM (management
# plane): `az keyvault list` does not return properties, and ARM needs no
# data-plane access or vault firewall exception.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$vaults = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" `
    'value[?properties.enableRbacAuthorization != `true`].{id: id, name: name}')

$keysQuery = @'
value[?properties.attributes.enabled != `false`].[
  (properties.attributes.exp != null && 'PASS') || 'FAIL',
  id, name, location || '',
  join('', ['Key ', name, ' in Key Vault {{VAULT_NAME}} ',
            (properties.attributes.exp != null && 'has an expiration date set.') || 'does not have an expiration date set.'])
]
'@

foreach ($v in $vaults) {
    if (-not $v.id) { continue }
    if (-not (Rg-Selected $v.id)) { continue }
    Arm-Rows "$($v.id)/keys?api-version=2023-07-01" $keysQuery.Replace('{{VAULT_NAME}}', $v.name) | Emit-Rows
}
