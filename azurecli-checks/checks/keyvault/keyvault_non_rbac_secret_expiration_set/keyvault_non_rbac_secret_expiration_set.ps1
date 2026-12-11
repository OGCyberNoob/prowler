# keyvault_non_rbac_secret_expiration_set
# For every Key Vault using access policies (not RBAC), each enabled secret must have an expiration date.
# Vaults are listed through ARM (`az keyvault list` omits the vault
# properties) and their secrets are read through ARM too, so no data-plane access
# (and no vault firewall exception) is needed.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$vaults = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" `
    'value[?properties.enableRbacAuthorization != `true`].{id: id, name: name, location: location}')

$secretsQuery = @'
value[?properties.attributes.enabled == `true`].[
  (properties.attributes.exp != null && 'PASS') || 'FAIL',
  id, name, location || '',
  join('', ['Secret ', name, ' in Key Vault {{VAULT_NAME}} ',
            (properties.attributes.exp != null && 'has an expiration date set.') || 'does not have an expiration date set.'])
]
'@

foreach ($v in $vaults) {
    if (-not $v.id) { continue }
    if (-not (Rg-Selected $v.id)) { continue }
    try {
        Arm-Rows "$($v.id)/secrets?api-version=2023-07-01" $secretsQuery.Replace('{{VAULT_NAME}}', $v.name) | Emit-Rows
    } catch {
        Emit MANUAL $v.id $v.name $v.location "Could not list the secrets of Key Vault $($v.name) through ARM."
    }
}
