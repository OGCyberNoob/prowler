# aks_cluster_kms_cmk_encryption_enabled
# PASS when Azure Key Vault KMS etcd encryption is enabled
# (securityProfile.azureKeyVaultKms.enabled).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$q = @'
[?kubernetesVersion].[
  (securityProfile.azureKeyVaultKms.enabled == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Cluster \'', name, '\' ',
            (securityProfile.azureKeyVaultKms.enabled == `true` && 'encrypts') || 'does not encrypt',
            ' etcd with a customer-managed Key Vault key.'])
]
'@
Az-Json aks list --subscription $SUBSCRIPTION_ID --query $q | Emit-Rows
