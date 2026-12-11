#!/usr/bin/env bash
# aks_cluster_kms_cmk_encryption_enabled
# PASS when Azure Key Vault KMS etcd encryption is enabled
# (securityProfile.azureKeyVaultKms.enabled).
source "${AZCC_LIB:?}/common.sh"

az_tsv aks list --subscription "$SUBSCRIPTION_ID" --query "[?kubernetesVersion].[
  (securityProfile.azureKeyVaultKms.enabled == \`true\` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Cluster \'', name, '\' ',
            (securityProfile.azureKeyVaultKms.enabled == \`true\` && 'encrypts') || 'does not encrypt',
            ' etcd with a customer-managed Key Vault key.'])
]" | emit_rows
