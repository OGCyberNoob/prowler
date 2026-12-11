#!/usr/bin/env bash
# databricks_workspace_cmk_encryption_enabled
# PASS when the workspace managed disks are encrypted with a customer-managed key
# (encryption.entities.managedDisk.keyVaultProperties is set).
# `az databricks` is an extension, so workspaces are listed through ARM
# (api-version 2023-02-01, the one used by Prowler's azure-mgmt-databricks SDK).
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Databricks/workspaces?api-version=2023-02-01" "value[].[
  (properties.encryption.entities.managedDisk.keyVaultProperties && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['Databricks workspace ', name, ' ',
    (properties.encryption.entities.managedDisk.keyVaultProperties
      && join('', ['has customer-managed key (CMK) encryption enabled with key ',
                   properties.encryption.entities.managedDisk.keyVaultProperties.keyVaultUri || '', '/',
                   properties.encryption.entities.managedDisk.keyVaultProperties.keyName || '', '/',
                   properties.encryption.entities.managedDisk.keyVaultProperties.keyVersion || '', '.']))
    || 'does not have customer-managed key (CMK) encryption enabled.'])
]" | emit_rows
