#!/usr/bin/env bash
# vm_ensure_attached_disks_encrypted_with_cmk
# Attached disks (managedBy or managedByExtended set) FAIL when properties.encryption.type
# is empty or EncryptionAtRestWithPlatformKey; any other type (customer key,
# platform+customer keys) PASS.
# Disks are listed through ARM: `az disk list` requires --resource-group in
# recent az versions.
source "${AZCC_LIB:?}/common.sh"

arm_rows "/subscriptions/${SUBSCRIPTION_ID}/providers/Microsoft.Compute/disks?api-version=2023-04-02" "value[?managedBy || length(managedByExtended || \`[]\`) > \`0\`].[
  ((properties.encryption.type == null || properties.encryption.type == '' || properties.encryption.type == 'EncryptionAtRestWithPlatformKey') && 'FAIL') || 'PASS',
  id, name, location,
  join('', ['Disk \'', name, '\' is ',
            ((properties.encryption.type == null || properties.encryption.type == '' || properties.encryption.type == 'EncryptionAtRestWithPlatformKey') && 'not ') || '',
            'encrypted with a customer-managed key.'])
]" | emit_rows
