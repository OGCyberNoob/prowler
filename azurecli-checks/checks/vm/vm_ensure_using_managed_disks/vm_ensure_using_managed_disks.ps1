# vm_ensure_using_managed_disks
# PASS when the OS disk and every data disk are managed disks (managedDisk set).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json vm list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (storageProfile.osDisk.managedDisk && length(storageProfile.dataDisks[?!managedDisk] || `[]`) == `0` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['VM ', name, ' is ',
            (storageProfile.osDisk.managedDisk && length(storageProfile.dataDisks[?!managedDisk] || `[]`) == `0` && 'using') || 'not using',
            ' managed disks.'])
]
'@ | Emit-Rows
