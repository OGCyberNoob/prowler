# vm_trusted_launch_enabled
# PASS when securityProfile.securityType is TrustedLaunch and both Secure Boot
# and vTPM are enabled (securityProfile.uefiSettings).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Az-Json vm list --subscription $SUBSCRIPTION_ID --query @'
[].[
  (securityProfile.securityType == 'TrustedLaunch' && securityProfile.uefiSettings.secureBootEnabled == `true` && securityProfile.uefiSettings.vTpmEnabled == `true` && 'PASS') || 'FAIL',
  id, name, location,
  join('', ['VM ', name, ' has trusted launch ',
            (securityProfile.securityType == 'TrustedLaunch' && securityProfile.uefiSettings.secureBootEnabled == `true` && securityProfile.uefiSettings.vTpmEnabled == `true` && 'enabled.') || 'disabled.'])
]
'@ | Emit-Rows
