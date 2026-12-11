# entra_security_defaults_enabled  (tenant scope, Microsoft Graph)
# Needs Graph Policy.Read.All (service principal application permission).
. (Join-Path $env:AZCC_LIB 'common.ps1')

Rest-Json "$GRAPH_URL/v1.0/policies/identitySecurityDefaultsEnforcementPolicy" @'
[[
  (isEnabled == `true` && 'PASS') || 'FAIL',
  id, 'Security Defaults', 'global',
  (isEnabled == `true` && 'Entra security defaults is enabled.') || 'Entra security defaults is disabled.'
]]
'@ | Emit-Rows
