# entra_non_privileged_user_has_mfa  (tenant scope, Microsoft Graph)
# Every enabled user that is not a direct member of any activated directory role
# is non-privileged (Prowler's is_privileged_user). PASS when the user is MFA
# capable (userRegistrationDetails.isMfaCapable).
# Deviation from Prowler: when Graph refuses the registration details (tenant
# without Entra ID P1/P2, or missing permission) Prowler silently treats every
# user as "no MFA" (FAIL); here one tenant-level MANUAL finding is emitted.
# Graph application permissions (pipeline service principal):
#   User.Read.All, RoleManagement.Read.Directory (or Directory.Read.All),
#   AuditLog.Read.All (userRegistrationDetails; needs Entra ID P1/P2),
#   Domain.Read.All or Directory.Read.All (tenant domain in MANUAL message).
. (Join-Path $env:AZCC_LIB 'common.ps1')

# Get-TenantDomain: default domain of the tenant (falls back to the tenant id).
function Get-TenantDomain {
    $d = "$(Az-JsonSoft rest --method get --url ($GRAPH_URL + '/v1.0/domains?$select=id,isDefault') --query 'value[?isDefault].id | [0]')"
    if ($d) { $d } else { $TENANT_ID }
}

# 1. Users
$users = @(Graph-Rows '/v1.0/users?$select=id,displayName,accountEnabled&$top=999' `
    'value[].{id: id, name: displayName, enabled: accountEnabled}')

# 2. Privileged = direct user members of any activated directory role
$PRIV = @{}
$roles = @(Graph-Rows '/v1.0/directoryRoles?$select=id' 'value[].id')
foreach ($rid in $roles) {
    if (-not $rid) { continue }
    $members = @(Graph-Rows ('/v1.0/directoryRoles/' + $rid + '/members/microsoft.graph.user?$select=id') 'value[].id')
    foreach ($m in $members) { if ($m) { $PRIV["$m"] = $true } }
}

# 3. MFA capability (registration details). A Graph 403 (licence / permission,
# which Prowler reports as MANUAL) is told apart from other failures (which must ERROR).
try {
    $reg = @(Graph-Rows '/v1.0/reports/authenticationMethods/userRegistrationDetails' `
        'value[].{id: id, mfa: isMfaCapable}')
} catch {
    $err = $_.Exception.Message
    if ($err -cmatch 'Forbidden') {
        $domain = Get-TenantDomain
        $reason = if ($err -match '"code":"([^"]*)"') { $Matches[1] } else { '' }
        Emit MANUAL $TENANT_ID $domain global "Cannot evaluate MFA for the tenant's non-privileged users for tenant ${domain}: Microsoft Graph did not return the users' authentication method registration details (HTTP 403 $reason). Verify that the tenant has Entra ID P1/P2 licensing and the scanning identity has the AuditLog.Read.All permission."
        return
    }
    throw
}
$MFA = @{}
foreach ($r in $reg) { if ($r.id) { $MFA["$($r.id)"] = ($r.mfa -eq $true) } }

foreach ($u in $users) {
    if (-not $u.id) { continue }
    $uid = "$($u.id)"
    $uname = "$($u.name)"
    $priv = $PRIV.ContainsKey($uid)
    if (-not ($u.enabled -eq $true -and -not $priv)) { continue }
    if ($MFA[$uid] -eq $true) {
        Emit PASS $uid $uname global "Non-privileged user $uname has MFA."
    } else {
        Emit FAIL $uid $uname global "Non-privileged user $uname does not have MFA."
    }
}
