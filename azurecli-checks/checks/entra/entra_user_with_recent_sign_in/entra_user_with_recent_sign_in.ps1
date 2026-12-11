# entra_user_with_recent_sign_in  (tenant scope, Microsoft Graph)
# For every enabled user: PASS when signInActivity.lastSignInDateTime is within
# the last 90 days; FAIL when older or never recorded. When Graph refuses
# signInActivity (HTTP 403: tenant without Entra ID P1/P2 or missing
# AuditLog.Read.All) one tenant-level MANUAL finding is emitted, as in Prowler.
# Graph application permissions (pipeline service principal):
#   User.Read.All, AuditLog.Read.All (signInActivity; needs Entra ID P1/P2),
#   Domain.Read.All or Directory.Read.All (tenant domain in MANUAL message).
. (Join-Path $env:AZCC_LIB 'common.ps1')

# Get-TenantDomain: default domain of the tenant (falls back to the tenant id).
function Get-TenantDomain {
    $d = "$(Az-JsonSoft rest --method get --url ($GRAPH_URL + '/v1.0/domains?$select=id,isDefault') --query 'value[?isDefault].id | [0]')"
    if ($d) { $d } else { $TENANT_ID }
}

$STALE_THRESHOLD_DAYS = 90

# A Graph 403 (MANUAL in Prowler) is told apart from other failures (which must ERROR).
$q = @'
value[?accountEnabled == `true`].{id: id, name: displayName, last: signInActivity.lastSignInDateTime}
'@
try {
    $users = @(Graph-Rows '/v1.0/users?$select=id,displayName,accountEnabled,signInActivity' $q)
} catch {
    $err = $_.Exception.Message
    if ($err -cmatch 'Forbidden') {
        $domain = Get-TenantDomain
        $reason = if ($err -match '"code":"([^"]*)"') { $Matches[1] } else { '' }
        Emit MANUAL $TENANT_ID $domain global "Cannot evaluate sign-in activity for tenant ${domain}: Microsoft Graph did not return sign-in activity (HTTP 403 $reason). Verify that the tenant has Entra ID P1/P2 licensing and the scanning application has the AuditLog.Read.All permission."
        return
    }
    throw
}

$now = [datetimeoffset]::UtcNow
foreach ($u in $users) {
    if (-not $u.id) { continue }
    $uname = "$($u.name)"
    if ($null -eq $u.last -or "$($u.last)" -eq '') {
        Emit FAIL $u.id $uname global "User $uname has no recorded sign-in activity."
        continue
    }
    $ts = ConvertTo-AzccDate $u.last
    if ($null -eq $ts) {
        Emit FAIL $u.id $uname global "User $uname has an unparsable last sign-in date ($($u.last))."
        continue
    }
    # integer division truncating toward zero, as bash $(( ))
    $days = [long][math]::Truncate(($now - $ts).TotalSeconds / 86400)
    if ($days -gt $STALE_THRESHOLD_DAYS) {
        Emit FAIL $u.id $uname global "User $uname has not signed in for $days days."
    } else {
        Emit PASS $u.id $uname global "User $uname signed in $days days ago."
    }
}
