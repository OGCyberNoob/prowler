# entra_user_with_vm_access_has_mfa  (SUBSCRIPTION scope: ARM + Microsoft Graph)
# Users (principalType 'User') holding, at or above the subscription scope
# (atScope(), same as Prowler), one of: Owner, Contributor, Virtual Machine
# Contributor, Virtual Machine Administrator Login, Virtual Machine User Login,
# Virtual Machine Local User Login, Windows Admin Center Administrator Login.
# One finding per user per subscription: PASS when the user is MFA capable
# (userRegistrationDetails.isMfaCapable). Principals that are not users of the
# tenant (deleted, foreign) are skipped, like Prowler.
# Deviation from Prowler: when Graph refuses the registration details (HTTP
# 403: tenant without Entra ID P1/P2 or missing permission) Prowler silently
# reports FAIL; here the user gets a MANUAL finding.
# Permissions: Azure RBAC Reader (roleAssignments/read) on the subscription;
# Graph application permissions: User.Read.All, AuditLog.Read.All.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$VM_ROLE_IDS = @(
    '8e3af657-a8ff-443c-a75c-2fe8c4bcb635' # Owner
    'b24988ac-6180-42a0-ab88-20f7382dd24c' # Contributor
    '9980e02c-c2be-4d73-94e8-173b1dc7cf3c' # Virtual Machine Contributor
    '1c0163c0-47e6-4577-8991-ea5c82e286e4' # Virtual Machine Administrator Login
    'fb879df8-f326-4884-b1cf-06f3ad86be52' # Virtual Machine User Login
    '602da2ba-a5c2-41da-b01d-5360126ab525' # Virtual Machine Local User Login
    'a6333a3e-0164-44c3-b281-7a577aff287f' # Windows Admin Center Administrator Login
)
$roleFilter = ($VM_ROLE_IDS | ForEach-Object { "ends_with(properties.roleDefinitionId, '/$_')" }) -join ' || '

$q = @'
value[?properties.principalType == 'User' && ({{ROLE_FILTER}})].properties.principalId
'@.Replace('{{ROLE_FILTER}}', $roleFilter)
$assigned = @(Arm-Rows ('/subscriptions/' + $SUBSCRIPTION_ID + '/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()') $q)
$principals = @($assigned | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Sort-Object -Unique)

foreach ($principal in $principals) {
    # User lookup: 404 -> not a user of this tenant -> skipped.
    $u = Az-Try rest --method get --url ($GRAPH_URL + '/v1.0/users/' + $principal + '?$select=id,displayName') `
        --query '{id: id, name: displayName}'
    if (-not $u.Ok) {
        if ($u.Error -cmatch 'Not Found|Request_ResourceNotFound') { continue }
        throw $u.Error
    }
    $uid = $u.Data[0].id
    $uname = "$($u.Data[0].name)"

    $reg = Az-Try rest --method get `
        --url ($GRAPH_URL + '/v1.0/reports/authenticationMethods/userRegistrationDetails/' + $principal) `
        --query 'isMfaCapable'
    if (-not $reg.Ok) {
        if ($reg.Error -cmatch 'Not Found|ResourceNotFound') {
            $cap = $false
        } elseif ($reg.Error -cmatch 'Forbidden') {
            $reason = if ($reg.Error -match '"code":"([^"]*)"') { $Matches[1] } else { '' }
            Emit MANUAL $uid $uname global "User $uname can access VMs in this subscription, but Microsoft Graph did not return its authentication method registration details (HTTP 403 $reason). Verify Entra ID P1/P2 licensing and the AuditLog.Read.All permission, or review the user's MFA manually."
            continue
        } else {
            throw $reg.Error
        }
    } else {
        $cap = ($reg.Data.Count -gt 0 -and $reg.Data[0] -eq $true)
    }

    if ($cap) {
        Emit PASS $uid $uname global "User $uname can access VMs in this subscription but it has MFA."
    } else {
        Emit FAIL $uid $uname global "User $uname without MFA can access VMs in this subscription."
    }
}
