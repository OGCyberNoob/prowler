# app_function_identity_without_admin_privileges
# Function apps (kind functionapp*) with a managed identity: FAIL when the
# identity's principal holds Owner, Contributor, Role Based Access Control
# Administrator or User Access Administrator in a role assignment at the
# subscription scope (atScope(), same as Prowler). Functions without an
# identity are skipped. Two calls: sites list + role assignment list.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$functions = @(Arm-Rows "/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Web/sites?api-version=2023-12-01" @'
value[?starts_with(kind || '', 'functionapp') && identity.type != null && identity.type != 'None'].{id: id, name: name, location: location, principal: identity.principalId}
'@)
if ($functions.Count -eq 0) { return }

# principalId and role definition id, for the four admin roles only.
$assignments = @(Arm-Rows ("/subscriptions/$SUBSCRIPTION_ID" + '/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()') @'
value[?ends_with(properties.roleDefinitionId, 'b24988ac-6180-42a0-ab88-20f7382dd24c') || ends_with(properties.roleDefinitionId, '8e3af657-a8ff-443c-a75c-2fe8c4bcb635') || ends_with(properties.roleDefinitionId, 'f58310d9-a9f6-439a-9e8d-f62e7b41a168') || ends_with(properties.roleDefinitionId, '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9')].{principal: properties.principalId, roleDef: properties.roleDefinitionId}
'@)

function Get-RoleName([string]$RoleDefinitionId) {
    switch -CaseSensitive (($RoleDefinitionId -split '/')[-1]) {
        'b24988ac-6180-42a0-ab88-20f7382dd24c' { 'Contributor' }
        '8e3af657-a8ff-443c-a75c-2fe8c4bcb635' { 'Owner' }
        'f58310d9-a9f6-439a-9e8d-f62e7b41a168' { 'Role Based Access Control Administrator' }
        '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9' { 'User Access Administrator' }
        default { '' }
    }
}

foreach ($f in $functions) {
    if (-not $f.id) { continue }
    $principal = "$($f.principal)"
    $roles = @(foreach ($as in $assignments) {
            if (-not $as.principal) { continue }
            # -eq compares case-insensitively, like ${agent,,} == ${principal,,}.
            if ($principal -and "$($as.principal)" -eq $principal) { Get-RoleName $as.roleDef }
        })
    if ($roles.Count -eq 0) {
        Emit PASS $f.id $f.name $f.location "Function $($f.name) has a managed identity enabled but without admin privileges."
    } elseif ($roles.Count -eq 1) {
        Emit FAIL $f.id $f.name $f.location "Function $($f.name) has a managed identity enabled and it is configure with admin privileges using role $($roles[0])."
    } else {
        Emit FAIL $f.id $f.name $f.location "Function $($f.name) has a managed identity enabled and it is configure with admin privileges using roles: $($roles -join ', ')."
    }
}
