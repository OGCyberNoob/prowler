# iam_subscription_owners_between_2_and_3
# Distinct principals holding the Owner role (8e3af657-...) at or above the
# subscription (atScope(): direct + inherited from management groups / root).
# PASS when 2..3. MANUAL (as in Prowler) when the role assignments cannot be
# read completely.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$OWNER = '8e3af657-a8ff-443c-a75c-2fe8c4bcb635'
$MIN_OWNERS = 2
$MAX_OWNERS = 3
$subScope = "/subscriptions/$SUBSCRIPTION_ID"

$q = @'
value[?ends_with(properties.roleDefinitionId, '/{{OWNER}}')].{principal: properties.principalId, scope: properties.scope}
'@.Replace('{{OWNER}}', $OWNER)
try {
    $rows = @(Arm-Rows ($subScope + '/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()') $q)
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    Emit MANUAL $subScope $SUBSCRIPTION_ID global "Cannot evaluate the owner count of subscription ${SUBSCRIPTION_ID}: its role assignments could not be read completely. Verify that Microsoft.Authorization/roleAssignments/read (included in Reader) is granted to the scanning identity."
    return
}

$ALL = @{}
$DIRECT = @{}
foreach ($r in $rows) {
    if (-not $r.principal) { continue }
    $principal = "$($r.principal)".ToLowerInvariant()
    $ALL[$principal] = $true
    if ("$($r.scope)".ToLowerInvariant() -eq $subScope.ToLowerInvariant()) { $DIRECT[$principal] = $true }
}

$ownerCount = $ALL.Count
$directCount = $DIRECT.Count
$inheritedCount = @($ALL.Keys | Where-Object { -not $DIRECT.ContainsKey($_) }).Count
$breakdown = "$directCount direct, $inheritedCount inherited"

if ($ownerCount -ge $MIN_OWNERS -and $ownerCount -le $MAX_OWNERS) {
    Emit PASS $subScope $SUBSCRIPTION_ID global "Subscription has an owner count of $ownerCount ($breakdown), within the recommended $MIN_OWNERS to $MAX_OWNERS."
} else {
    Emit FAIL $subScope $SUBSCRIPTION_ID global "Subscription has an owner count of $ownerCount ($breakdown), outside the recommended $MIN_OWNERS to $MAX_OWNERS."
}
