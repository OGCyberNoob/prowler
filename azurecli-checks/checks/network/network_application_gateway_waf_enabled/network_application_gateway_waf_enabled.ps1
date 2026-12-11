# network_application_gateway_waf_enabled
# Every Application Gateway must have an enabled WAF policy associated
# (firewallPolicy -> ApplicationGatewayWebApplicationFirewallPolicies
# policySettings.state == Enabled).
#   PASS   policy associated and enabled
#   FAIL   policy disabled / legacy WAF configuration only / no policy
#   MANUAL policy state unknown (policy not found or unrecognised state)
# When WAF policies cannot be listed or read (other than 404), one MANUAL
# finding is reported for the subscription and the affected gateways get no
# finding of their own, as in Prowler. If the gateways themselves cannot be
# listed the check errors (Prowler: MANUAL for the subscription).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$WAF_API = 'api-version=2024-05-01'

$gateways = @(Az-Json network application-gateway list --subscription $SUBSCRIPTION_ID --query @'
[].{id: id, name: name, location: location, policyId: firewallPolicy.id,
    legacy: (webApplicationFirewallConfiguration.enabled == `true` && 'true') || 'false'}
'@)
if ($gateways.Count -eq 0) { return }

$policyState = @{}   # lower-cased policy id -> state ('-' = unknown)
$readFailed = @{}    # lower-cased policy id -> $true when the read failed (not 404)
$policiesUnlisted = $false

$needsPolicies = @($gateways | Where-Object { $_.policyId }).Count -gt 0

if ($needsPolicies) {
    # List the subscription's WAF policies once (paged, soft on error).
    $url = "$ARM_URL/subscriptions/$SUBSCRIPTION_ID/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies?$WAF_API"
    $query = @'
{azccNext: nextLink, azccRows: value[].[id, properties.policySettings.state || '-']}
'@
    while ($url) {
        $r = Invoke-Az rest --method get --url $url --query $query --only-show-errors -o json
        if ($r.Code -ne 0) {
            [Console]::Error.WriteLine("azcc: ${CHECK_ID}: WAF policies could not be listed: $($r.Err)")
            $policiesUnlisted = $true
            break
        }
        $page = ConvertFrom-AzJson $r.Out
        $url = ''
        $next = "$($page.azccNext)"
        if ($next -and $next -ne '-') { $url = $next }
        foreach ($p in @($page.azccRows)) {
            $p = @($p)
            if (-not $p[0]) { continue }
            $policyState["$($p[0])".ToLowerInvariant()] = "$($p[1])"
        }
    }
}

# Get-PolicyEnabled POLICY_ID -> 'true' / 'false' / 'unknown'
function Get-PolicyEnabled([string]$PolicyId) {
    $key = $PolicyId.ToLowerInvariant()
    if (-not $policyState.ContainsKey($key)) {
        # Not listed: read it by id, only if it is a WAF policy id in this subscription.
        $re = '^/subscriptions/([^/]+)/resourcegroups/[^/]+/providers/microsoft\.network/applicationgatewaywebapplicationfirewallpolicies/[^/]+$'
        if ($key -cmatch $re -and $Matches[1] -ceq $SUBSCRIPTION_ID.ToLowerInvariant()) {
            $r = Invoke-Az rest --method get --url "$ARM_URL$($PolicyId)?$($WAF_API)" --only-show-errors -o json `
                --query "properties.policySettings.state || '-'"
            if ($r.Code -eq 0) {
                $state = "$(ConvertFrom-AzJson $r.Out)"
                $policyState[$key] = if ($state) { $state } else { '-' }
            } else {
                if ($r.Err -cnotlike '*NotFound*') { $readFailed[$key] = $true }
                $policyState[$key] = '-'
            }
        } else {
            $policyState[$key] = '-'
        }
    }
    switch ($policyState[$key].ToLowerInvariant()) {
        'enabled' { 'true' }
        'disabled' { 'false' }
        default { 'unknown' }
    }
}

# First pass: resolve every gateway's policy state and find the gateways
# covered by the subscription MANUAL.
$gwPolicy = @{}   # gateway index -> 'true' / 'false' / 'unknown' / 'skip'
$skipped = $false
for ($i = 0; $i -lt $gateways.Count; $i++) {
    $g = $gateways[$i]
    if (-not $g.id -or -not $g.policyId) { continue }
    $s = Get-PolicyEnabled "$($g.policyId)"
    if ($s -eq 'unknown' -and ($policiesUnlisted -or $readFailed.ContainsKey("$($g.policyId)".ToLowerInvariant()))) {
        $gwPolicy[$i] = 'skip'
        $skipped = $true
    } else {
        $gwPolicy[$i] = $s
    }
}

if ($skipped) {
    Emit MANUAL "/subscriptions/$SUBSCRIPTION_ID" $SUBSCRIPTION_ID 'global' `
        'Cannot evaluate the WAF policy association of the Application Gateways in the subscription: the WAF policies associated with them could not be listed or read completely. Verify that Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/read (included in Reader) is granted to the scanning identity.'
}

for ($i = 0; $i -lt $gateways.Count; $i++) {
    $g = $gateways[$i]
    if (-not $g.id) { continue }
    $prefix = "Application Gateway $($g.name)"
    if ($g.policyId) {
        switch ($gwPolicy[$i]) {
            'skip' { break }
            'true' { Emit PASS $g.id $g.name $g.location "$prefix has an enabled WAF policy associated." }
            'false' { Emit FAIL $g.id $g.name $g.location "$prefix has a WAF policy associated, but the policy is disabled." }
            default { Emit MANUAL $g.id $g.name $g.location "$prefix has a WAF policy associated, but the state of that policy could not be determined." }
        }
    } elseif ($g.legacy -eq 'true') {
        Emit FAIL $g.id $g.name $g.location "$prefix uses the legacy WAF configuration instead of a WAF policy."
    } else {
        Emit FAIL $g.id $g.name $g.location "$prefix has no gateway-level WAF policy associated."
    }
}
