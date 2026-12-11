# network_rdp_internet_access_restricted
# FAIL when a Network Security Group has a custom security rule that is
#   direction == Inbound, access == Allow,
#   protocol in (TCP, Tcp, *),
#   sourceAddressPrefix in (Internet, *, 0.0.0.0/0),
#   destination port 3389 within destinationPortRange / destinationPortRanges
# Matching is exact and case-sensitive, as in Prowler
# (network_service.security_rule_exposes_port). Default rules and
# sourceAddressPrefixes (plural) are not evaluated, as in Prowler.
. (Join-Path $env:AZCC_LIB 'common.ps1')

$PORT = '3389'         # empty: any port (UDP check)
$PROTOCOLS = 'TCP', 'Tcp', '*'

# Test-SpecIncludesPort SPEC PORT: Azure port spec "*", "N" or "N-M" includes PORT.
function Test-SpecIncludesPort([string]$Spec, [long]$Port) {
    $s = $Spec.Trim()
    if (-not $s) { return $false }
    if ($s -eq '*') { return $true }
    if ($s.Contains('-')) {
        $i = $s.IndexOf('-')
        $start = $s.Substring(0, $i) -replace '\s', ''
        $end = $s.Substring($i + 1) -replace '\s', ''
        if ($start -notmatch '^\+?[0-9]+\z' -or $end -notmatch '^\+?[0-9]+\z') { return $false }
        return ([decimal]$start.TrimStart('+') -le $Port -and $Port -le [decimal]$end.TrimStart('+'))
    }
    if ($s -notmatch '^\+?[0-9]+\z') { return $false }
    [decimal]$s.TrimStart('+') -eq $Port
}

# Test-RuleIsOpen RULE: matching is exact and case-sensitive (-ceq / -cin).
function Test-RuleIsOpen($Rule) {
    if (-not ($Rule.access -ceq 'Allow' -and $Rule.direction -ceq 'Inbound')) { return $false }
    if (-not ("$($Rule.protocol)" -cin $PROTOCOLS)) { return $false }
    if (-not ("$($Rule.source)" -cin 'Internet', '*', '0.0.0.0/0')) { return $false }
    if (-not $PORT) { return $true }
    if ($Rule.range -and (Test-SpecIncludesPort "$($Rule.range)" $PORT)) { return $true }
    # destinationPortRanges is joined with ',' and split again, as in the bash check.
    $ranges = @($Rule.ranges | Where-Object { $null -ne $_ }) -join ','
    if ($ranges) {
        foreach ($spec in ($ranges -split ',')) {
            if (Test-SpecIncludesPort $spec $PORT) { return $true }
        }
    }
    $false
}

$nsgs = @(Az-Json network nsg list --subscription $SUBSCRIPTION_ID --query @'
[].{id: id, name: name, location: location,
    rules: (securityRules || `[]`)[].{
      range: destinationPortRange, ranges: destinationPortRanges,
      protocol: protocol, source: sourceAddressPrefix, access: access, direction: direction}}
'@)

foreach ($n in $nsgs) {
    if (-not $n.id) { continue }
    $open = $false
    foreach ($rule in @($n.rules)) {
        if ($null -eq $rule) { continue }
        if (Test-RuleIsOpen $rule) { $open = $true; break }
    }
    if ($open) {
        Emit FAIL $n.id $n.name $n.location "Security Group $($n.name) has RDP internet access allowed."
    } else {
        Emit PASS $n.id $n.name $n.location "Security Group $($n.name) has RDP internet access restricted."
    }
}
