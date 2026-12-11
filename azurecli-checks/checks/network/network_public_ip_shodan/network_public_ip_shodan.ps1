# network_public_ip_shodan
# Looks every public IP address up in Shodan. Like Prowler, the check produces
# no findings when no Shodan API key is configured (config key
# shodan_api_key / env AZCC_CFG_SHODAN_API_KEY, null by default).
#   FAIL  the IP is listed in Shodan (open ports, ISP, country)
#   PASS  Shodan has no information for the IP
# Other Shodan errors are logged to stderr and produce no finding (as Prowler).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$key = Cfg 'shodan_api_key'
if (-not $key -or $key -ceq 'null' -or $key -ceq 'None') {
    [Console]::Error.WriteLine("azcc: ${CHECK_ID}: no Shodan API key configured (shodan_api_key); skipping.")
    return
}

$ips = @(Az-Json network public-ip list --subscription $SUBSCRIPTION_ID `
        --query '[?ipAddress].{id: id, name: name, location: location, ip: ipAddress}')

# Shodan host API base (overridable for testing / proxies).
$SHODAN_API = if ($env:AZCC_SHODAN_API) { $env:AZCC_SHODAN_API } else { 'https://api.shodan.io' }

# ConvertTo-PyStr VALUE: the text Python's str() gives for a parsed JSON value
# (the bash check formats the Shodan fields with Python "%s"); ConvertTo-PyRepr
# gives repr(), used for the items of a list.
function ConvertTo-PyRepr($v) {
    if ($null -eq $v) { return 'None' }
    if ($v -is [bool]) { return $(if ($v) { 'True' } else { 'False' }) }
    if ($v -is [string]) { return "'" + $v.Replace('\', '\\').Replace("'", "\'") + "'" }
    if ($v -is [datetime]) { return "'" + $v.ToString('o') + "'" }
    if ($v -is [array] -or $v -is [System.Collections.IList]) {
        return '[' + (@($v | ForEach-Object { ConvertTo-PyRepr $_ }) -join ', ') + ']'
    }
    [string]$v
}
function ConvertTo-PyStr($v) {
    if ($null -eq $v) { return 'None' }
    if ($v -is [string]) { return $v }
    ConvertTo-PyRepr $v
}

foreach ($p in $ips) {
    if (-not $p.id) { continue }
    $ip = "$($p.ip)"
    try {
        # In-process request: the key never appears on a command line (not visible in `ps`).
        $resp = Invoke-WebRequest -Uri "$SHODAN_API/shodan/host/$($ip)?key=$key" -TimeoutSec 30 `
            -SkipHttpErrorCheck -UseBasicParsing
    } catch {
        [Console]::Error.WriteLine("azcc: ${CHECK_ID}: Shodan API error for ${ip}: $($_.Exception.Message)")
        continue
    }
    $code = [int]$resp.StatusCode
    $body = if ($resp.Content -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($resp.Content) } else { "$($resp.Content)" }
    try {
        $d = ConvertFrom-Json -InputObject $body -Depth 100 -NoEnumerate -ErrorAction Stop
    } catch {
        $d = $null
    }
    if ($null -eq $d -or $d -isnot [System.Management.Automation.PSCustomObject]) {
        $snippet = $body.Substring(0, [math]::Min(200, $body.Length)).Replace("`n", ' ')
        [Console]::Error.WriteLine("azcc: ${CHECK_ID}: Shodan API error for ${ip}: $snippet")
        continue
    }
    if ($code -eq 200) {
        $ports = ConvertTo-PyStr $d.ports
        $isp = ConvertTo-PyStr $d.isp
        $country = ConvertTo-PyStr $d.country_name
        Emit FAIL $p.id $p.name $p.location `
            "Public IP $ip listed in Shodan with open ports $ports and ISP $isp in $country. More info at https://www.shodan.io/host/$ip."
    } elseif ("$($d.error)" -clike '*No information available for that IP*') {
        Emit PASS $p.id $p.name $p.location "Public IP $ip is not listed in Shodan."
    } else {
        $err = if ($d.PSObject.Properties['error']) { ConvertTo-PyStr $d.error } else { $body }
        $err = $err.Substring(0, [math]::Min(200, $err.Length))
        [Console]::Error.WriteLine("azcc: ${CHECK_ID}: Shodan API error for ${ip}: $err")
    }
}
