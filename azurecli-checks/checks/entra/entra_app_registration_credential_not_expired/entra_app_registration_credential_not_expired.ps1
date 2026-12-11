# entra_app_registration_credential_not_expired  (tenant scope, Microsoft Graph)
# One finding per app registration credential (password secrets first, then
# certificates). FAIL when expired, expiring within 30 days, or no end date.
# Apps without credentials are skipped.
# Graph application permission (pipeline service principal): Application.Read.All
. (Join-Path $env:AZCC_LIB 'common.ps1')

$EXPIRY_WARNING_DAYS = 30
$q = @'
value[?length(passwordCredentials || `[]`) > `0` || length(keyCredentials || `[]`) > `0`].{
  id: id, name: displayName,
  passwords: passwordCredentials[].{name: displayName, end: endDateTime} || `[]`,
  certificates: keyCredentials[].{name: displayName, end: endDateTime} || `[]`
}
'@
$apps = @(Graph-Rows '/v1.0/applications?$select=id,displayName,passwordCredentials,keyCredentials&$top=999' $q)

$now = [datetimeoffset]::UtcNow
foreach ($app in $apps) {
    if (-not $app.id) { continue }
    $appName = "$($app.name)"
    $creds = @()
    foreach ($c in @($app.passwords)) { if ($null -ne $c) { $creds += [pscustomobject]@{ type = 'password'; name = $c.name; end = $c.end } } }
    foreach ($c in @($app.certificates)) { if ($null -ne $c) { $creds += [pscustomobject]@{ type = 'certificate'; name = $c.name; end = $c.end } } }
    foreach ($c in $creds) {
        $ctype = $c.type
        $cname = if ("$($c.name)") { "$($c.name)" } else { 'unnamed' }
        $rname = "$appName ($($ctype): $cname)"
        if ($null -eq $c.end -or "$($c.end)" -eq '') {
            Emit FAIL $app.id $rname global "App '$appName' has a $ctype credential with no expiration date."
            continue
        }
        $end = ConvertTo-AzccDate $c.end
        if ($null -eq $end) {
            Emit FAIL $app.id $rname global "App '$appName' has a $ctype credential with an unparsable expiration date ($($c.end))."
            continue
        }
        $secs = [long][math]::Floor(($end - $now).TotalSeconds)
        if ($secs -le 0) {
            $days = [long][math]::Floor(-$secs / 86400)
            Emit FAIL $app.id $rname global "App '$appName' has a $ctype credential that expired $days days ago."
        } else {
            $days = [long][math]::Floor($secs / 86400)
            if ($days -le $EXPIRY_WARNING_DAYS) {
                Emit FAIL $app.id $rname global "App '$appName' has a $ctype credential expiring in $days days (within the $EXPIRY_WARNING_DAYS-day rotation threshold); rotate it soon."
            } else {
                Emit PASS $app.id $rname global "App '$appName' has a $ctype credential valid for $days more days (beyond the $EXPIRY_WARNING_DAYS-day rotation threshold)."
            }
        }
    }
}
