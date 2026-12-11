# vm_ensure_using_approved_images
# PASS when storageProfile.imageReference.id is a custom managed image
# (/subscriptions/.../providers/Microsoft.Compute/images/<name>).
. (Join-Path $env:AZCC_LIB 'common.ps1')

$rows = @(Az-Json vm list --subscription $SUBSCRIPTION_ID `
    --query "[].{id: id, name: name, location: location, imageId: storageProfile.imageReference.id || ''}")

foreach ($r in $rows) {
    if (-not $r.id) { continue }
    $imageId = "$($r.imageId)"
    # -clike: the .sh glob match is case-sensitive.
    if ($imageId -clike '/subscriptions/*' -and $imageId -clike '*/providers/Microsoft.Compute/images/*') {
        $imageName = $imageId.Substring($imageId.LastIndexOf('/') + 1)
        Emit PASS $r.id $r.name $r.location "VM $($r.name) is using an approved machine image: $imageName."
    } else {
        Emit FAIL $r.id $r.name $r.location "VM $($r.name) is not using an approved machine image."
    }
}
