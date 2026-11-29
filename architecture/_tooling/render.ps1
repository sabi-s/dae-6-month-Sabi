# Render the architecture diagram SVGs to PNG with headless Microsoft Edge.
# Usage (from this _tooling folder):  .\render.ps1 -Dir ..
#   -Dir is the folder that holds the .svg files and will receive the .png files
#   (use ".." to target the architecture/ folder this script lives under).
param([string]$Dir = "..")

$edge = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
if (-not (Test-Path $edge)) { $edge = "C:\Program Files\Microsoft\Edge\Application\msedge.exe" }

# Canvas sizes must match the SVG(width, height) in the Python generators.
$sizes = @{
    '01_HVMC_Hybrid_IAM_Architecture'      = '2000,1215'
    '02_HVMC_OnPrem_Architecture'          = '2000,1210'
    '03_HVMC_Cloud_Architecture'           = '2080,1075'
    '04_HVMC_JML_Workflow_Hybrid'          = '2200,1290'
    '05_HVMC_Kerberos_vs_Entra_SignIn'     = '2000,1085'
    '06_HVMC_Monitoring_Incident_Response' = '2120,1180'
}

foreach ($n in $sizes.Keys) {
    $svg = Join-Path $Dir "$n.svg"
    if (-not (Test-Path $svg)) { "skip (no svg): $n"; continue }
    $png  = Join-Path $Dir "$n.png"
    $html = Join-Path $Dir "$n.html"
    "<html><body style='margin:0'><img src='$n.svg'></body></html>" | Out-File -Encoding utf8 $html
    $uri  = ([System.Uri]$html).AbsoluteUri
    $prof = Join-Path $env:TEMP "edge-headless-diag"
    & $edge --headless=new --disable-gpu --hide-scrollbars --user-data-dir="$prof" --force-device-scale-factor=1.5 `
        --window-size=$($sizes[$n]) --screenshot="$png" $uri 2>$null | Out-Null
    Start-Sleep -Milliseconds 400
    Remove-Item $html
    if (Test-Path $png) { "{0}: {1} KB" -f $n, [math]::Round((Get-Item $png).Length / 1KB) } else { "FAILED: $n" }
}
