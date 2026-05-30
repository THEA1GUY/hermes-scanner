# Check Docker WSL and disk info
Write-Host "=== Docker WSL Distros ==="
wsl --list --verbose

Write-Host "`n=== Docker Desktop package data ==="
$dockerPkg = Get-ChildItem "$env:LOCALAPPDATA\Packages\*Docker*" -ErrorAction SilentlyContinue
if ($dockerPkg) {
    $dockerPkg | ForEach-Object {
        $size = (Get-ChildItem $_.FullName -Recurse -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
        Write-Host "$($_.Name): $([math]::Round($size/1GB,2)) GB"
    }
}

Write-Host "`n=== Docker WSL vhdx files ==="
$vhdxFiles = Get-ChildItem "$env:LOCALAPPDATA\Docker" -Recurse -Include "*.vhdx","*.vhdx*" -ErrorAction SilentlyContinue
if ($vhdxFiles) {
    $vhdxFiles | ForEach-Object {
        Write-Host "$($_.FullName): $([math]::Round($_.Length/1GB,2)) GB"
    }
} else {
    Write-Host "No Docker vhdx files found at AppData\Local\Docker"
}

Write-Host "`n=== Checking docker WSL disk usage ==="
wsl -d docker-desktop -- df -h / 2>$null
