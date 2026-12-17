$target = "config\wazuh.json"
if (Test-Path $target) { Write-Host "config\wazuh.json existe deja, rien a faire."; exit }

$cfg = Get-Content "config\wazuh.example.json" -Raw | ConvertFrom-Json
$cfg.username = Read-Host "Utilisateur Wazuh Indexer"
$sec = Read-Host "Mot de passe" -AsSecureString
$cfg.password = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
$cfg | ConvertTo-Json | Set-Content $target -Encoding utf8
Write-Host "config\wazuh.json cree."
