# Types the n8n webhook token from ..\secrets\webhook_token.txt into the SecurityOnion VM's
# rule-install prompt "n8n X-SO-Token (input hidden):". The SO console has no paste, so
# VirtualBox types it. Run it yourself, or double-click send-token-to-SO-vm.cmd next to it.
# It never prints the token, and it sends nothing unless that prompt is alone on the console,
# so the token cannot land at a shell prompt (and in shell history) or at the sudo prompt.
# -CheckOnly reports whether the prompt is showing and sends nothing.
param([switch]$CheckOnly)

Add-Type -AssemblyName System.Drawing
$vbm = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$vm = 'SecurityOnion'
$tokenFile = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\secrets\webhook_token.txt'))

if (-not (Test-Path -LiteralPath $tokenFile)) { Write-Host "Token file not found: $tokenFile"; exit 1 }
$token = [System.IO.File]::ReadAllText($tokenFile)
$tokenOk = $token -match '^[A-Za-z0-9._~-]{16,128}\z'
Remove-Variable token
if (-not $tokenOk) {
  Write-Host 'The token file must hold one token (16-128 letters, digits or ._~-) and no line break. Nothing was sent.'
  exit 1
}

# The install command clears the screen first, so only the prompt line should be on screen.
$png = Join-Path ([System.IO.Path]::GetTempPath()) ('so-console-check-{0}.png' -f [guid]::NewGuid())
& $vbm controlvm $vm screenshotpng $png 2>&1 | Out-Null
if (-not (Test-Path -LiteralPath $png)) { Write-Host "Could not read the $vm console. Is the VM running?"; exit 1 }
$bmp = [System.Drawing.Bitmap]::FromFile($png)
try {
  # Right-most lit pixel in each of the first 12 text rows (8x16 font); -1 for an empty row.
  $rightEdges = foreach ($row in 0..11) {
    $right = -1
    for ($y = $row * 16 + 1; $y -lt [Math]::Min($row * 16 + 16, $bmp.Height); $y++) {
      for ($x = $bmp.Width - 1; $x -gt $right; $x--) {
        if ($bmp.GetPixel($x, $y).R -gt 100) { $right = $x; break }
      }
    }
    $right
  }
} finally {
  $bmp.Dispose()
  Remove-Item -LiteralPath $png -ErrorAction SilentlyContinue
}

# "n8n X-SO-Token (input hidden): " ends near x=236 (about 255 with the cursor showing). A sudo
# prompt alone on a cleared screen ends near x=204 (223 with the cursor), a shell prompt near x=140.
$otherRows = @($rightEdges[1..11] | Where-Object { $_ -ge 0 }).Count
$promptShown = ($rightEdges[0] -ge 230) -and ($rightEdges[0] -le 262) -and ($otherRows -eq 0)
if (-not $promptShown) {
  Write-Host 'The SecurityOnion console is not showing "n8n X-SO-Token (input hidden):" on its own. Nothing was sent.'
  exit 1
}
if ($CheckOnly) { Write-Host 'Ready: the token prompt is showing. Nothing was sent (-CheckOnly).'; exit 0 }

& $vbm controlvm $vm keyboardputscancode 1d 16 96 9d   # Ctrl+U: clear anything already typed at the prompt
& $vbm controlvm $vm keyboardputfile $tokenFile
$typed = $LASTEXITCODE -eq 0
& $vbm controlvm $vm keyboardputscancode 1c 9c         # Enter
if (-not $typed) { Write-Host 'VirtualBox could not type the token. Check the VM window before retrying.'; exit 1 }
Write-Host 'Token sent. The installer in the SecurityOnion window should now print "Installed ...".'
