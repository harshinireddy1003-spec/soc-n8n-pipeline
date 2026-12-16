@echo off
rem Double-click to type the n8n webhook token into the SecurityOnion VM's rule-install prompt.
rem send-token-to-SO-vm.ps1 next to this file does the work. It never prints the token and sends
rem nothing unless the VM shows "n8n X-SO-Token (input hidden):". -ExecutionPolicy Bypass applies
rem to this one run only; it changes no Windows setting.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0send-token-to-SO-vm.ps1"
echo.
pause
