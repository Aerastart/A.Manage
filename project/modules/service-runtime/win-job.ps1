param([Parameter(Mandatory=$true)][ValidateSet('launch','members')][string]$Mode,[Parameter(Mandatory=$true)][string]$Name,[string]$Payload)
$ErrorActionPreference='Stop'
if($Name -notmatch '^Local\\AManage-[0-9a-f]{32}$'){ throw 'Invalid managed Job name' }
Add-Type -Path (Join-Path $PSScriptRoot 'win-job.cs')
if($Mode -eq 'members') { [Console]::WriteLine([ManageOwnedJob]::Members($Name)); exit 0 }
try {
 $cfg=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Payload)) | ConvertFrom-Json
 if($cfg.nonce -notmatch '^[0-9a-f]{32}$'){throw 'Invalid launch handshake'}
 exit ([ManageOwnedJob]::Launch($Name,[string]$cfg.app,[string]$cfg.cmd,[string]$cfg.cwd,[string]$cfg.nonce))
} catch { [Console]::Error.WriteLine('Managed Job launch failed: '+$_.Exception.Message); exit 1 }
