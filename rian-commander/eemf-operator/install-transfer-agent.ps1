<#
Dedicated, non-admin registered-device source or destination profile. Default is status only.
Installation requires a reviewed HTTPS endpoint, exact root, and a separately
provisioned device token file. No secret value is accepted as a command argument.
Does not change the existing RIAN V2 mail task or legacy Commander permissions.
#>
param(
  [switch]$Install,
  [switch]$Uninstall,
  [ValidateSet('source','destination')][string]$Role,
  [string]$ExpectedDevice,
  [string]$RelayUrl,
  [string]$SourceRoot,
  [string]$InboxRoot,
  [ValidateSet(8,64)][int]$MaxFileMiB=8,
  [string]$TokenFile
)
$ErrorActionPreference='Stop'
$base=Join-Path $env:LOCALAPPDATA 'RIAN-Commander-Transfer'
$who="$env:USERDOMAIN\$env:USERNAME"
$device=$env:COMPUTERNAME.ToUpperInvariant()
function Task-Name([string]$role){ if($role -eq 'source'){ 'RIAN Transfer Source' }else{ 'RIAN Transfer Destination' } }
function Show-Status {
  $roles=@('source','destination')
  $rows=@(foreach($r in $roles){
    $name=Task-Name $r
    $task=Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    [pscustomobject]@{device=$device;role=$r;task=if($task){$task.State.ToString()}else{'NOT_REGISTERED'};
      profile=(Test-Path -LiteralPath (Join-Path (Join-Path $base $r) 'agent.json'))}
  })
  $rows | ConvertTo-Json
}
if(-not $Install -and -not $Uninstall){ Show-Status; return }
if($Install -and $Uninstall){ throw 'Choose only one action' }
if(-not $Role){ throw 'Role is required' }
if(-not $ExpectedDevice -or $ExpectedDevice -notmatch '^[A-Za-z0-9_.-]{1,120}
$taskName=Task-Name $Role
if($Uninstall){
  if(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
  }
  Write-Output 'Transfer task removed. Revoke its device token on the staging service before treating access as removed.'
  Show-Status; return
}

$uri=$null
if(-not [Uri]::TryCreate($RelayUrl,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -ne 'https' -or
    -not $uri.Host -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or $uri.AbsolutePath -ne '/'){
  throw 'RelayUrl must be the reviewed HTTPS origin only'
}
$rootInput=if($Role -eq 'source'){$SourceRoot}else{$InboxRoot}
if(-not $rootInput -or -not [IO.Path]::IsPathRooted($rootInput) -or
    -not (Test-Path -LiteralPath $rootInput -PathType Container)){
  throw 'The approved source root or inbox must exist as an absolute directory'
}
$root=(Resolve-Path -LiteralPath $rootInput).Path
if((Get-Item -LiteralPath $root).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)){
  throw 'The approved root cannot be a junction or symlink'
}
if(-not $TokenFile -or -not [IO.Path]::IsPathRooted($TokenFile) -or
    -not (Test-Path -LiteralPath $TokenFile -PathType Leaf)){
  throw 'A separately provisioned absolute token file is required'
}
$token=(Get-Content -LiteralPath $TokenFile -Raw).Trim()
if($token -cnotmatch '^[A-Za-z0-9_-]{40,256}$'){ throw 'Device token has an invalid format' }
$pythonw=(Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if(-not $pythonw){ throw 'pythonw.exe was not found' }
$profile=Join-Path $base $Role
$state=Join-Path $profile 'state'
if(Test-Path -LiteralPath $profile){ throw 'An existing transfer profile requires review before replacement' }
New-Item -ItemType Directory -Force -Path $profile | Out-Null
& icacls.exe $profile /inheritance:r /grant:r "${who}:(OI)(CI)F" | Out-Null
if($LASTEXITCODE -ne 0){ throw 'Could not restrict profile ACL' }
New-Item -ItemType Directory -Path $state | Out-Null
$agent=Join-Path $profile 'tenant-artifact-agent.py'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'tenant-artifact-agent.py') -Destination $agent -Force
$tokenTarget=Join-Path $profile 'device.token'
Set-Content -LiteralPath $tokenTarget -Value $token -NoNewline -Encoding ascii
$config=Join-Path $profile 'agent.json'
@{device_id=$device;role=$Role;relay_url=$RelayUrl.TrimEnd('/');root=$root;state_dir=$state;
  token_file=$tokenTarget;poll_seconds=10;max_file_bytes=($MaxFileMiB*1MB)} | ConvertTo-Json -Compress | Set-Content -LiteralPath $config -Encoding utf8
Remove-Variable token
& icacls.exe $profile /inheritance:r /grant:r "${who}:(OI)(CI)F" /T | Out-Null
if($LASTEXITCODE -ne 0){ throw 'Could not restrict profile ACL' }
$argsLine='"'+$agent+'" serve --config "'+$config+'"'
$action=New-ScheduledTaskAction -Execute $pythonw -Argument $argsLine -WorkingDirectory $profile
$trigger=New-ScheduledTaskTrigger -AtLogOn -User $who
$settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
$principal=New-ScheduledTaskPrincipal -UserId $who -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
Write-Output 'Dedicated transfer agent started for the approved device role.'
Show-Status
 -or
    $device -ne $ExpectedDevice.ToUpperInvariant()){
  throw 'Explicit expected registered device must match this host'
}
$taskName=Task-Name $Role
if($Uninstall){
  if(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
  }
  Write-Output 'Transfer task removed. Revoke its device token on the staging service before treating access as removed.'
  Show-Status; return
}

$uri=$null
if(-not [Uri]::TryCreate($RelayUrl,[UriKind]::Absolute,[ref]$uri) -or $uri.Scheme -ne 'https' -or
    -not $uri.Host -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or $uri.AbsolutePath -ne '/'){
  throw 'RelayUrl must be the reviewed HTTPS origin only'
}
$rootInput=if($Role -eq 'source'){$SourceRoot}else{$InboxRoot}
if(-not $rootInput -or -not [IO.Path]::IsPathRooted($rootInput) -or
    -not (Test-Path -LiteralPath $rootInput -PathType Container)){
  throw 'The approved source root or inbox must exist as an absolute directory'
}
$root=(Resolve-Path -LiteralPath $rootInput).Path
if((Get-Item -LiteralPath $root).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)){
  throw 'The approved root cannot be a junction or symlink'
}
if(-not $TokenFile -or -not [IO.Path]::IsPathRooted($TokenFile) -or
    -not (Test-Path -LiteralPath $TokenFile -PathType Leaf)){
  throw 'A separately provisioned absolute token file is required'
}
$token=(Get-Content -LiteralPath $TokenFile -Raw).Trim()
if($token -cnotmatch '^[A-Za-z0-9_-]{40,256}$'){ throw 'Device token has an invalid format' }
$pythonw=(Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if(-not $pythonw){ throw 'pythonw.exe was not found' }
$profile=Join-Path $base $Role
$state=Join-Path $profile 'state'
if(Test-Path -LiteralPath $profile){ throw 'An existing transfer profile requires review before replacement' }
New-Item -ItemType Directory -Force -Path $profile | Out-Null
& icacls.exe $profile /inheritance:r /grant:r "${who}:(OI)(CI)F" | Out-Null
if($LASTEXITCODE -ne 0){ throw 'Could not restrict profile ACL' }
New-Item -ItemType Directory -Path $state | Out-Null
$agent=Join-Path $profile 'tenant-artifact-agent.py'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'tenant-artifact-agent.py') -Destination $agent -Force
$tokenTarget=Join-Path $profile 'device.token'
Set-Content -LiteralPath $tokenTarget -Value $token -NoNewline -Encoding ascii
$config=Join-Path $profile 'agent.json'
@{device_id=$device;role=$Role;relay_url=$RelayUrl.TrimEnd('/');root=$root;state_dir=$state;
  token_file=$tokenTarget;poll_seconds=10} | ConvertTo-Json -Compress | Set-Content -LiteralPath $config -Encoding utf8
Remove-Variable token
& icacls.exe $profile /inheritance:r /grant:r "${who}:(OI)(CI)F" /T | Out-Null
if($LASTEXITCODE -ne 0){ throw 'Could not restrict profile ACL' }
$argsLine='"'+$agent+'" serve --config "'+$config+'"'
$action=New-ScheduledTaskAction -Execute $pythonw -Argument $argsLine -WorkingDirectory $profile
$trigger=New-ScheduledTaskTrigger -AtLogOn -User $who
$settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
$principal=New-ScheduledTaskPrincipal -UserId $who -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName $taskName
Write-Output 'Dedicated transfer agent started for the approved device role.'
Show-Status
