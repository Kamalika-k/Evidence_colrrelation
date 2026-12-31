$ErrorActionPreference="Stop"
$trial=Join-Path $PSScriptRoot ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $trial | Out-Null
if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($trial)).DriveFormat -ne 'NTFS') {throw "NTFS required"}
$start=Get-Date
$files=foreach ($i in 1..4) {
    $dir=New-Item -ItemType Directory -Path (Join-Path $trial "$i")
    $path=Join-Path $dir.FullName 'review.ps1'
    $token=[guid]::NewGuid().ToString()
    Set-Content -LiteralPath $path -Value "Write-Output '$token'" -Encoding ASCII
    $info=Get-Item -LiteralPath $path
    $id=(& fsutil.exe file queryfileid $path) -join ''
    if ($LASTEXITCODE -or $id -notmatch '0x[0-9a-f]+') {throw 'No NTFS file reference'}
    [pscustomobject]@{SourceHost=$env:COMPUTERNAME;FileName=$info.Name;ParentPath=$dir.FullName;Created0x10=$info.CreationTimeUtc.ToString('o');FileReference=$Matches[0];SHA256=(Get-FileHash -LiteralPath $path).Hash}
}
$files | Export-Csv -Path (Join-Path $trial 'ntfs.csv') -NoTypeInformation
$launch=foreach ($row in ($files | Select-Object -First 3)) {
    $path=Join-Path $row.ParentPath $row.FileName
    $out=Join-Path $row.ParentPath 'stdout.txt'
    $proc=Start-Process -FilePath powershell.exe -ArgumentList ('-NoProfile -NonInteractive -File "'+$path+'"') -PassThru -WindowStyle Hidden -RedirectStandardOutput $out -Wait
    $result=Get-Content -LiteralPath $out
    if ($proc.ExitCode -or !$result -or !(Get-Content -LiteralPath $path).Contains($result)) {throw 'Launch verification failed'}
    [pscustomobject]@{PID=$proc.Id;FileReference=$row.FileReference;Output=$result}
}
$launch | Export-Csv -Path (Join-Path $trial 'launch.csv') -NoTypeInformation
$records=Get-WinEvent -FilterHashtable @{LogName='Windows PowerShell';Id=400;StartTime=$start} | Where-Object {$_.Message.Contains($trial) -and $_.ProcessId -in $launch.PID}
if ($records.Count -ne $launch.Count) {throw 'Incomplete trace'}
$query='*[System['+(($records | ForEach-Object {"EventRecordID=$($_.RecordId)"}) -join ' or ')+']]'
& wevtutil.exe epl 'Windows PowerShell' (Join-Path $trial 'launch.evtx') "/q:$query"
if ($LASTEXITCODE) {throw 'Unable to export scoped events'}
$trial
$launch | Format-Table
$files | Select-Object FileReference,Created0x10
