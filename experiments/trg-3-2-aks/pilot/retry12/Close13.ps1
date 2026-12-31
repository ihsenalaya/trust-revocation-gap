# Reuse the pinned private operator transport. Dot sourcing only defines functions.
$helper13=Join-Path $PSScriptRoot '..\live120\CloseLive.ps1'
if ((Get-FileHash -LiteralPath $helper13 -Algorithm SHA256).Hash -ne '10cb47f76db164e5341e26cd7cbd372e0af5a285a9fc3a06eaa84c32eb32b3fd') {throw 'Transport drift'}
$restore13=Join-Path $PSScriptRoot '..\live120\restore.sh'
if ((Get-FileHash -LiteralPath $restore13 -Algorithm SHA256).Hash -ne '0f3a59c74e7b7cda0fa82f0f7f4ec30e3ca150782469bf7aaa1ef49dd59a6eda') {throw 'Restore drift'}
$text13=[IO.File]::ReadAllText($helper13)
$text13=$text13.Replace('Confirm-TrgKeptLines','Confirm-Trg13KeptLines').Replace('Invoke-TrgLiveClose','Invoke-Trg13Close').Replace('Restore-TrgLiveTemplates','Restore-Trg13Templates')
$text13=$text13.Replace("'C11','C12'","'C13'").Replace('(11|12)','(13)')
$text13=$text13.Replace('pilot/live120/close_live.py','pilot/retry12/close13.py').Replace('close_live.py','close13.py').Replace('restore.py','restore13.py')
$text13=$text13.Replace("Join-Path $"+'PSScriptRoot'+" 'restore.sh'","Join-Path $"+'PSScriptRoot'+" '..\live120\restore.sh'")
$text13=$text13.Replace('$PSScriptRoot',("'"+$PSScriptRoot.Replace("'","''")+"'"))
. ([ScriptBlock]::Create($text13))
