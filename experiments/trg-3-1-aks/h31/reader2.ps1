param([string]$Source)
$a='pre[''image_ids'']==plan[''image_ids'']'
$b='pre[''image_ids'']=={ref:sorted(set(pins)) for ref,pins in plan[''image_ids''].items()} and all(len(pins)==len(set(pins))==2 for pins in plan[''image_ids''].values())'
if($Source.Split($a,[StringSplitOptions]::None).Count -ne 2){throw 'source drift'}
$Source=$Source.Replace($a,$b)
$a='traceback.extract_tb(exc.__traceback__)[-1].lineno'
$b='traceback.extract_tb(exc.__traceback__)[-2 if type(exc)==ValueError and len(traceback.extract_tb(exc.__traceback__))>1 else -1].lineno'
if($Source.Split($a,[StringSplitOptions]::None).Count -ne 2){throw 'source drift'}
$Source=$Source.Replace($a,$b)
$Source
