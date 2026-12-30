param([string]$Source)
$a='pre[''image_ids'']==plan[''image_ids'']'
$b='pre[''image_ids'']=={ref:sorted(set(pins)) for ref,pins in plan[''image_ids''].items()} and all(len(pins)==len(set(pins))==2 for pins in plan[''image_ids''].values())'
if($Source.Split($a,[StringSplitOptions]::None).Count -ne 2){throw 'source drift'}
$Source=$Source.Replace($a,$b)
$a='need(all(bounds(by[k][0])[1]<=bounds(by[j][0])[0] for k,j in zip(order,order[1:])))'
$b='p0,p1=bounds(by[''prepared''][0]); need(p0<=bounds(by[''deployments''][0])[0] and all(bounds(by[k][0])[1]<=bounds(by[j][0])[0] for k,j in zip(order[:3],order[1:4])) and bounds(by[''config-confirm''][0])[1]<=p1<=bounds(by[''operator''][0])[0] and all(by[k][0][''seq'']<by[j][0][''seq''] for k,j in zip(order,order[1:])))'
if($Source.Split($a,[StringSplitOptions]::None).Count -ne 2){throw 'source drift'}
$Source=$Source.Replace($a,$b)
$a='traceback.extract_tb(exc.__traceback__)[-1].lineno'
$b='traceback.extract_tb(exc.__traceback__)[-2 if type(exc)==ValueError and len(traceback.extract_tb(exc.__traceback__))>1 else -1].lineno'
if($Source.Split($a,[StringSplitOptions]::None).Count -ne 2){throw 'source drift'}
$Source=$Source.Replace($a,$b)
$a='transport=len(transport),http_errors=sum'
$b='transport=len(transport),http_failures=dict(collections.Counter(x[''method'']+''_''+str(x[''code''])+''_''+next((k for k in (''trustgap-fault-injection'',''trustgap-controlled-evidence'',''replicasets'',''deployments'',''pods'',''configmaps'',''artifacttrustassessments'',''namespaces'',''secrets'',''events'') if k in x[''path''].split(''/'')),''other'') for x in transport if x[''failed''] or x[''code'']>=400)),http_errors=sum'
if($Source.Split($a,[StringSplitOptions]::None).Count -ne 2){throw 'source drift'}
$Source=$Source.Replace($a,$b)
$Source
