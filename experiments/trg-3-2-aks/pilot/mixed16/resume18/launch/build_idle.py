"""C18/B, same schedule and app probe as C17. Pinned private inputs."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import pins18 as pins
from pins18 import change


def script():
    s=change(pins.read('launch/build_idle.py'),'C16/C17 only','C18 only')
    s=change(s,'parents[2]','parents[3]')
    a=s.index('PLAN_PINS =')
    s=s[:a]+"PLAN_PINS={18:pins.PLAN}\n"+s[s.index('REF =',a):]
    a=s.index('# The two trials')
    s=s[:a]+"IMAGES=pins.IMAGES\n"+s[s.index('\n\ndef source',a):]
    s=change(s,"'(16, 17)', 2","'(18,)', 2")
    s=change(s,"'C16/C17', 1","'C18', 1")
    s=change(s,"'mixed16/v1', 2","'mixed18/v1', 2")
    s=change(s,"'renewal3-mixed16', 3","'renewal3-mixed18', 3")
    s=change(s,"/'pilot'/'mixed16'/'launch'","/'pilot'/'mixed16'/'resume18'/'launch'")
    s=change(s,"    return text\n","    return checked(text,'P = HERE.parents[1]','P = HERE.parents[2]')\n")
    s=change(s,"raw(HERE.parent/'identity/scope.sh').replace(b'\\r\\n',b'\\n')","pins.shell('scope.sh')")
    s=change(s,"if k == n-2:","if k == 15:")
    a=s.index('    if n == 17:')
    b=s.index('\n\nexec(compile(renderer()',a)
    s=s[:a]+"""    need(n==18 and len(history['previous'])==6 and
         t['prior_archive']==pins.HISTORY[17][0], 'all six older scopes required')
    for num in (16,17):
        directory=d.parent/(tag(num)+'-run')
        prefix=raw(directory/'prefix.json')
        need(sha(prefix)==pins.HISTORY[num][1],'prior prefix')
        prior=read(directory/'prefix.json')
        need(prior['scope']==tag(num) and prior['kind']=='mixed16/v1' and
             all(prior['settings']['images'][x]==c['images'][x] for x in ('probe','source','gate')) and
             not {c[x] for x in keys}.intersection(prior['settings'][x] for x in keys) and
             len({i[x] for x in ids} | {prior['inventory'][x] for x in ids}) == 6,'mixed subject reuse')
        if num==17:
            need(all(i[k]==prior['inventory'][k] for k in ('nodes','node_uids','boots','cluster_uid',
                 'namespace_uid','system_uid','controls_uid')), 'C17 assignment drift')
    need([z['archive_sha256'] for z in history['previous'][-2:]]==
         [pins.HISTORY[z][0] for z in (16,17)],'history order')
""" +s[b:]
    return s


exec(compile(script(),'C18/launch','exec'),globals())
