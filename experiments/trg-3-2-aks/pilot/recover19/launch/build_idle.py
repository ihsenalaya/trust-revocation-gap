"""Unchanged 216 s schedule. Check original placements and independent credentials."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import pins
from pins import change
def script():
    s=pins.read('launch/build_idle.py')
    a=s.index('PLAN_PINS =')
    s=s[:a]+"PLAN_PINS=pins.PLAN\n"+s[s.index('REF =',a):]
    a=s.index('# The two trials')
    s=s[:a]+"IMAGES=pins.IMAGES\n"+s[s.index('\n\ndef source',a):]
    s=s.replace('(16, 17)','(19, 20)').replace('n == 16','n == 19').replace('C16/C17','C19/C20')
    s=s.replace("mixed16","recover19")
    s=change(s,"raw(HERE.parent/'identity/scope.sh').replace(b'\\r\\n',b'\\n')","pins.shell('scope.sh')")
    s=change(s,"if k == n-2:","if k == n-5:")
    a=s.index('    if n == 17:')
    b=s.index('\n\nexec(compile(renderer()',a)
    return s[:a]+"""    need(len(history['previous'])==n-12,'prior count')
    for num in range(16,n):
        path=d.parent/(tag(num)+'-run')/'prefix.json'
        if num<19:
            need(sha(raw(path))==pins.HISTORY[num][1] and
                 history['previous'][num-12]['archive_sha256']==pins.HISTORY[num][0],'prior prefix')
        prior=read(path)
        need(prior['scope']==tag(num) and
             not {c[x] for x in keys}.intersection(prior['settings'][x] for x in keys) and
             len({i[x] for x in ids} | {prior['inventory'][x] for x in ids}) == 6,'subject reuse')
        if num==19:
            need(prior['kind']=='recover19/v1' and prior['settings']['images']==c['images'] and
                 history['previous'][-1]['uid']==prior['inventory']['workload_uid'],'matched edition')
""" +s[b:]
exec(compile(script(),'C19-20/launch','exec'),globals())
