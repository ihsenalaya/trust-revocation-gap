"""C21/C22. Keep the 216-second schedule. Verify the complete boot transition."""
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
    s=s.replace('(16, 17)','(21, 22)').replace('n == 16','n == 21').replace('C16/C17','C21/C22')
    s=s.replace("mixed16","reauth21")
    s=change(s,"raw(HERE.parent/'identity/scope.sh').replace(b'\\r\\n',b'\\n')","pins.shell('scope.sh')")
    s=change(s,"if k == n-2:","if k == n-7:")
    s=change(s,"for x in ('nodes','node_uids','boots','cluster_uid',",
             "for x in ('cluster_uid',")
    s=change(s,"        if k == n-7:", """        if k == n-7:
            t4=pins.transition(d.parent)
            need(all(prior['inventory'][field]==t4['old'][field][::1 if n==21 else -1]
                     and i[field]==t4['current'][field][::1 if n==21 else -1] for field in pins.FIELDS),
                 'reference worker migration')""")
    s=change(s,"    return text\n\n\ndef attach_guard", """    return checked(text,
          "        need(i[k] == (prior[k][::-1] if n == 21 else prior[k]), 'worker identity')",
          "        t4 = pins.transition(d.parent)\\n"
          "        need(prior[k][::-1] == t4['old'][k] and "
          "i[k] == t4['current'][k][::1 if n == 21 else -1], 'worker identity across boots')")


def attach_guard""")
    a=s.index('    if n == 17:')
    b=s.index('\n\nexec(compile(renderer()',a)
    return s[:a]+"""    need(len(history['previous'])==n-12,'prior count')
    t4=pins.transition(d.parent)
    need(history['worker_transition']==t4,'boot inventory drift')
    for num in range(16,n):
        path=d.parent/(tag(num)+'-run')/'prefix.json'
        if num<21:
            need(sha(raw(path))==pins.HISTORY[num][1] and
                 history['previous'][num-12]['archive_sha256']==pins.HISTORY[num][0],'prior prefix')
        prior=read(path)
        need(prior['scope']==tag(num) and
             not {c[x] for x in keys}.intersection(prior['settings'][x] for x in keys) and
             len({i[x] for x in ids} | {prior['inventory'][x] for x in ids}) == 6,'subject reuse')
        if num==19:
            pins.assignment(t4,n,prior['inventory'],i)
        if num==21:
            need(prior['kind']=='reauth21/v1' and prior['settings']['images']==c['images'] and
                 all(prior['inventory'][k]==t4['current'][k] for k in pins.FIELDS) and
                 history['previous'][-1]['uid']==prior['inventory']['workload_uid'],'matched edition')
""" +s[b:]
exec(compile(script(),'C21-22/launch','exec'),globals())
