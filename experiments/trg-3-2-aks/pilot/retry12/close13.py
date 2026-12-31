"""C13 only. Reuse B withdrawal predicates, including the two previously retained B directories."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import build13 as b

def load():
    src=b.LIVE/'close_live.py'
    s=b.pin(src,'e841ce05b15938a5d17e8ff240333b95ff962fbb2aa59e1678d4b42fb3f2039a').decode()
    for old,new in (
        ('two=n==12','two=n==13'),
        ('n in (11,12) and generation>0','n==13 and generation==192'),
        ('q.C06=tag(21-n)','q.C06=tag(12)'),
        ("    unsigned={}","    src=one(src,\"retry['retry_of'] is None\",\"retry['retry_of']==C06\")\n    unsigned={}"),
        ('.continuation_of=="{B}"','.continuation_of=="{tag(12)}"'),
        ('        return data.encode()',"""        data=one(data,'.retry_of==null','.retry_of=="'+tag(12)+'"')
        return data.encode()"""),
        ('(2,2,7,0)','(3,3,8,0)'),
        ("'.prior_pods[-1]' if two","'.prior_pods[-2:]|join(\",\")' if two"),
        ('            files[k]=s.encode()',"""            s=one(s,'.retry_of==null','.retry_of=="'+tag(12)+'"')
            files[k]=s.encode()""")):
        s=b.one(s,old,new)
    helper=b.old.mod(src,s)
    helper.l=b
    return helper,s

if __name__=='__main__':
    c,src=load()
    exec(compile(src[src.rindex("if __name__=='__main__':"):],'close13','exec'),dict(c.__dict__,__name__='__main__'))
