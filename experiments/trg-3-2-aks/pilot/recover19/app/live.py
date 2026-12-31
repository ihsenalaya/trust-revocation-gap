"""One LiveGen challenge per persistent direction in the signed Fresh16 chain.

A challenge is a new presentation, not a TCP retransmission. Both operations
share a frame, nonce, measured start and gate snapshot, with distinct replay
keys. No historical receipt is installed as the current authorization.
"""
import hashlib

BASE = '0d07eb568ae7f64f073815c32030bd3d96d81e3603f778c6c4d8a626fee02d1d'


def apply(src: str) -> str:
    src = src.replace('\r\n', '\n')
    if hashlib.sha256(src.encode()).hexdigest() != BASE:
        raise ValueError('Fresh16 operations.py changed')

    def edit(old, new):
        nonlocal src
        if src.count(old) != 1:
            raise ValueError('Fresh16 missing anchor ' + old[:32])
        src = src.replace(old, new)

    edit("        self.seen=set()", """        self.seen=set()
        self.lg_receipts={}
        self.lg_last={}
        self.lg_issued=set()""")
    edit("                self.last=a['record_sha256']", """                self.last=a['record_sha256']
                # Reuse only receipts authenticated by the unmodified permit().
                self.lg_receipts[(self.g,self.last)]=a""")
    edit("    def issue(self,m,begin):", HELPERS + "    def issue(self,m,begin):")
    edit("""            self.log.write('app_issue',message=m,op=o,cpu=time.thread_time_ns()-thread,
                           ns=time.monotonic_ns()-tick)
            return o""", """            pair=self.lg_issue(m,o)
            self.log.write('app_issue',message=m,op=o,cpu=time.thread_time_ns()-thread,
                           ns=time.monotonic_ns()-tick,**pair)
            return dict(o,lg=pair['livegen_issue']['old']) if pair else o""")
    edit("            need(isinstance(o,dict)", """            old=None
            if isinstance(o,dict) and 'lg' in o:
                o=dict(o)
                old=o.pop('lg')
                need(isinstance(old,dict) and set(old)=={'g','r','s','t','v'} and
                     all(type(old[k]) is int and old[k]>=0 for k in ('g','s','t')) and
                     type(old['v']) is bool and isinstance(old['r'],str),'lg_ticket')
            need(isinstance(o,dict)""")
    edit("            reason=adjudicate(o,now,v and b<d and u<e,self.g,self.last,dup)", """            valid=v and b<d and u<e
            pair={}
            if old is not None:
                # The normal operation keeps its exact Fresh16 replay key.
                old_key=key+('livegen-old',)
                old_dup=old_key in self.seen
                self.seen.add(old_key)
                previous=self.lg_receipts.get((old['g'],old['r']))
                linked=(valid and not dup and m['mode']=='persistent' and
                        o['s']>old['s']>0 and old['v'] and o['v'] and
                        o['t']==old['t'] and o['g']==self.g and o['r']==self.last and
                        self.lg_overlap(previous,o,b,u))
                old_reason=adjudicate(old,now,linked,self.g,self.last,old_dup)
                if old_reason=='accepted':
                    self.count+=1
                pair['livegen_result']=dict(frame=m,old=old,current=o,grant=seq,
                    previous=previous['seq'] if previous else None,check=now,boot=b,utc=u,
                    before=before,after_old=self.count,old_reason=old_reason,
                    old_duplicate=old_dup,duplicate=dup)
            reason=adjudicate(o,now,valid,self.g,self.last,dup)""")
    edit("            self.log.write('app_result'", """            if pair:
                pair['livegen_result'].update(reason=reason,after=self.count,done=done)
            self.log.write('app_result'""")
    edit("ns=done-tick)", "ns=done-tick,**pair)")
    return src


HELPERS = """    def lg_overlap(self,previous,o,b,u):
        current=self.lg_receipts.get((o['g'],o['r']))
        if not current or not previous:
            return False
        return (previous['generation']+1==current['generation'] and
                previous['record_sha256']!=current['record_sha256'] and
                previous['seq']<current['seq'] and
                all(previous[k]==current[k] for k in
                    ('session','boot_id','pod_uid','cgroup_id','app_cgroup_id')) and
                all(a['boot_ns']<=b<a['deadline_boot_ns'] and
                    a['decided_at_ns']<=u<a['expires_at_ns'] for a in (previous,current)))

    def lg_issue(self,m,o):
        if m['mode']!='persistent':
            return {}
        direction=m['src'],m['dst']
        if direction in self.lg_issued:
            return {}
        if not o['v']:
            self.lg_last.pop(direction,None)
            return {}
        previous=self.lg_last.get(direction)
        self.lg_last[direction]=self.lg_receipts[(o['g'],o['r'])]
        b=time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        u=time.time_ns()
        if not self.lg_overlap(previous,o,b,u):
            return {}
        self.lg_issued.add(direction)
        old=dict(g=previous['generation'],r=previous['record_sha256'],
                 t=o['t'],s=previous['seq'],v=True)
        return dict(livegen_issue=dict(frame=m,old=old,current=o,boot=b,utc=u))

"""
