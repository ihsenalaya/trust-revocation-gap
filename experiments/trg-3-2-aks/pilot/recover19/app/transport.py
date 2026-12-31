"""C19/C20 derive the two-lane sender from the exact Fresh16 probe source."""

# Embedded in probe.py in the image. No external runtime modules or agent changes.
ROUTER = r'''
import fcntl
import struct
import termios

def primary_tcp(c):
    if c is None:
        return None
    # Linux UAPI tcp_info up to and including tcpi_notsent_bytes.
    raw=c.getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,148)
    need(len(raw)==148,'tcp_info_length')
    def word(i):
        return struct.unpack_from('=I',raw,i)[0]
    outq,=struct.unpack('=i',fcntl.ioctl(c,termios.TIOCOUTQ,bytes(4)))
    need(outq>=0,'send_queue')
    return dict(state=raw[0],backoff=raw[4],rto_us=word(8),unacked=word(24),
                total_retrans=word(100),notsent=word(144),outq=outq)

class Recovery:
    """One offer per slot. Never reissue a timed-out request or reopen a lane."""
    def __init__(self):
        # socket, fixed nonce, outstanding requests, partial input, closed
        self.lanes=[(None,None,{},bytearray(),False) for _ in range(2)]
        self.cut=None
        self.reserve=False

    def choose(self,seq,grant,allow,generation,old,tcp):
        if not allow:
            if grant and generation:
                self.cut=generation
            self.reserve=False
        elif grant and self.cut is not None and generation>self.cut:
            self.reserve=True
            self.cut=None
        elif (self.reserve and not old and tcp and tcp['state']==1 and
              tcp['outq']==tcp['unacked']==tcp['notsent']==0):
            self.reserve=False
        if seq<2:
            return seq
        return int(self.reserve)

    def drain(self,peer,host):
        # Only read outstanding echoes. Their original timeout remains recorded.
        c,_,sent,buf,dead=self.lanes[0]
        if not sent or dead:
            return
        stop=time.monotonic_ns()+6_000_000
        previous=c.gettimeout()
        c.setblocking(False)
        try:
            while sent and time.monotonic_ns()<stop:
                if b'\n' not in buf:
                    need(len(buf)<1024,'frame_length')
                    try:
                        data=c.recv(1024)
                    except BlockingIOError:
                        return
                    need(data,'primary_closed')
                    buf.extend(data)
                    continue
                reply=frame(c,0,buf)
                arrived=clock()
                need(reply.pop('operation') in ('duplicate','stale_generation','not_authorized_at_issue','no_current_grant','expired','accepted'),'operation')
                server=reply.pop('server_token')
                responder=reply.pop('responder')
                need(reply==sent.pop(reply['seq']) and responder==host['uid'],'response')
                peer.j.write('reply',message=reply,local_port=c.getsockname()[1],
                             when=arrived,responder=responder,server_token=server)
        finally:
            c.settimeout(previous)

    def select(self,seq,peer,host):
        if self.reserve:
            self.drain(peer,host)
        primary=self.lanes[0]
        tcp=primary_tcp(primary[0])
        old=len(primary[2])
        # A routing hint only. issue() and consume() still authenticate independently.
        with peer.ops.lock:
            grant,allow,_,_=peer.ops.permit()
            generation=peer.ops.g
        lane=self.choose(seq,grant,allow,generation,old,tcp)
        return dict(lane=lane,grant=grant,allow=allow,generation=generation,old=old,tcp=tcp)

'''

def apply(s: str) -> str:
    def one(a,b):
        nonlocal s
        if s.count(a)!=1:
            raise ValueError('Fresh16 source mismatch: '+a[:40])
        s=s.replace(a,b)
    if 'class Recovery:' in s or 'self.ops.issue(req,begin)' not in s:
        raise ValueError('Fresh16 probe required')
    one('class Peer:', ROUTER+'class Peer:')
    one('        host=self.peers[dst]', '''        host=self.peers[dst]
        dual=Recovery() if mode=='persistent' and 'target' in (self.role,dst) else None''')
    one('            if mode==\'new\'or token is None:', '''            if dual:
                note=dual.select(seq,self,host)
                lane=note['lane']
                c,token,sent,buf,dead=dual.lanes[lane]
            if mode=='new'or token is None:''')
    one("            self.j.write('attempt',message=req,begin=begin,due=due)", """            if dual:
                self.j.write('attempt',message=req,begin=begin,due=due,recovery=note)
            else:
                self.j.write('attempt',message=req,begin=begin,due=due)""")
    one("                if mode=='new'and c is not None:", """                if dual:
                    dual.lanes[lane]=(c,token,sent,buf,dead)
                if mode=='new'and c is not None:""")
    one('        if c is not None:\n            c.close()\n    def run(self):', '''        if dual:
            for stream,_,_,_,_ in dual.lanes:
                if stream is not None:
                    stream.close()
        elif c is not None:
            c.close()
    def run(self):''')
    compile(s,'recover19/probe.py','exec')
    return s
