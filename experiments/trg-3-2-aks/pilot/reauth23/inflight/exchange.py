from hold import Flight
mode_name=os.environ['MODE']
if mode_name not in ('base','guard'):
    raise ValueError('arm')
streams={}

def wait_byte(b):
    if control.recv(1)!=b:
        raise ValueError('wrong control phase')

def exchange(msg,tx,rx,*,race=False):
    src,dst=msg['src'],msg['dst']
    flight=Flight() if mode_name=='guard' else None
    try:
        op=peers[src].issue(msg,{'lo':clock()},flight)
        if msg['mode']=='new':
            tx,rx=connect()
        tx.sendall(json.dumps([msg,op]).encode()+b'\n')
        message,received=json.loads(frame(rx))
        if race:
            # The exact same ordering is imposed on both arms: the valid
            # operation was sent, a renewal is requested, then we check it.
            control.sendall(b'N')
            wait_byte(b'N')
            time.sleep(.0005)
        answer=peers[dst].consume(message,received)
        rx.sendall(answer.encode()+b'\n')
        if frame(tx).strip()!=answer.encode():
            raise ValueError('response mismatch')
    finally:
        if flight:
            flight.release()
    if msg['mode']=='new':
        rx.close()
        tx.close()
    if race:
        wait_byte(b'K')
    return tx,rx
