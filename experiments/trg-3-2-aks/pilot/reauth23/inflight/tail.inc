    # Separate challenge set, in the same lanes as the six C21 refusals.
    order=[('target','persistent'),('client','persistent'),
           ('client','new'),('target','new'),('client','persistent'),('target','new')]
    def msg(s,m,seq):
        return dict(src=s,dst='target' if s=='client' else 'client',mode=m,seq=seq)
    for j,(s,m) in enumerate(order):
        exchange(msg(s,m,534+j),*streams[s],race=True)
    time.sleep(.25)
    old={}
    for s in streams:
        old[s]=peers[s].issue(msg(s,'held',540),{'lo':clock()})
    control.sendall(b'X')
    wait_byte(b'X')
    for s,d in [('client','target'),('target','client')]:
        peers[d].consume(msg(s,'negative',541),old[s])
    control.sendall(b'R')
    wait_byte(b'R')
    for s in ('client','target'):
        for m in ('persistent','new'):
            exchange(msg(s,m,542),*streams[s])
    print("acks_ns",clock()-base,sep=',',flush=True)
    for s,d in [('client','target'),('target','client')]:
        peers[d].consume(msg(s,'old',543),old[s])
    for tx,rx in streams.values():
        tx.close()
        rx.close()
    control.sendall(b'Z')
    control.close()
    listener.close()
