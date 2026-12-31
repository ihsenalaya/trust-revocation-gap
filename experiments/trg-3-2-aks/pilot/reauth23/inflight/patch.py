"""Apply after gate.apply in a fresh C21 projection. Keep consume() byte-identical."""
from pathlib import Path

def one(text,old,new):
    if text.count(old)!=1:
        raise ValueError('input drift: '+old[:32])
    return text.replace(old,new)

def apply(name,text):
    if name=='operations.py':
        after=text[text.index('    def consume('):]
        text=one(text,'    def issue(self,m,begin):','    def issue(self,m,begin,flight=None):')
        text=one(text,'                pair=self.lg_issue(m,o)',
                 '                if flight is not None and v:\n'
                 '                    flight.reserve(locked)\n'
                 '                pair=self.lg_issue(m,o)')
        if not text.endswith(after):
            raise ValueError('receiver changed')
        return text
    if name!='probe.py':
        raise ValueError('scope')
    text=one(text,'from operations import Operations, read23',
             'from operations import Operations, read23\nfrom hold import Flight')
    text=one(text,"            outcome='probe_error'\n            try:",
             "            outcome='probe_error'\n            flight=Flight()\n            try:")
    text=one(text,'self.ops.issue(req,begin)','self.ops.issue(req,begin,flight)')
    return one(text,"            finally:\n                self.j.write('result'",
               "            finally:\n                flight.release()\n                self.j.write('result'")

def project(directory):
    d=Path(directory)
    for name in ('operations.py','probe.py'):
        final=apply(name,(d/name).read_text())
        compile(final,name,'exec')
        (d/name).write_bytes(final.encode())
    with (d/'hold.py').open('xb') as f:
        f.write(Path(__file__).with_name('hold.py').read_bytes())

if __name__=='__main__':
    import sys
    project(sys.argv[1])
