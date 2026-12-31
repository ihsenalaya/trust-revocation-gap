"""Verify the frozen R3 contexts and optional local build outputs, offline."""
from pathlib import Path
import argparse
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from renewal3 import PARENTS, inputs, names, sha, need

CONTEXTS = {
 'A/control':'bc7ed95d76f923db7e99c546a03624caaa34abb641d9a666d59bf8b6c0536a5d',
 'A/agent':'93ed754b0c19747695a264a626c5d408fd9843b68caed237771b4679a990ef6c',
 'B/control':'6a385a4b6fd15cb0ab8a4149f4e8bd6022e665ff9f3495207707f295583fafb0',
 'B/agent':'763c8fa079ae5602b6af5c5fcb82eba8a2f8e8ece436d742ffa35561b8a71acd',
}
ELF='abfe0b7aee64615a2690bf2594a6d01154a73f0bfece7e07e722d4e0f72cd95c'
LOCAL = {
 'A/control':{'operator32':'a33d4db16d2dfdfb0950ed415cd92c454345b31bce898d8658db1d095171fc9f',
              'admission32':'8192802cf28fee67f04ccc03cc82e38c7f423ed1b3337cc0088b090ad85c676b'},
 'A/agent':{'trg-agent':'26f29da58d0839cd7a4a0fde6656eb759cfa636491deb0a4a7569da27654c8f5','trg31.o':ELF},
 'B/control':{'operator32':'a2968ab4d8a7c8fde0a04937caf3efcd6ebf540ae375b2346d75ad3b9351f3cf',
              'admission32':'30fadcbf30086c207a49faf5c35906e7207548f9a8573b00cd7de48ceb6f5223'},
 'B/agent':{'trg-agent':'617cf7e8bfb2aeac35679749a50fa5de72442797b608f3bf6c0ee764906a9f64','trg31.o':ELF}
}


def verify(contexts,builds=None,parents=None):
    need(CONTEXTS.keys()==LOCAL.keys()==PARENTS.keys(),'selection')
    for role,expected in CONTEXTS.items():
        subset=names(role.split('/')[1])
        files=inputs(contexts/role,expected)
        projected={'src/trg-3-2-aks/pilot/renewal3/'+name:
                 (HERE/name).read_bytes().replace(b'\r\n',b'\n') for name in subset}
        need(all(files[k]==v for k,v in projected.items()),'staged sources')
        if parents:
            name,pin=PARENTS[role]
            original=inputs(parents/name,pin)
            need(set(files)==set(original)|set(projected) and
                 all(files[k]==v for k,v in original.items() if k not in ('compile.sh','SHA256SUMS')),
                 'unexpected parent changes')
        if builds:
            for file,pin in LOCAL[role].items():
                p=builds/role.replace('/','-')/'out'/file
                need(p.is_file() and not p.is_symlink() and sha(p.read_bytes())==pin,'binary '+file)
        print(role,expected,'verified')


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('contexts',type=Path)
    cli.add_argument('--parents',type=Path)
    cli.add_argument('--builds',type=Path)
    args=cli.parse_args()
    verify(args.contexts,args.builds,args.parents)
