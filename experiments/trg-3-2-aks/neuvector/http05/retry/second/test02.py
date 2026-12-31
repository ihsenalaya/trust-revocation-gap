"""Read the preserved 02-1 and refused 02-2 in isolation. No writes or network."""
from pathlib import Path
import sys,argparse
sys.path.insert(0,str(Path(__file__).resolve().parent))
import check02 as U

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("original","captures","aks"):parser.add_argument("--"+k,type=Path,required=True)
    opt=parser.parse_args()
    entry=U.first(opt)
    U.audit(U.table([entry]),(U.A.FIRST,))
    def refuse(test):
        try:test()
        except ValueError:return
        raise AssertionError("alteration accepted")
    for k,v in (("counted_in_edition",True),("raw_sha256","f"*64),("plan_sha256","f"*64),
            ("arm","TRG32"),("order",2),("http_digest",U.NEXT.HTTP),("source_sha256","f"*64),
            ("retry_of","f"*64)):
        changed=dict(entry,row=dict(entry["row"],**{k:v}))
        refuse(lambda:U.audit(U.table([changed]),(U.A.FIRST,)))
    refuse(lambda:U.audit(U.table([entry])))
    refuse(lambda:U.audit(U.table([entry,entry])))
    refuse(lambda:U.A.link(U.A.FAILED))
    print("Contrôle des sources de 02 et onze refus vérifiés")
if __name__=="__main__":main()
