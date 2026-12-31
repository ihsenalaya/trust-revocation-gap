"""Compare sealed transport projections. Application verdicts require the separate signed replay."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import common as g
from common import once

s=g.source('review.py')
s=once(s,"{11:296,13:192,14:0,15:0}","{14:0,15:0,16:0,17:0}")
s=once(s,"    if n in g.PINS:\n        main, more",'''    if n in g.PINS:
        need(entries[f'C{n}-timing.csv']==g.previous(n)[1],'historical timing pin')
        main, more''')
s=once(s,"reference=a['run'],idle=b['run']","reference=a['run'],variant=b['run']")
s=once(s,'| Flux | Référence | idle01 |','| Flux | idle01 | Variante applicative |')
s=once(s,"La sonde, les identités de signature et le journal ont changé ensemble. Les anciennes branches réutilisaient leurs journaux. Les nouvelles démarrent sur des autorisations indépendantes.",
         "Chaque essai commence avec un nouveau journal. Les identités de signature, la sonde, la publication locale de reçus signés et le contrôle de leur montage changent ensemble. Le mécanisme de reprise de l’agent reste inchangé.")
s=once(s,"    if node=='B':\n        lines += ['', 'C12 reste une interruption technique sans distribution du plan. Son retrait signé précède C13.']",
       """    lines += ['', 'Ces tableaux mesurent exclusivement le transport. Le journal applicatif distinct permet de distinguer les opérations acceptées ou refusées. Un écho après expiration du délai client ne prouve aucune acceptation. Un T2 signé ne prouve pas à lui seul un refus réseau.']""")
exec(compile(s,'mixed16/public','exec'),globals())
