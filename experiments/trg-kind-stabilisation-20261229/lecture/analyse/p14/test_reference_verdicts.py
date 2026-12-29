"""Contrôles des jointures historiques, sur les tables fournies et des mutations en mémoire."""
import csv
import json
import os
from collections import Counter
from pathlib import Path
import unittest
from unittest.mock import patch

import synthese as s


class VerdictsHistoriques(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root=Path(os.environ.get('P14_REFERENCE',Path(__file__).resolve().parents[2]))
        cls.h=root/'historique'
        cls.registry=root/'export'
        cls.evidence=json.loads((cls.h/'p14-evidence.json').read_text())
        cls.sources={}
        for path in (cls.h/'p14-trials.csv',cls.registry/'coverage.csv',cls.registry/'attempts.csv'):
            with path.open(encoding='utf-8-sig',newline='') as f:
                cls.sources[path.name]=list(csv.DictReader(f))
        cls.aid=cls.sources['p14-trials.csv'][0]['attempt']
        cls.retry=next(x for x in cls.sources['p14-trials.csv'] if x['retry_of'])

    def test_verdict_direct_et_inclusion(self):
        rows=s.read_ref(self.h,self.registry)[0]
        attempt={z['attempt']:z['status'] for z in self.sources['attempts.csv']}
        expected=Counter((x['long']=='True',int(x['block']),x['profile'],attempt[x['attempt']])
                         for x in self.sources['p14-trials.csv'])
        actual=Counter((x['stratum']=='ref_long',x['block'],x['profile'],x['status']) for x in rows)
        self.assertEqual(len(rows),50)
        self.assertEqual(expected,actual)
        self.assertTrue(all(x['included'] is True for x in rows))
        self.assertTrue(all(x['status'] in {'ok','failed'} for x in rows))

    def test_inclusion_ne_fabrique_pas_un_verdict(self):
        with self.assertRaises(ValueError):
            s.tabulate([dict(included=True,status='retained')])
        with self.assertRaises(ValueError):
            s.tabulate([dict(status='ok')])
        self.assertEqual(s.tabulate([dict(included=False,status='invalid')]),([],[]))

    def reject(self,filename,mutation,aid=None):
        target=aid or self.aid
        def read(path,fields):
            rows=[dict(x) for x in self.sources[path.name]]
            if path.name==filename:
                i=next(i for i,x in enumerate(rows) if x['attempt']==target)
                mutation(rows,i)
            return rows
        with patch.object(s,'_records',side_effect=read):
            with self.assertRaises(ValueError):
                s.reference_verdicts(self.h,self.registry,self.evidence)

    def test_absences_et_doublons(self):
        for name in self.sources:
            with self.subTest(table=name,cas='absent'):
                self.reject(name,lambda rows,i:rows.pop(i))
            with self.subTest(table=name,cas='doublon'):
                self.reject(name,lambda rows,i:rows.append(dict(rows[i])))

    def test_verdict_manquant_invalide_ou_contradictoire(self):
        for name,key in [('coverage.csv','outcome'),('attempts.csv','status')]:
            for value in ('','retained','invalid','censored','inverse'):
                with self.subTest(table=name,valeur=value):
                    def change(rows,i):
                        other='ok' if rows[i][key]=='failed' else 'failed'
                        rows[i][key]=other if value=='inverse' else value
                    self.reject(name,change)

    def test_identite_de_bloc_de_profil_et_de_serie(self):
        alterations={
            'p14-trials.csv':dict(block='12',long='True',profile='sigterm'),
            'coverage.csv':dict(trial='p4-b02-default',block='2',profile='grace0',exp='p1',
                                lane='autre',version='2.2-kind',protocol='autre',attempts='2'),
            'attempts.csv':dict(trial='p4-b02-default',cell='P1/long',exp='p1',stage='pilot',
                                version='1.1',lane='autre',verified_in_complete='False',
                                receipt_sha256='incoherent',raw_sha256='incoherent')}
        for name,edits in alterations.items():
            for field,value in edits.items():
                with self.subTest(table=name,champ=field):
                    self.reject(name,lambda rows,i:rows[i].update({field:value}))

    def test_reprise_et_invalidite(self):
        self.reject('attempts.csv',lambda rows,i:rows[i].update(retry_of=''),self.retry['attempt'])
        self.reject('attempts.csv',lambda rows,i:rows[i].update(status='ok'),self.retry['retry_of'])
        self.reject('coverage.csv',lambda rows,i:rows[i].update(first='failed'),self.retry['attempt'])

    def test_tentatives_de_rejeu_non_univoques(self):
        for altered in (self.evidence[1:],self.evidence+[dict(self.evidence[0])]):
            with self.assertRaises(ValueError):
                s.reference_verdicts(self.h,self.registry,altered)


if __name__=='__main__':
    unittest.main()
