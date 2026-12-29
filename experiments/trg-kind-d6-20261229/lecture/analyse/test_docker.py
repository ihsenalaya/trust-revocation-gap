"""Relecture des fenêtres entières et refus des états Windows incohérents."""
from pathlib import Path
import tempfile,unittest,sys,shutil,json
sys.path.insert(0,str(Path(__file__).resolve().parent))
import docker as audit
D=Path(__file__).resolve().parents[1]
class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        for part in ('export/docker','export/prequalification','checks','v2.3'):
            shutil.copytree(D/part,self.root/part)
        self.src=self.root/'export/docker'
    def run_audit(self):audit.build(self.src,self.root/'result')
    def drift(self,**changes):
        file=self.src/'intervention.json'
        data=json.loads(file.read_bytes())
        data.update(changes)
        file.write_text(json.dumps(data))
        with self.assertRaises((ValueError,KeyError)):self.run_audit()
    def test_complet(self):
        self.run_audit()
        self.assertEqual((self.root/'result/amplitudes.csv').read_bytes(),(D/'synthese/docker/amplitudes.csv').read_bytes())
    def test_perte_lecture(self):
        p=self.src/'off/lectures.csv'
        p.write_bytes(p.read_bytes()[:-80])
        with self.assertRaises(ValueError):self.run_audit()
    def test_sans_trace(self):
        p=self.src/'d5/appels.csv'
        p.write_bytes(b'')
        with self.assertRaises(ValueError):self.run_audit()
    def test_oubli_off(self):self.drift(series=['d5'])
    def test_cible_etrangere(self):self.drift(target_before='a'*64)
    def test_procedure_non_verifiee(self):self.drift(backup_verified=False)
    def test_trace_non_retiree(self):self.drift(tracing_removed=False)
    def test_fausse_identite_apres(self):self.drift(identity_verified=True,observed_after='4.82.0')
    def record(self, **changes):
        path = self.src / 'intervention.json'
        data = audit.d.read(path)
        data.update(changes)
        path.write_text(json.dumps(data))

    def manifest(self, reason):
        path = self.src.parent / 'prequalification/sessions.json'
        doc = audit.d.read(path)
        doc.update(sessions=doc['sessions'][:2], new_session_unavailable=reason)
        path.write_text(json.dumps(doc))
        return path

    def warm(self, ready=False, reuse=False):
        """Fenêtre fictive uniquement dans le répertoire temporaire du test."""
        directory = self.src / 'd6'
        if directory.exists():
            shutil.rmtree(directory)
        shutil.copytree(self.src / 'off', directory)
        if not reuse:
            readings = directory / 'lectures.csv'
            rows = audit.d.rows(readings)
            for row in rows:
                for key in ('utc_ns','phc_ns'):
                    row[key] = str(int(row[key]) + 3_600_000_000_000)
            readings.unlink()
            audit.d.csvfile(readings, rows)
            path = directory / 'recu.json'
            rec = audit.d.read(path)
            rec['public']['lectures.csv'] = audit.d.sha(readings)
            path.write_text(json.dumps(rec))
        plan = self.root / 'v2.3' / audit.CAMPAIGN / 'protocol.yaml'
        protocol = audit.d.sha(plan)
        reason = None if ready else 'identite_non_verifiee'
        self.record(series=['d5','off','d6'], installed=True, installer_exit=0,
                    observed_after='4.103.0.249122', observed_engine='29.10.2',
                    identity_verified=ready, changed_node_ips=2, admission_ready=ready,
                    admission_reason=reason, outcome='Installation de test.', sync='Contrôle de test.',
                    next_action='Consulter les preuves.')
        self.manifest(reason or 'sans_session_de_test')
        waiting = self.root / 'checks/cible-en-attente.json'
        if ready:
            waiting.unlink(missing_ok=True)
            after = self.root / 'checks/cible-apres.json'
            after.write_text(json.dumps(dict(audit.d.read(self.root / 'checks/cible-avant.json'),
                                             protocol=protocol)))
        else:
            waiting.write_text(json.dumps(dict(reason=reason, eligible=False, protocol=protocol,
                                                phase='paused_after_update')))

    def start_session(self, after):
        path = self.manifest(None)
        doc = audit.d.read(path)
        reading = path.parent / 's02/releves.csv'
        reading.parent.mkdir(exist_ok=True)
        end = audit.d.rows(self.src / 'd6/lectures.csv')[-1]
        stamp = int(end['utc_ns']) + (1 if after else -1)
        reading.write_text(f'utc_ns\n{stamp}\n')
        doc['sessions'].append(dict(id='s02', directory='s02', samples_sha256=audit.d.sha(reading)))
        path.write_text(json.dumps(doc))

    def test_constat_historique_avant_elevation(self):
        if (self.src / 'd6').exists():
            shutil.rmtree(self.src / 'd6')
        self.record(series=['d5','off'], installed=False, installer_exit=None, observed_after=None,
                    identity_verified=False, observed_engine=None, admission_ready=False,
                    outcome='Élévation en attente.', sync='Test.', next_action='Attendre.')
        self.manifest('elevation_windows_en_attente')
        self.run_audit()
        self.assertIn('confirmation Windows en attente', (self.root / 'result/DIAGNOSTIC.md').read_text())

    def test_mise_a_jour_sans_admission(self):
        self.warm()
        self.run_audit()
        doc = (self.root / 'result/DIAGNOSTIC.md').read_text()
        for phrase in ('à chaud', '4.103.0.249122', '29.10.2', '2 sur 3', 'suspendue avant préqualification',
                       'D6 moins D5', 'D6 moins OFF', 'identite_non_verifiee'):
            self.assertIn(phrase, doc)
        self.assertNotIn('confirmation Windows en attente', doc)
        table = audit.d.rows(self.root / 'result/amplitudes.csv')
        self.assertEqual([x['series'] for x in table], ['d5','off','d6'])
        self.assertIn('D6', (self.root / 'result/horloge.svg').read_text())

    def test_mise_a_jour_identite_verifiee(self):
        self.warm(ready=True)
        self.start_session(after=True)
        self.run_audit()
        doc = (self.root / 'result/DIAGNOSTIC.md').read_text()
        self.assertIn('L’identité de la cible a été vérifiée.', doc)
        self.assertNotIn('suspendue avant préqualification', doc)

    def test_prequalification_avant_d6(self):
        self.warm(ready=True)
        self.start_session(after=False)
        with self.assertRaisesRegex(ValueError,'avant D6'):
            self.run_audit()

    def test_prequalification_sans_identite(self):
        self.warm()
        self.start_session(after=True)
        with self.assertRaises(ValueError):
            self.run_audit()

    def test_admission_sans_identite(self):
        self.warm(ready=True)
        self.drift(identity_verified=False)

    def test_admission_identite_falsifiee(self):
        self.warm(ready=True)
        file = self.root / 'checks/cible-apres.json'
        file.write_text(json.dumps(dict(audit.d.read(file),agent_uids_match=False)))
        with self.assertRaises(ValueError):
            self.run_audit()

    def test_absence_d6(self):
        self.warm()
        shutil.rmtree(self.src / 'd6')
        self.drift(series=['d5','off'])

    def test_d6_reutilise(self):
        self.warm(reuse=True)
        with self.assertRaisesRegex(ValueError,'réutilisés'):
            self.run_audit()

    def test_engine_non_conforme(self):
        self.warm()
        self.drift(observed_engine='29.6.1')

    def test_nouvelle_version_non_observee(self):
        self.warm()
        self.drift(observed_after='4.82.0.233772')

    def test_attestation_installation_non_numerique(self):
        self.warm()
        self.drift(installer_exit=False)

    def test_historique_uac_reecrit(self):
        self.warm()
        self.drift(uac={})

    def test_adresses_incoherentes(self):
        self.warm()
        self.drift(changed_node_ips=4)

    def test_ancien_motif_apres_installation(self):
        self.warm()
        self.drift(admission_reason='elevation_windows_en_attente')

if __name__=='__main__':unittest.main()
