"""Offline checks separate from the native PostgreSQL recovery exercise."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage, NameOID
from scripts import pg_transport as tls
from scripts.preflight import check_resilience


class Rows:
    """Static database observations for testing the reviewer only."""
    def __init__(self, rows):
        self.rows = rows

    def execute(self, query):
        self.query = query
        return self

    def fetchall(self):
        return self.rows


class DatabaseRecovery(unittest.TestCase):
    def test_node_names_roles_and_private_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = tls.provision(root)
            ca = x509.load_pem_x509_certificate((folder/'ca.crt').read_bytes())
            keys = set()
            for role in ('primary','standby','engine_owner','replica','harbor','summit'):
                cert = x509.load_pem_x509_certificate((folder/(role+'.crt')).read_bytes())
                key = serialization.load_pem_private_key((folder/(role+'.key')).read_bytes(),None)
                cert.verify_directly_issued_by(ca)
                self.assertEqual(key.public_key(),cert.public_key())
                keys.add(cert.public_key().public_numbers())
                self.assertFalse(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
                self.assertLessEqual((cert.not_valid_after_utc-cert.not_valid_before_utc).total_seconds(),3660)
                server = role in ('primary','standby')
                purpose = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                self.assertEqual(list(purpose),[Usage.SERVER_AUTH if server else Usage.CLIENT_AUTH])
                self.assertEqual(cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,
                                 role+'.invalid' if server else role)
                if server:
                    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                    self.assertEqual(list(san),[x509.DNSName(role+'.invalid')])
                    settings = tls.server_settings(folder,role)
                    self.assertIn('ssl_min_protocol_version=TLSv1.3',settings)
                    self.assertIn('hba_file='+str(folder/'access.conf'),settings)
                else:
                    for node in ('primary','standby'):
                        cfg = tls.client_settings(folder,role,node)
                        self.assertEqual(cfg['hostaddr'],'127.0.0.1')
                        self.assertEqual(cfg['host'],node+'.invalid')
                        self.assertEqual(cfg['sslmode'],'verify-full')
                        self.assertEqual(cfg['ssl_min_protocol_version'],'TLSv1.3')
                        self.assertEqual(tls.serial(cfg['sslcert']),cert.serial_number)
                        self.assertEqual(Path(cfg['sslkey']),folder/(role+'.key'))
            self.assertEqual(len(keys),6)
            self.assertEqual(len(list(folder.iterdir())),14)
            self.assertTrue(all(p.stat().st_mode & 0o077 == 0 for p in folder.iterdir()))
            with self.assertRaises(FileExistsError):
                tls.provision(root)

    def test_unknown_subjects_and_public_directory_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o755)
            with self.assertRaises(RuntimeError):
                tls.provision(root)
            for role,node in [('primary','primary'),('other','standby'),('replica','elsewhere')]:
                with self.assertRaises(RuntimeError):
                    tls.client_settings(root,role,node)
            self.assertFalse(list(root.iterdir()))

    def test_access_rules_must_match_exactly(self):
        rows = [('hostssl',['replication' if role=='replica' else 'postgres'],[role],
                 '127.0.0.1','255.255.255.255','scram-sha-256',['clientcert=verify-full'],None)
                for role in ('engine_owner','harbor','summit','replica')]
        tls.check_policy(Rows(rows))
        for index,bad in enumerate(['host',['all'],['all'],'0.0.0.0','0.0.0.0','trust',
                                    ['clientcert=verify-ca'],'parse error']):
            altered = list(rows)
            altered[1] = rows[1][:index]+(bad,)+rows[1][index+1:]
            with self.assertRaises(RuntimeError):
                tls.check_policy(Rows(altered))
        for bad in (rows[:-1],rows+rows[:1]):
            with self.assertRaises(RuntimeError):
                tls.check_policy(Rows(bad))

    def test_session_identity_and_stream_must_be_unambiguous(self):
        for role in ('harbor','replica'):
            mirror = role=='replica'
            row = (True,'TLSv1.3','/CN='+role,42,'/CN=pg-local',role,'127.0.0.1')
            good = Rows([row])
            tls.check_session(good,role,42,mirror=mirror)
            self.assertIn('pg_stat_replication' if mirror else 'pg_backend_pid()',good.query)
            for index,bad in enumerate([False,'TLSv1.2','/CN=summit',43,'/CN=other','summit',None]):
                altered = row[:index]+(bad,)+row[index+1:]
                with self.assertRaises(RuntimeError):
                    tls.check_session(Rows([altered]),role,42,mirror=mirror)
            for bad in ([],[row,row]):
                with self.assertRaises(RuntimeError):
                    tls.check_session(Rows(bad),role,42,mirror=mirror)
            with self.assertRaises(RuntimeError):
                tls.check_session(good,role,42,mirror=not mirror)

    def test_independent_transport_records_required(self):
        original = json.loads(Path('evidence/resilience.json').read_text())
        check_resilience(original)
        for branch,key in [('postgres','transport'),('kafka','database_transport')]:
            for field,value in [('protocol','TLSv1.2'),('server_verification','require'),
                                ('role_bound',1),('synchronous_sessions',1),('synchronous_sessions',2.0),
                                ('replay_barrier',False),('access_rules_checked',['primary','standby']),
                                ('accepted',True)]:
                report = copy.deepcopy(original)
                report[branch][key][field] = value
                with self.assertRaises(ValueError):
                    check_resilience(report)
            report = copy.deepcopy(original)
            del report[branch][key]
            with self.assertRaises(ValueError):
                check_resilience(report)
