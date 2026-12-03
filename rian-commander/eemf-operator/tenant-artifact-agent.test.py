"""RIAN Commander outbound artifact agent: synthetic files and two simulated accounts only."""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4
import hashlib
import base64
import os
import json
from types import SimpleNamespace
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('rian_artifact_agent', Path(__file__).with_name('tenant-artifact-agent.py'))
agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent)


class FakeTransfer:
    def __init__(self, contents, name='result.bin'):
        self.id = str(uuid4())
        self.contents = contents
        self.name = name
        self.chunks = {}
        self.state = 'UPLOADING'
        self.call_count = 0
        self.interrupt_after = None
        self.corrupt_download = False

    def client(self, role):
        parent = self

        class FakeClient:
            def request(self, method, path, payload=None):
                parent.call_count += 1
                if parent.interrupt_after is not None and parent.call_count == parent.interrupt_after:
                    raise agent.TransferError('BROKER_UNREACHABLE')
                if not path.startswith('/v2/transfers/'+parent.id):
                    raise agent.TransferError('BROKER_HTTP_404')
                rest = path[len('/v2/transfers/'+parent.id):]
                if method == 'GET' and not rest:
                    return {'transferId':parent.id,'state':parent.state,'name':parent.name,'sha256':agent.sha256(parent.contents),
                        'sizeBytes':len(parent.contents),'totalChunks':(len(parent.contents)+agent.CHUNK_BYTES-1)//agent.CHUNK_BYTES,
                        'chunkBytes':agent.CHUNK_BYTES}
                if method == 'PUT' and role == 'source' and rest.startswith('/chunks/'):
                    i = int(rest.split('/')[-1])
                    chunk = base64.b64decode(payload['base64'])
                    if agent.sha256(chunk) != payload['chunkSha256']:
                        raise agent.TransferError('BROKER_HTTP_409')
                    if i in parent.chunks:
                        return {'index':i,'state':'ALREADY_PRESENT'}
                    parent.chunks[i] = chunk
                    return {'index':i,'state':'STORED'}
                if method == 'POST' and role == 'source' and rest == '/finalize':
                    assembled=b''.join(parent.chunks[i] for i in range(len(parent.chunks)))
                    if assembled != parent.contents:
                        raise agent.TransferError('BROKER_HTTP_409')
                    parent.state='READY'
                    return {'state':'READY'}
                if method == 'GET' and role == 'target' and rest.startswith('/chunks/'):
                    i = int(rest.split('/')[-1])
                    chunk=parent.chunks[i]
                    if parent.corrupt_download:
                        chunk=b'broken'
                    return {'index':i,'base64':base64.b64encode(chunk).decode(),'sha256':agent.sha256(parent.chunks[i])}
                if method == 'POST' and role == 'target' and rest == '/ack' and payload['receivedSha256']==agent.sha256(parent.contents):
                    parent.state='DELIVERED'
                    return {'state':'DELIVERED'}
                raise agent.TransferError('BROKER_HTTP_404')
        return FakeClient()


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.source=self.root/'source'
        self.target=self.root/'inbox'
        self.source.mkdir()
        self.target.mkdir()

    def test_exact_filename_and_sha_approved_transfer(self):
        content=b'RIAN_TEST_ONLY_'*5000
        (self.source/'result.bin').write_bytes(content)
        transfer=FakeTransfer(content)
        source_result=agent.upload(transfer.client('source'),self.source,'result.bin',transfer.id)
        self.assertEqual(source_result['state'],'READY')
        target_result=agent.download(transfer.client('target'),self.target,transfer.id)
        self.assertEqual(target_result['state'],'DELIVERED')
        self.assertEqual((self.target/'result.bin').read_bytes(),content)

    def test_inspection_is_read_only_and_reports_exact_manifest(self):
        content=b'synthetic approved file'
        (self.source/'result.bin').write_bytes(content)
        request_id=str(uuid4())
        class InspectClient:
            calls=[]
            def request(self,method,path,payload=None):
                self.calls.append((method,path,payload))
                if path=='/v2/transfer-requests/next/source':
                    return {'kind':'inspect','request_id':request_id,'source_path':'result.bin'}
                return {'state':'AWAITING_APPROVAL'}
        client=InspectClient()
        with agent.single_agent_lock(self.root,'source'):
            with self.assertRaisesRegex(agent.TransferError,'AGENT_ALREADY_RUNNING'):
                with agent.single_agent_lock(self.root,'source'):
                    pass
            self.assertEqual(agent.run_once(client,'source',self.source)['state'],'AWAITING_APPROVAL')
        self.assertEqual(client.calls[1][2],{'size_bytes':len(content),'sha256':agent.sha256(content),'name':'result.bin'})
        self.assertFalse((self.source/'.rian-transfer-source.lock').exists())

    def test_empty_source_root_is_never_current_directory(self):
        with self.assertRaisesRegex(agent.TransferError,'APPROVED_ROOT_REQUIRED'):
            agent.authorized_path('','result.bin',must_exist=True)

    def test_changed_file_identity_is_rejected_before_manifest(self):
        path=self.source/'result.bin'
        path.write_bytes(b'approved')
        original=os.fstat
        def changed(fd):
            value=original(fd)
            return SimpleNamespace(st_dev=value.st_dev,st_ino=value.st_ino+1)
        with patch.object(agent.os,'fstat',side_effect=changed):
            with self.assertRaisesRegex(agent.TransferError,'SOURCE_FILE_INVALID'):
                agent.inspect_source(self.source,'result.bin')

    def test_protected_profile_pins_device_role_and_local_token_file(self):
        token_file=self.root/'device.token'
        token_file.write_text('A'*48)
        config=self.root/'agent.json'
        profile={'device_id':'DESKTOP-1QGT8D6','role':'source','relay_url':'https://transfer.example.test',
                 'root':str(self.source),'state_dir':str(self.root),'token_file':str(token_file),'poll_seconds':10}
        config.write_text(json.dumps(profile))
        with patch.dict(os.environ,{'COMPUTERNAME':'DESKTOP-1QGT8D6'}), patch.object(agent.socket,'gethostname',return_value='DESKTOP-1QGT8D6'):
            loaded,token=agent.load_agent_config(str(config))
            self.assertEqual(loaded['root'],str(self.source))
            self.assertEqual(token,'A'*48)
            config.write_text(json.dumps({**profile,'role':'destination','root':str(self.target)}))
            destination,_=agent.load_agent_config(str(config))
            self.assertEqual(destination['role'],'destination')
            self.assertEqual(destination['root'],str(self.target))
            config.write_text(json.dumps({**profile,'device_id':'DESKTOP-OTHER'}))
            with self.assertRaisesRegex(agent.TransferError,'AGENT_DEVICE_ROLE_MISMATCH'):
                agent.load_agent_config(str(config))
            config.write_text(json.dumps({**profile,'role':'shell'}))
            with self.assertRaisesRegex(agent.TransferError,'AGENT_DEVICE_ROLE_MISMATCH'):
                agent.load_agent_config(str(config))
            (self.source/'outside.token').write_text('B'*48)
            config.write_text(json.dumps({**profile,'token_file':str(self.source/'outside.token')}))
            with self.assertRaisesRegex(agent.TransferError,'AGENT_TOKEN_FILE_INVALID'):
                agent.load_agent_config(str(config))

    def test_large_file_cap_is_explicit_and_copy_integrity_preserved(self):
        content = b'L' * (agent.MAX_BYTES + 17)
        (self.source/'result.bin').write_bytes(content)
        t = FakeTransfer(content)
        with self.assertRaisesRegex(agent.TransferError,'SOURCE_FILE_INVALID'):
            agent.inspect_source(self.source,'result.bin')
        with self.assertRaisesRegex(agent.TransferError,'INVALID_ARTIFACT_LIMIT'):
            agent.inspect_source(self.source,'result.bin',agent.LARGE_MAX_BYTES+1)
        manifest=agent.inspect_source(self.source,'result.bin',agent.LARGE_MAX_BYTES)
        self.assertEqual(manifest['sha256'],agent.sha256(content))
        self.assertEqual(agent.upload(t.client('source'),self.source,'result.bin',t.id,agent.LARGE_MAX_BYTES)['state'],'READY')
        with self.assertRaisesRegex(agent.TransferError,'UNSUPPORTED_MANIFEST'):
            agent.download(t.client('target'),self.target,t.id)
        self.assertEqual(agent.download(t.client('target'),self.target,t.id,agent.LARGE_MAX_BYTES)['state'],'DELIVERED')
        self.assertEqual((self.target/'result.bin').read_bytes(),content)
        self.assertEqual((self.source/'result.bin').read_bytes(),content)

    def test_upload_interruption_then_idempotent_retry(self):
        content=os.urandom(agent.CHUNK_BYTES+17)
        (self.source/'result.bin').write_bytes(content)
        t=FakeTransfer(content)
        t.interrupt_after=3
        with self.assertRaisesRegex(agent.TransferError,'BROKER_UNREACHABLE'):
            agent.upload(t.client('source'),self.source,'result.bin',t.id)
        self.assertEqual(len(t.chunks),1)
        t.interrupt_after=None
        self.assertEqual(agent.upload(t.client('source'),self.source,'result.bin',t.id)['state'],'READY')

    def test_download_partial_recovery_after_connection_failure(self):
        content=os.urandom(agent.CHUNK_BYTES+99)
        (self.source/'result.bin').write_bytes(content)
        t=FakeTransfer(content)
        agent.upload(t.client('source'),self.source,'result.bin',t.id)
        t.call_count=0
        t.interrupt_after=3
        with self.assertRaisesRegex(agent.TransferError,'BROKER_UNREACHABLE'):
            agent.download(t.client('target'),self.target,t.id)
        self.assertFalse((self.target/'result.bin').exists())
        self.assertTrue((self.target/('.rian-'+t.id+'.part')).exists())
        t.interrupt_after=None
        self.assertEqual(agent.download(t.client('target'),self.target,t.id)['state'],'DELIVERED')
        self.assertEqual((self.target/'result.bin').read_bytes(),content)

    def test_rejects_bad_source_hash_or_filename_and_never_uploads(self):
        t=FakeTransfer(b'expected')
        (self.source/'result.bin').write_bytes(b'corrupted')
        with self.assertRaisesRegex(agent.TransferError,'SOURCE_HASH_MISMATCH'):
            agent.upload(t.client('source'),self.source,'result.bin',t.id)
        (self.source/'another.bin').write_bytes(b'expected')
        with self.assertRaisesRegex(agent.TransferError,'MANIFEST_FILENAME_MISMATCH'):
            agent.upload(t.client('source'),self.source,'another.bin',t.id)
        self.assertFalse(t.chunks)

    def test_rejects_path_escape_and_symlink(self):
        (self.root/'secrets.txt').write_text('no')
        with self.assertRaises(agent.TransferError):
            agent.authorized_path(self.source,'../secrets.txt',must_exist=True)
        try:
            (self.source/'alias').symlink_to(self.root/'secrets.txt')
        except (OSError, NotImplementedError):
            self.skipTest('Symlinks unavailable on this host')
        with self.assertRaisesRegex(agent.TransferError,'SYMLINK_NOT_ALLOWED'):
            agent.authorized_path(self.source,'alias',must_exist=True)

    def test_rejects_sensitive_paths_even_with_a_compromised_relay(self):
        for name in ('.env', 'key.pem', 'id_rsa'):
            (self.source/name).write_text('synthetic secret')
            with self.assertRaises(agent.TransferError):
                agent.inspect_source(self.source,name)

    def test_failed_destination_checksum_must_not_ack(self):
        content=b'a'*100
        (self.source/'result.bin').write_bytes(content)
        t=FakeTransfer(content)
        agent.upload(t.client('source'),self.source,'result.bin',t.id)
        t.corrupt_download=True
        with self.assertRaisesRegex(agent.TransferError,'CHUNK_HASH_OR_LENGTH_MISMATCH'):
            agent.download(t.client('target'),self.target,t.id)
        self.assertEqual(t.state,'READY')
        self.assertFalse((self.target/'result.bin').exists())

    def test_existing_different_file_not_overwritten(self):
        content=b'approved'
        (self.source/'result.bin').write_bytes(content)
        (self.target/'result.bin').write_bytes(b'existing customer file')
        t=FakeTransfer(content)
        agent.upload(t.client('source'),self.source,'result.bin',t.id)
        with self.assertRaisesRegex(agent.TransferError,'DESTINATION_EXISTS_DIFFERENT_CONTENT'):
            agent.download(t.client('target'),self.target,t.id)
        self.assertEqual((self.target/'result.bin').read_bytes(),b'existing customer file')

    def test_existing_exact_file_allows_ack_retry_after_network_failure(self):
        content=b'approved'
        (self.source/'result.bin').write_bytes(content)
        (self.target/'result.bin').write_bytes(content)
        t=FakeTransfer(content)
        agent.upload(t.client('source'),self.source,'result.bin',t.id)
        result=agent.download(t.client('target'),self.target,t.id)
        self.assertEqual(result['state'],'DELIVERED')
        self.assertTrue(result['alreadyPresent'])

    def test_no_public_plain_http_or_invalid_device_token(self):
        with self.assertRaisesRegex(agent.TransferError,'HTTPS_RELAY_REQUIRED'):
            agent.Client('http://example.com','A'*48)
        with self.assertRaisesRegex(agent.TransferError,'HTTPS_RELAY_REQUIRED'):
            agent.Client('http://127.0.0.1:4000','A'*48)
        with self.assertRaisesRegex(agent.TransferError,'DEVICE_BEARER_REQUIRED'):
            agent.Client('https://relay.example','tiny')
        agent.Client('http://127.0.0.1:4000','A'*48,allow_test_loopback=True)

    def test_bad_uuid_denied(self):
        for bad in ('../meta','abc','', 'not-a-valid-id'):
            with self.assertRaises(agent.TransferError):
                agent.valid_id(bad)


if __name__=='__main__':
    unittest.main()
