"""Consumer receipt scope and targeted revalidation."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'app'))
from p52.owner_experience import consumer_verification as consumer, native_sandbox


class ConsumerVerificationTests(unittest.TestCase):
    def test_external_report_cannot_assert_verification_or_use_a_parent_path(self):
        report = dict(schema=1,consumer_commit='a'*40,provider_commit='b'*40,lockfile='package-lock.json',
                      lock_sha256='c'*64,scenario='Exercise the integration',expected='3',observed='3',
                      environment='Local fixture',command=['node','--test'],status='passed')
        receipt = consumer.external_receipt(json.dumps(report))
        self.assertEqual(receipt['status'],'passed')
        self.assertEqual(len(receipt['attachment_sha256']),64)
        for changes in ({'status':'verified'},{'lockfile':'../package-lock.json'},{'command':'node --test'}):
            with self.assertRaises(ValueError):
                consumer.external_receipt(json.dumps(dict(report,**changes)))

    def test_only_changes_to_the_scoped_consumer_tree_reopen_the_result(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            provider, app = base/'provider', base/'consumer'
            env = dict(os.environ,HOME=str(base),GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null')

            def git(root,*args):
                return subprocess.check_output(['git','-C',str(root),'-c','user.name=Fixture',
                    '-c','user.email=fixture@example.invalid','-c','commit.gpgsign=false',*args],env=env)

            def commit(root,path,content):
                (root/path).write_text(content)
                git(root,'add',path)
                git(root,'commit','-qm','Fixture change')

            for root in (provider,app):
                root.mkdir()
                git(root,'init','-q','--template=')
                commit(root,'app.js','export const n = 3;\n')
            commit(app,'package-lock.json','{}\n')
            pins = dict(consumer_project='consumer',provider_root=str(provider),consumer_root=str(app),
                        provider_commit=consumer.head(provider),consumer_commit=consumer.head(app),
                        tracked=consumer.paths(['app.js'],'package-lock.json'))
            pins.update(provider_tree=native_sandbox.hash_bytes(consumer.tree(provider,pins['provider_commit'])),
                        consumer_tree=native_sandbox.hash_bytes(consumer.tree(app,pins['consumer_commit'],pins['tracked'])))
            health = SimpleNamespace(project_for=lambda meta:dict(root=provider),projects={'consumer':dict(root=app)})
            commit(app,'README.md','Unrelated documentation\n')
            self.assertEqual(consumer.current(health,{},pins),dict(changed=[],unavailable=False))
            commit(app,'package-lock.json','{"changed": true}\n')
            self.assertEqual(consumer.current(health,{},pins),dict(changed=['consumer'],unavailable=False))
            commit(provider,'app.js','export const n = 4;\n')
            self.assertEqual(consumer.current(health,{},pins),dict(changed=['provider','consumer'],unavailable=False))
