"""Replay a disposable copy of the approved historical receipt and count dispatches to a recording worker."""
from pathlib import Path
from unittest.mock import patch
import hashlib, json, shutil, sys, tempfile, threading
install, root = (Path(value).resolve(strict=True) for value in sys.argv[1:3])
sys.path.insert(0, str(install/'app'))
from p52.owner_experience.transport.server import Application
from p52.owner_experience import engineering_agent
from p4.workflow import latest
from p4.contracts import digest
def pin(raw): return hashlib.sha256(raw).hexdigest()
def tree(path): return {p.relative_to(path).as_posix():pin(p.read_bytes()) for p in path.rglob('*') if p.is_file() and not p.is_symlink()}
with tempfile.TemporaryDirectory(prefix="alpha-private-replay-") as d:
  t=Path(d).resolve()
  kit=root/'engineering-integration/verification/approved-dispatch'
  proof=json.loads((kit/'patch-integrity.json').read_bytes())
  ident=proof['case']
  origin=root/'engineering-integration/cases'/ident
  copy=t/'replay'/ident
  before=tree(origin)
  shutil.copytree(origin,copy,symlinks=True)
  api=Application(copy.parent,[])
  model=api.health.get(ident)
  ev=api.health.engineering_evidence(ident)
  original=json.loads((kit/'download-0-engineering-evidence.json').read_bytes())
  patchbytes=api.health.patch(ident)
  assert patchbytes==(kit/'compared.patch').read_bytes()
  assert pin(patchbytes)==proof['downloadSha256']==proof['offeredSha256']
  assert ev['measurement']==original['measurement'] and ev['measurement_digest']==original['measurement_digest']
  assert ev['agent_comparison']==original['agent_comparison']
  assert ev['patch_permission']==original['patch_permission']
  assert model['read_only'] and model['approval'] is None and not model.get('guide_approval')
  try: api.health.action(ident,'approve',dict(revision=model['revision'],approved=True,scope=proof['scope']))
  except ValueError as e: assert 'read-only' in str(e)
  else: raise AssertionError('historical case writable')
  api.close()
  assert tree(copy)==tree(origin)==before
  historical = dict(case_id=ident,exact_patch_sha256=pin(patchbytes),measurement_digest=ev['measurement_digest'],received_permission_digest=digest(ev['patch_permission']),comparison_digest=digest(ev['agent_comparison']),unchanged_case_members=len(before), case_members_sha256=digest(before), historical_write_denied=True,
                    independent_expected_patch=proof['downloadSha256'],
                    archived_receipt_matched=True, retained_original_case_file_hashes=before)
  local_calls=[]
  for enabled in (False,True):
    for consent in (False,True):
      event=threading.Event()
      def recording(*args):event.set()
      with patch.object(engineering_agent,'available',return_value=True),patch.object(engineering_agent,'collect',side_effect=recording) as col:
        profile=Application(t/f"profile-{int(enabled)}-{int(consent)}",[],ai_advice_enabled=enabled)
        case=profile.health.create(dict(project='greenfield', objective='Plan an offline calendar.',investigate=consent))
        if enabled and consent: assert event.wait(3)
        else: assert not event.is_set()
        assert col.call_count==int(enabled and consent)
        profile.close()
        local_calls.append(dict(profile=enabled,consent=consent,recording_worker_calls=col.call_count))
  print(json.dumps(dict(historical_read_only=historical, mock_hosted_truth_table=local_calls,
                        hosted_transport='Test-only available/collect replacements; no hosted CLI or provider calls.'), indent=2))
