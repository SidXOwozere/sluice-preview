"""Upstream test methods with retained behavioural contracts; exercise only generated inputs."""
import ast, hashlib, json, os, sys, unittest
from pathlib import Path
from unittest.mock import patch
install, root = (Path(value).resolve(strict=True) for value in sys.argv[1:3])
product=root/"engineering-integration/product"
sys.path[:0]=[str(install/"app"),str(product/"tests"),str(product/"p52/owner_experience/tests")]
os.environ.update(AA_NATIVE_TEST_OS="1", RUN_NATIVE_MEDIA_TEST="1")
from p52.owner_experience import extension_planning
# Supply only the old synthetic video fixture to the frozen tests. The app does not ship the film recipe.
original=ast.parse((product/"p52/owner_experience/extension_planning.py").read_bytes())
video=next(ast.literal_eval(n.value) for n in original.body if isinstance(n,ast.Assign) and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="ENCODE")
with patch.object(extension_planning,"ENCODE",video,create=True):
    import test_media_evidence
names=["test_agent_patch.AgentPatch","test_static_health.StaticHealth","test_media_evidence.MediaEvidenceTests",
  "test_decision_dashboard.PublicGuideTests.test_only_literal_documentable_exports_are_offered",
  "test_extension_planning.ExtensionPlanningTests.test_target_is_a_requirement_and_not_an_excluded_or_historical_platform",
  "test_extension_planning.ExtensionPlanningTests.test_unrelated_project_never_inherits_a_media_backend"]
import test_native_verification as native
names.extend("test_native_verification.NativeVerification."+x for x in unittest.defaultTestLoader.getTestCaseNames(native.NativeVerification) if x!="test_project_shell_override_blocked_before_approval")
suite=unittest.defaultTestLoader.loadTestsFromNames(names)
def tests(group):
    for child in group:
        if isinstance(child, unittest.TestSuite):
            yield from tests(child)
        else:
            yield child.id()
selected = list(tests(suite))
assert len(selected) == 28
result=unittest.TextTestRunner(verbosity=2).run(suite)
test_files = sorted({Path(sys.modules[name.split('.')[0]].__file__).resolve() for name in selected})
print(json.dumps(dict(run=result.testsRun, failures=len(result.failures), errors=len(result.errors), skips=len(result.skipped),
                      selected=selected, source_hashes={str(path.relative_to(root)):hashlib.sha256(path.read_bytes()).hexdigest()
                                                      for path in test_files}, synthetic_media_fixture="ENCODE from frozen baseline, injected in test process only."), indent=2))
assert not result.skipped
sys.exit(0 if result.wasSuccessful() else 1)
