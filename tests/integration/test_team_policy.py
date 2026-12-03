"""Check the imported Member 3 Rego decisions using the real OPA evaluator."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "policy" / "rego" / "access_control.rego"


class TeamPolicyTests(unittest.TestCase):
    def test_member3_policy_allows_and_denies_service_operations(self):
        configured = os.environ.get("MEMBER2_OPA_BIN")
        opa = shutil.which(configured or "opa")
        if not opa and not configured:
            local_opa = ROOT / ".lab-tools" / "opa.exe"
            try:
                if local_opa.is_file():
                    opa = str(local_opa)
            except PermissionError:
                pass
        if not opa and configured:
            self.fail("MEMBER2_OPA_BIN points to an unavailable executable")
        if not opa:
            self.skipTest("OPA binary unavailable; set MEMBER2_OPA_BIN")
        checked = subprocess.run([opa, "check", "--strict", str(POLICY)], capture_output=True, timeout=10)
        self.assertEqual(checked.returncode, 0, checked.stderr.decode(errors="replace"))
        for role, action, resource, expected in (
            ("service", "read", "payment", True),
            ("service", "write", "payment", False),
            ("guest", "delete", "payment", False),
            ("unknown-role", "read", "payment", False),
        ):
            with self.subTest(role=role, action=action, resource=resource):
                data = {"subject": {"role": role}, "action": action, "resource": {"service": resource}}
                decision = subprocess.run(
                    [opa, "eval", "--format", "json", "--data", str(POLICY), "--stdin-input",
                     "data.zero_trust.authz.allow"],
                    input=json.dumps(data), capture_output=True, text=True, timeout=10, check=True,
                )
                self.assertIs(json.loads(decision.stdout)["result"][0]["expressions"][0]["value"], expected)


if __name__ == "__main__":
    unittest.main()
