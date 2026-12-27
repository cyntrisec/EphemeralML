#!/usr/bin/env python3
"""Offline tests for scripts/gcp/setup_kms.sh.

The script runs against a fake `gcloud` that keeps project state in a JSON file
and records every call, so the tests can check what the script would change in
a real project without touching one.

Run: python3 scripts/test_gcp_setup_kms.py
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "gcp" / "setup_kms.sh"
LIB = REPO / "scripts" / "gcp" / "lib.sh"

PROJECT = "test-project"
PROJECT_NUMBER = "123456789012"
DIGEST = "sha256:" + "ab" * 32
POOL_PRINCIPALS = (
    f"principalSet://iam.googleapis.com/projects/{PROJECT_NUMBER}"
    "/locations/global/workloadIdentityPools/ephemeralml-pool"
)
POOL_WIDE = POOL_PRINCIPALS + "/*"
IMAGE_MEMBER = f"{POOL_PRINCIPALS}/attribute.image_digest/{DIGEST}"
DECRYPT_ROLE = "roles/cloudkms.cryptoKeyDecrypter"
EXPECTED_CONDITION = (
    "assertion.swname == 'CONFIDENTIAL_SPACE' && "
    "'STABLE' in assertion.submods.confidential_space.support_attributes && "
    "assertion.dbgstat == 'disabled-since-boot' && "
    "assertion.hwmodel == 'GCP_INTEL_TDX' && "
    f"assertion.submods.gce.project_id == '{PROJECT}'"
)
MUTATING = (
    "create",
    "create-oidc",
    "update-oidc",
    "undelete",
    "add-iam-policy-binding",
    "remove-iam-policy-binding",
    "set-iam-policy",
)

FAKE_GCLOUD = textwrap.dedent(
    '''\
    #!/usr/bin/env python3
    """Fake gcloud: just enough of the CLI for setup_kms.sh."""
    import json, os, sys

    STATE = os.environ["FAKE_GCLOUD_STATE"]
    LOG = os.environ["FAKE_GCLOUD_LOG"]
    argv = sys.argv[1:]
    with open(LOG, "a") as f:
        f.write(json.dumps(argv) + "\\n")
    state = json.load(open(STATE))

    def save():
        json.dump(state, open(STATE, "w"))

    def flag(name):
        for a in argv:
            if a.startswith(name + "="):
                return a.split("=", 1)[1]
        return None

    def positional(i):
        return [a for a in argv if not a.startswith("--")][i]

    words = [a for a in argv if not a.startswith("--")]
    cmd = " ".join(words[:4])
    fmt = flag("--format") or ""

    if words[:2] == ["config", "get-value"]:
        print("tester@example.invalid"); sys.exit(0)
    if words[:2] == ["projects", "describe"]:
        print(state["project_number"]); sys.exit(0)
    if words[:2] == ["kms", "keyrings"]:
        if words[2] == "describe":
            sys.exit(0 if state["keyring"] else 1)
        if words[2] == "create":
            state["keyring"] = True; save(); sys.exit(0)
    if words[:2] == ["kms", "keys"]:
        op = words[2]
        if op == "describe":
            sys.exit(0 if state["key"] else 1)
        if op == "create":
            state["key"] = True; save(); sys.exit(0)
        if op == "add-iam-policy-binding":
            m, r = flag("--member"), flag("--role")
            if [r, m] not in state["key_bindings"]:
                state["key_bindings"].append([r, m])
            save(); sys.exit(0)
        if op == "remove-iam-policy-binding":
            m, r = flag("--member"), flag("--role")
            if [r, m] not in state["key_bindings"]:
                print("ERROR: binding not found", file=sys.stderr); sys.exit(1)
            state["key_bindings"].remove([r, m]); save(); sys.exit(0)
        if op == "get-iam-policy":
            role = (flag("--filter") or "").split("=", 1)[1]
            for r, m in state["key_bindings"]:
                if r == role:
                    print(m)
            sys.exit(0)
    if words[:3] == ["iam", "workload-identity-pools", "providers"]:
        op = words[3]
        prov = state["provider"]
        if op == "describe":
            if prov is None:
                sys.exit(1)
            if "attributeCondition" in fmt:
                print(prov.get("condition") or "")
            else:
                print(prov["state"])
            sys.exit(0)
        if op in ("create-oidc", "update-oidc"):
            if op == "update-oidc" and state.get("ignore_provider_update"):
                sys.exit(0)
            state["provider"] = {
                "state": "ACTIVE",
                "condition": flag("--attribute-condition"),
                "mapping": flag("--attribute-mapping"),
                "audiences": flag("--allowed-audiences"),
                "issuer": flag("--issuer-uri"),
            }
            save(); sys.exit(0)
        if op == "undelete":
            prov["state"] = "ACTIVE"; save(); sys.exit(0)
    if words[:2] == ["iam", "workload-identity-pools"]:
        op = words[2]
        if op == "describe":
            if state["pool"] is None:
                sys.exit(1)
            print(state["pool"]); sys.exit(0)
        if op == "create":
            state["pool"] = "ACTIVE"; save(); sys.exit(0)
        if op == "undelete":
            state["pool"] = "ACTIVE"; save(); sys.exit(0)
    if words[:2] == ["projects", "get-iam-policy"]:
        print(json.dumps(state["project_policy"])); sys.exit(0)
    if words[:2] == ["projects", "set-iam-policy"]:
        new = json.load(open(words[3]))
        if new.get("bindings") != state["project_policy"].get("bindings"):
            print("ERROR: bindings changed", file=sys.stderr); sys.exit(1)
        if new.get("etag") != state["project_policy"].get("etag"):
            print("ERROR: etag mismatch", file=sys.stderr); sys.exit(1)
        state["project_policy"] = new; save(); sys.exit(0)
    if words[:2] == ["storage", "buckets"]:
        if words[2] == "describe":
            sys.exit(0 if state["bucket"] else 1)
        if words[2] == "create":
            state["bucket"] = True; save(); sys.exit(0)
    print("fake gcloud: unhandled call: " + " ".join(argv), file=sys.stderr)
    sys.exit(2)
    '''
)


def project_policy(audit=False):
    policy = {
        "bindings": [{"role": "roles/owner", "members": ["user:owner@example.invalid"]}],
        "etag": "BwX-test",
        "version": 1,
    }
    if audit:
        policy["auditConfigs"] = [
            {"service": "cloudkms.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}]}
        ]
    return policy


def fresh_state():
    return {
        "project_number": PROJECT_NUMBER,
        "keyring": False,
        "key": False,
        "pool": None,
        "provider": None,
        "key_bindings": [],
        "project_policy": project_policy(),
        "bucket": False,
    }


def state_as_found_on_2026_12_03():
    """The project as read on 2026-12-03: pool-wide decrypt, provider without condition."""
    state = fresh_state()
    state.update(
        keyring=True,
        key=True,
        pool="ACTIVE",
        provider={"state": "ACTIVE", "condition": None},
        key_bindings=[[DECRYPT_ROLE, POOL_WIDE]],
        bucket=True,
    )
    return state


class SetupKmsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="setup-kms-test-"))
        scripts = self.tmp / "repo" / "scripts" / "gcp"
        scripts.mkdir(parents=True)
        shutil.copy(SCRIPT, scripts / "setup_kms.sh")
        shutil.copy(LIB, scripts / "lib.sh")
        bindir = self.tmp / "bin"
        bindir.mkdir()
        fake = bindir / "gcloud"
        fake.write_text(FAKE_GCLOUD)
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        self.state_file = self.tmp / "state.json"
        self.log_file = self.tmp / "calls.jsonl"
        self.script = scripts / "setup_kms.sh"
        self.bindir = bindir

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_script(self, state, *args, env_extra=None):
        self.state_file.write_text(json.dumps(state))
        self.log_file.write_text("")
        env = {
            "PATH": f"{self.bindir}:{os.environ['PATH']}",
            "HOME": str(self.tmp),
            "FAKE_GCLOUD_STATE": str(self.state_file),
            "FAKE_GCLOUD_LOG": str(self.log_file),
        }
        env.update(env_extra or {})
        proc = subprocess.run(
            ["bash", str(self.script), PROJECT, "us-central1", *args],
            env=env, capture_output=True, text=True, timeout=60,
        )
        return proc, json.loads(self.state_file.read_text())

    def calls(self):
        return [json.loads(line) for line in self.log_file.read_text().splitlines() if line]

    def mutating_calls(self):
        return [c for c in self.calls() if any(word in c for word in MUTATING)]

    def assert_hardened(self, state):
        self.assertEqual(state["provider"]["condition"], EXPECTED_CONDITION)
        self.assertIn([DECRYPT_ROLE, IMAGE_MEMBER], state["key_bindings"])
        self.assertNotIn([DECRYPT_ROLE, POOL_WIDE], state["key_bindings"])
        configs = state["project_policy"]["auditConfigs"]
        self.assertIn(
            {"service": "cloudkms.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}]},
            configs,
        )

    def test_fresh_project_with_digest(self):
        proc, state = self.run_script(fresh_state(), DIGEST)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assert_hardened(state)
        self.assertEqual(state["key_bindings"], [[DECRYPT_ROLE, IMAGE_MEMBER]])
        self.assertIn("OK    no pool-wide decrypt binding", proc.stdout)

    def test_migrates_the_state_found_on_2026_12_03(self):
        proc, state = self.run_script(state_as_found_on_2026_12_03(), DIGEST)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assert_hardened(state)
        ops = [c[2] if c[0] == "kms" else c[3] for c in self.mutating_calls() if c[0] in ("kms", "iam")]
        self.assertIn("update-oidc", ops)
        self.assertIn("remove-iam-policy-binding", ops)
        self.assertNotIn("create-oidc", ops)

    def test_broad_mode_still_sets_the_condition_and_warns(self):
        proc, state = self.run_script(fresh_state(), "--allow-broad-binding")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(state["provider"]["condition"], EXPECTED_CONDITION)
        self.assertEqual(state["key_bindings"], [[DECRYPT_ROLE, POOL_WIDE]])
        self.assertIn("WARNING: --allow-broad-binding", proc.stdout)
        self.assertIn("WARN  pool-wide decrypt binding present", proc.stdout)

    def test_bad_digest_fails_before_any_change(self):
        proc, _ = self.run_script(fresh_state(), "sha256:XYZ")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("IMAGE_DIGEST must be sha256", proc.stderr)
        self.assertEqual(self.mutating_calls(), [])

    def test_missing_third_argument_fails_before_any_change(self):
        proc, _ = self.run_script(fresh_state())
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("IMAGE_DIGEST is required", proc.stderr)
        self.assertEqual(self.mutating_calls(), [])

    def test_final_check_fails_when_provider_update_does_not_take_effect(self):
        state = state_as_found_on_2026_12_03()
        state["ignore_provider_update"] = True
        proc, _ = self.run_script(state, DIGEST)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("FAIL  provider condition is ''", proc.stdout)

    def test_audit_logs_already_enabled_are_left_alone(self):
        state = fresh_state()
        state["project_policy"] = project_policy(audit=True)
        proc, _ = self.run_script(state, DIGEST)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(any("set-iam-policy" in c for c in self.calls()))
        self.assertIn("Already enabled", proc.stdout)

    def test_audit_log_setup_can_be_skipped_but_is_reported(self):
        proc, state = self.run_script(
            fresh_state(), DIGEST, env_extra={"EPHEMERALML_SKIP_KMS_AUDIT_LOG_SETUP": "true"}
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("auditConfigs", state["project_policy"])
        self.assertIn("WARN  Cloud KMS DATA_READ audit logs not enabled", proc.stdout)

    def test_other_decrypt_principals_are_reported(self):
        state = state_as_found_on_2026_12_03()
        state["key_bindings"].append([DECRYPT_ROLE, "user:admin@example.invalid"])
        proc, _ = self.run_script(state, DIGEST)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("WARN  decrypt also granted outside the attested pool: user:admin@example.invalid", proc.stdout)

    def test_no_error_is_suppressed_into_an_already_exists_message(self):
        source = SCRIPT.read_text()
        self.assertNotIn("already exists", source.lower().replace("left by an earlier", ""))
        self.assertNotIn("2>/dev/null || echo", source)


if __name__ == "__main__":
    unittest.main(verbosity=2)
