#!/usr/bin/env python3
"""Offline tests for scripts/gcp/setup_kms.sh and the end-to-end scripts that call it.

The scripts run against a fake `gcloud` that keeps project state in a JSON file
and records every call, so the tests can check what they would change in a real
project without touching one.

Run: python3 scripts/test_gcp_setup_kms.py
"""

from __future__ import annotations

import json
import os
import re
import shutil
import site
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "gcp" / "setup_kms.sh"
LIB = REPO / "scripts" / "gcp" / "lib.sh"
GCP_SCRIPTS = REPO / "scripts" / "gcp"
UI_LIB = REPO / "scripts" / "lib" / "ui.sh"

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
DEFAULT_KEY = "model-dek"
E2E_KEY = "model-dek-e2e"
KEY_RESOURCE = f"projects/{PROJECT}/locations/us-central1/keyRings/ephemeralml/cryptoKeys/"
WIP_AUDIENCE = (
    f"//iam.googleapis.com/projects/{PROJECT_NUMBER}"
    "/locations/global/workloadIdentityPools/ephemeralml-pool/providers/ephemeralml-tdx"
)
BUCKET = f"ephemeralml-models-{PROJECT}"
ISSUER = "https://confidentialcomputing.googleapis.com"
EXPECTED_MAPPING = {
    "google.subject": "assertion.sub",
    "attribute.image_digest": "assertion.submods.container.image_digest",
    "attribute.gpu_cc_mode": "assertion.submods.nvidia_gpu.cc_mode",
}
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
        op, name = words[2], words[3]
        if op == "describe":
            sys.exit(0 if name in state["keys"] else 1)
        if op == "create":
            state["keys"][name] = []; save(); sys.exit(0)
        if name not in state["keys"]:
            print("ERROR: key not found: " + name, file=sys.stderr); sys.exit(1)
        bindings = state["keys"][name]
        if op == "add-iam-policy-binding":
            m, r = flag("--member"), flag("--role")
            if [r, m] not in bindings:
                bindings.append([r, m])
            save(); sys.exit(0)
        if op == "remove-iam-policy-binding":
            m, r = flag("--member"), flag("--role")
            if [r, m] not in bindings:
                print("ERROR: binding not found", file=sys.stderr); sys.exit(1)
            bindings.remove([r, m]); save(); sys.exit(0)
        if op == "get-iam-policy":
            role = (flag("--filter") or "").split("=", 1)[1]
            for r, m in bindings:
                if r == role:
                    print(m)
            sys.exit(0)
    if words[:2] == ["kms", "encrypt"]:
        name = flag("--key").rsplit("/", 1)[-1]
        if name not in state["keys"]:
            print("ERROR: key not found: " + name, file=sys.stderr); sys.exit(1)
        with open(flag("--plaintext-file"), "rb") as src, open(flag("--ciphertext-file"), "wb") as dst:
            dst.write(b"wrapped-by-" + name.encode() + b":" + src.read())
        sys.exit(0)
    if words[:3] == ["iam", "workload-identity-pools", "providers"]:
        op = words[3]
        prov = state["provider"]
        if op == "describe":
            if prov is None:
                sys.exit(1)
            if fmt == "json" and state.get("provider_describe_json_fails"):
                print("ERROR: backend unavailable", file=sys.stderr); sys.exit(1)
            if fmt == "json":
                # The shape that the service returned on 2026-12-28; a field
                # that has no value is left out.
                out = {
                    "name": "projects/" + state["project_number"] + "/locations/global"
                            "/workloadIdentityPools/" + flag("--workload-identity-pool")
                            + "/providers/" + words[4],
                    "state": prov["state"],
                }
                if prov.get("condition"):
                    out["attributeCondition"] = prov["condition"]
                if prov.get("mapping"):
                    out["attributeMapping"] = dict(i.split("=", 1) for i in prov["mapping"].split(","))
                oidc = {}
                if prov.get("audiences"):
                    oidc["allowedAudiences"] = prov["audiences"].split(",")
                if prov.get("issuer"):
                    oidc["issuerUri"] = prov["issuer"]
                if oidc:
                    out["oidc"] = oidc
                print(json.dumps(out))
            elif "attributeCondition" in fmt:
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
            # A service that reports success and keeps something else.
            state["provider"].update(state.get("provider_keeps") or {})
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
    if words[:2] in (["storage", "cat"], ["storage", "ls"]):
        sys.exit(1)   # nothing was uploaded before
    if words[:2] == ["storage", "cp"]:
        state.setdefault("uploads", []).append(words[3]); save(); sys.exit(0)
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
        "keys": {},
        "pool": None,
        "provider": None,
        "project_policy": project_policy(),
        "bucket": False,
    }


def state_as_found_on_2026_12_03():
    """The project as read on 2026-12-03: pool-wide decrypt, provider without condition."""
    state = fresh_state()
    state.update(
        keyring=True,
        keys={DEFAULT_KEY: [[DECRYPT_ROLE, POOL_WIDE]]},
        pool="ACTIVE",
        provider={"state": "ACTIVE", "condition": None},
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
        self.assertEqual(state["provider"]["issuer"], ISSUER)
        self.assertEqual(state["provider"]["audiences"], WIP_AUDIENCE)
        self.assertEqual(
            dict(i.split("=", 1) for i in state["provider"]["mapping"].split(",")), EXPECTED_MAPPING
        )
        self.assertIn([DECRYPT_ROLE, IMAGE_MEMBER], state["keys"][DEFAULT_KEY])
        self.assertNotIn([DECRYPT_ROLE, POOL_WIDE], state["keys"][DEFAULT_KEY])
        configs = state["project_policy"]["auditConfigs"]
        self.assertIn(
            {"service": "cloudkms.googleapis.com", "auditLogConfigs": [{"logType": "DATA_READ"}]},
            configs,
        )

    def test_fresh_project_with_digest(self):
        proc, state = self.run_script(fresh_state(), DIGEST)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assert_hardened(state)
        self.assertEqual(state["keys"], {DEFAULT_KEY: [[DECRYPT_ROLE, IMAGE_MEMBER]]})
        self.assertIn("OK    no pool-wide decrypt binding", proc.stdout)
        for line in (
            "OK    provider accepts only the production Confidential Space image without debug, "
            f"on an Intel TDX machine, in {PROJECT}",
            f"OK    provider trusts tokens of {ISSUER} only",
            "OK    provider accepts the pool audience and no other",
            "OK    provider maps the subject, the image digest and the GPU mode from the expected claims",
        ):
            self.assertIn(line, proc.stdout)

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
        self.assertEqual(state["keys"], {DEFAULT_KEY: [[DECRYPT_ROLE, POOL_WIDE]]})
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

    def provider_keeps(self, **fields):
        state = fresh_state()
        state["provider_keeps"] = fields
        proc, after = self.run_script(state, DIGEST)
        return proc, after

    def test_final_check_fails_when_another_audience_is_accepted_too(self):
        # The condition is right, so the check of the condition alone passed here.
        transport = "ephemeralml-transport:" + WIP_AUDIENCE
        proc, state = self.provider_keeps(audiences=WIP_AUDIENCE + "," + transport)
        self.assertEqual(state["provider"]["condition"], EXPECTED_CONDITION)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("FAIL  provider allowed audiences are", proc.stdout)
        self.assertIn(transport, proc.stdout)
        self.assertIn("OK    provider accepts only the production Confidential Space image", proc.stdout)
        self.assertNotIn("=== Setup Complete ===", proc.stdout)

    def test_final_check_fails_when_the_audience_is_another_one(self):
        proc, _ = self.provider_keeps(audiences="https://sts.googleapis.com")
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn('FAIL  provider allowed audiences are ["https://sts.googleapis.com"]', proc.stdout)

    def test_final_check_fails_when_no_audience_is_listed(self):
        proc, _ = self.provider_keeps(audiences=None)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("FAIL  provider allowed audiences are []", proc.stdout)

    def test_final_check_fails_when_the_issuer_is_another_one(self):
        proc, _ = self.provider_keeps(issuer="https://issuer.example.invalid")
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("FAIL  provider issuer is 'https://issuer.example.invalid'", proc.stdout)

    def test_final_check_fails_when_the_digest_comes_from_another_claim(self):
        mapping = "google.subject=assertion.sub,attribute.image_digest=assertion.submods.container.image_id"
        proc, _ = self.provider_keeps(mapping=mapping)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("FAIL  provider attribute mapping is", proc.stdout)

    def test_final_check_fails_when_the_provider_cannot_be_read(self):
        state = fresh_state()
        state["provider_describe_json_fails"] = True
        proc, _ = self.run_script(state, DIGEST)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertNotIn("=== Setup Complete ===", proc.stdout)

    def test_an_earlier_image_keeps_its_permission_and_can_be_taken_off(self):
        other = "sha256:" + "cd" * 32
        other_member = f"{POOL_PRINCIPALS}/attribute.image_digest/{other}"
        _, first = self.run_script(fresh_state(), other)
        proc, state = self.run_script(first, DIGEST)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(
            state["keys"][DEFAULT_KEY], [[DECRYPT_ROLE, other_member], [DECRYPT_ROLE, IMAGE_MEMBER]]
        )
        self.assertIn(f"WARN  decrypt also granted to another container image: {other}", proc.stdout)

        # The command that the script prints for it does what it says.
        printed = [l for l in proc.stdout.splitlines() if "to take it away: gcloud " in l]
        self.assertEqual(len(printed), 1, proc.stdout)
        command = printed[0].split("to take it away: ", 1)[1]
        env = {
            "PATH": f"{self.bindir}:{os.environ['PATH']}",
            "FAKE_GCLOUD_STATE": str(self.state_file),
            "FAKE_GCLOUD_LOG": str(self.log_file),
        }
        done = subprocess.run(["bash", "-c", command], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        after = json.loads(self.state_file.read_text())
        self.assertEqual(after["keys"][DEFAULT_KEY], [[DECRYPT_ROLE, IMAGE_MEMBER]])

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
        state["keys"][DEFAULT_KEY].append([DECRYPT_ROLE, "user:admin@example.invalid"])
        proc, _ = self.run_script(state, DIGEST)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("WARN  decrypt also granted outside the attested pool: user:admin@example.invalid", proc.stdout)

    def test_no_error_is_suppressed_into_an_already_exists_message(self):
        source = SCRIPT.read_text()
        self.assertNotIn("already exists", source.lower().replace("left by an earlier", ""))
        self.assertNotIn("2>/dev/null || echo", source)

    def test_another_key_does_not_change_who_may_use_the_default_key(self):
        _, pinned = self.run_script(fresh_state(), DIGEST)
        proc, state = self.run_script(pinned, "--allow-broad-binding", "--key", E2E_KEY)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(
            state["keys"],
            {DEFAULT_KEY: [[DECRYPT_ROLE, IMAGE_MEMBER]], E2E_KEY: [[DECRYPT_ROLE, POOL_WIDE]]},
        )
        key_calls = [c for c in self.mutating_calls() if c[:2] == ["kms", "keys"]]
        self.assertTrue(key_calls)
        self.assertEqual({c[3] for c in key_calls}, {E2E_KEY})
        self.assertIn(f"export GCP_KMS_KEY={KEY_RESOURCE}{E2E_KEY}", proc.stdout)

    def test_digest_on_another_key_leaves_the_default_key_open_as_it_was(self):
        # The option names the one key that the run may change, in both modes.
        proc, state = self.run_script(state_as_found_on_2026_12_03(), DIGEST, "--key", "second-key")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(
            state["keys"],
            {DEFAULT_KEY: [[DECRYPT_ROLE, POOL_WIDE]], "second-key": [[DECRYPT_ROLE, IMAGE_MEMBER]]},
        )

    def test_unexpected_argument_fails_before_any_change(self):
        proc, _ = self.run_script(fresh_state(), DIGEST, "--allow-broad-binding")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("unexpected argument '--allow-broad-binding'", proc.stderr)
        self.assertEqual(self.mutating_calls(), [])

    def test_key_option_without_a_name_fails_before_any_change(self):
        proc, _ = self.run_script(fresh_state(), DIGEST, "--key")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("--key needs a key name", proc.stderr)
        self.assertEqual(self.mutating_calls(), [])

    def test_bad_key_name_fails_before_any_change(self):
        for name in ("", "has space", "a/b", "x" * 64):
            proc, _ = self.run_script(fresh_state(), DIGEST, "--key", name)
            self.assertNotEqual(proc.returncode, 0, name)
            self.assertIn("--key must be", proc.stderr)
            self.assertEqual(self.mutating_calls(), [])


# Tools that the end-to-end scripts may really run in the tests below. Anything
# else they call (docker, cargo, git, curl, ssh) is "command not found", so a test
# can build, start or reach nothing.
SANDBOX_TOOLS = (
    "bash env cat tee grep sed awk date mkdir rm cp mv ln readlink dirname basename "
    "head tail tr cut sort wc du mktemp openssl sha256sum timeout jq"
).split()
SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin"
# What package_model.sh needs from the Python it runs.
PACKAGING_PROBE = (
    "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K;"
    "from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305;"
    "K.generate().private_bytes_raw()"
)


class EndToEndScriptsTest(unittest.TestCase):
    """A test run must not change who may use the key of a production setup.

    Each end-to-end script runs, as far as the fake cloud lets it, in a project
    whose default key was pinned to one image digest before, with a .env.gcp
    that names that key, as `ephemeralml gcp setup-kms` leaves it.
    """

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="gcp-e2e-test-"))
        repo = self.tmp / "repo"
        (repo / "scripts" / "lib").mkdir(parents=True)
        shutil.copytree(GCP_SCRIPTS, repo / "scripts" / "gcp")
        shutil.copy(UI_LIB, repo / "scripts" / "lib" / "ui.sh")
        model = repo / "test_assets" / "minilm"
        model.mkdir(parents=True)
        (model / "config.json").write_text("{}")
        (model / "tokenizer.json").write_text("{}")
        (model / "model.safetensors").write_bytes(b"not a model, only bytes to encrypt")
        default_key = KEY_RESOURCE + DEFAULT_KEY
        (repo / ".env.gcp").write_text(
            f'export EPHEMERALML_GCP_PROJECT="{PROJECT}"\n'
            f'export EPHEMERALML_GCS_BUCKET="{BUCKET}"\n'
            f'export EPHEMERALML_GCP_KMS_KEY="{default_key}"\n'
            f'export EPHEMERALML_GCP_WIP_AUDIENCE="{WIP_AUDIENCE}"\n'
            f'export GCP_BUCKET="{BUCKET}"\n'
            f'export GCP_KMS_KEY="{default_key}"\n'
            f'export GCP_WIP_AUDIENCE="{WIP_AUDIENCE}"\n'
        )
        bindir = self.tmp / "bin"
        bindir.mkdir()
        fake = bindir / "gcloud"
        fake.write_text(FAKE_GCLOUD)
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        sleep = bindir / "sleep"
        sleep.write_text("#!/usr/bin/env bash\nexit 0\n")
        sleep.chmod(sleep.stat().st_mode | stat.S_IEXEC)
        # The Python of this test run, with the packages it sees.
        python = bindir / "python3"
        python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        python.chmod(python.stat().st_mode | stat.S_IEXEC)
        for tool in SANDBOX_TOOLS:
            real = shutil.which(tool, path=SYSTEM_PATH)
            if real:
                (bindir / tool).symlink_to(real)
        self.repo = repo
        self.state_file = self.tmp / "state.json"
        self.log_file = self.tmp / "calls.jsonl"
        self.env = {
            "PATH": str(bindir),
            "HOME": str(self.tmp),
            "PYTHONUSERBASE": site.getuserbase(),
            "FAKE_GCLOUD_STATE": str(self.state_file),
            "FAKE_GCLOUD_LOG": str(self.log_file),
        }
        probe = subprocess.run(["python3", "-c", PACKAGING_PROBE], env=self.env, capture_output=True)
        if probe.returncode != 0:
            reason = "package_model.sh needs the Python package 'cryptography', 40 or newer"
            shutil.rmtree(self.tmp)
            if os.environ.get("CI"):
                self.fail(reason)
            self.skipTest(reason)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_in_repo(self, script, *args):
        proc = subprocess.run(
            ["bash", str(self.repo / "scripts" / "gcp" / script), *args],
            env=self.env, cwd=self.repo, capture_output=True, text=True, timeout=300,
        )
        return proc, json.loads(self.state_file.read_text())

    def calls(self):
        return [json.loads(line) for line in self.log_file.read_text().splitlines() if line]

    def check_script(self, script, *args):
        self.state_file.write_text(json.dumps(fresh_state()))
        self.log_file.write_text("")
        proc, pinned = self.run_in_repo("setup_kms.sh", PROJECT, "us-central1", DIGEST)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(pinned["keys"], {DEFAULT_KEY: [[DECRYPT_ROLE, IMAGE_MEMBER]]})

        self.log_file.write_text("")
        proc, state = self.run_in_repo(script, "--project", PROJECT, *args)
        out = proc.stdout + proc.stderr
        calls = self.calls()

        # The fake cloud starts no machine, so the run as a whole fails. It has to
        # get through the key setup and the packaging first, or the checks below
        # would say nothing.
        self.assertNotEqual(proc.returncode, 0, out)
        self.assertIn("=== Setup Complete ===", out)
        self.assertIn("=== Packaging Complete ===", out)

        # The model folder is new, so the packaging has just made the signing key.
        # The script has to hand its public key on, or the server refuses the manifest.
        made = re.search(r"Public key \(EPHEMERALML_MODEL_SIGNING_PUBKEY\): ([0-9a-f]{64})", out)
        self.assertIsNotNone(made, out)
        self.assertIn(f"Signing pubkey: {made.group(1)}", out)

        self.assertEqual(state["keys"][DEFAULT_KEY], [[DECRYPT_ROLE, IMAGE_MEMBER]], out)
        self.assertEqual(state["keys"][E2E_KEY], [[DECRYPT_ROLE, POOL_WIDE]], out)

        default_key = re.compile(r"\b" + re.escape(DEFAULT_KEY) + r"(?![\w-])")
        for call in calls:
            for arg in call:
                self.assertIsNone(default_key.search(arg), call)
                self.assertNotIn("models/minilm", arg, call)

        wraps = [c for c in calls if c[:2] == ["kms", "encrypt"]]
        self.assertTrue(wraps, out)
        for call in wraps:
            self.assertIn(f"--key={KEY_RESOURCE}{E2E_KEY}", call)
        self.assertEqual(len(state["uploads"]), 5, out)
        for target in state["uploads"]:
            self.assertTrue(target.startswith(f"gs://{BUCKET}/models/e2e-minilm/"), target)
        return proc, calls

    def test_kms_e2e_script_leaves_the_default_key_alone(self):
        self.check_script("e2e_kms_test.sh")

    def test_golden_path_script_leaves_the_default_key_alone(self):
        _, calls = self.check_script("mvp_gpu_e2e.sh", "--cpu-only")
        # This script goes on after a failed step, as far as asking for machines.
        machines = [c for c in calls if c[:3] == ["compute", "instances", "create"]]
        self.assertTrue(machines)
        for call in machines:
            metadata = next(a for a in call if a.startswith("--metadata="))
            self.assertIn("EPHEMERALML_GCP_MODEL_PREFIX=models/e2e-minilm", metadata)


if __name__ == "__main__":
    unittest.main(verbosity=2)
