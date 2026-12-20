"""Tests for scripts/populate_secrets.py (no AWS account: botocore's Stubber checks every request against the real
Secrets Manager and STS API models and answers it).

    python3 -m unittest discover -s scripts/tests -v      (needs boto3)
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

import botocore.session
from botocore.stub import Stubber

SCRIPTS = Path(__file__).resolve().parents[1]
REPOSITORY = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))

import populate_secrets as ps  # noqa: E402

NONPROD_ID = "111111111111"
PROD_ID = "222222222222"
REGION = "ap-southeast-2"
VERSION = "00000000-0000-4000-8000-000000000001"
# A fake key, assembled from pieces so that secret scanners do not take this file for one holding a real key.
KEY_KIND = "RSA " + "PRIVATE KEY-----"
PEM = f"-----BEGIN {KEY_KIND}\nMIIEsecretPEMbodyVALUE\n-----END {KEY_KIND}"
# Distinctive values: a test fails if any of them shows up in the output.
SECRET_VALUES = (
    "sk-NEW-openai-VALUE", "dg-NEW-deepgram-VALUE", "lk-NEW-key-VALUE", "lk-NEW-secret-VALUE", "old-openai-VALUE",
    "dg-current-VALUE", "el-current-VALUE", "glc-TOKEN-VALUE", "MIIEsecretPEMbodyVALUE",
)


def arn(secret_id: str) -> str:
    return f"arn:aws:secretsmanager:{REGION}:{NONPROD_ID}:secret:{secret_id}-AbCdEf"


class Aws:
    """Stubbed STS and Secrets Manager clients."""

    def __init__(self) -> None:
        session = botocore.session.get_session()
        credentials = {"region_name": REGION, "aws_access_key_id": "testing", "aws_secret_access_key": "testing"}
        self.sts = session.create_client("sts", **credentials)
        self.sm = session.create_client("secretsmanager", **credentials)
        self.sts_stub = Stubber(self.sts)
        self.sm_stub = Stubber(self.sm)

    def __enter__(self) -> Aws:
        self.sts_stub.activate()
        self.sm_stub.activate()
        return self

    def __exit__(self, *exc: object) -> None:
        self.sts_stub.deactivate()
        self.sm_stub.deactivate()

    def caller(self, account: str = NONPROD_ID) -> None:
        self.sts_stub.add_response(
            "get_caller_identity",
            {"UserId": "AROAEXAMPLE:admin", "Account": account,
             "Arn": f"arn:aws:sts::{account}:assumed-role/AWSReservedSSO_AdministratorAccess_0123/admin"},
            {},
        )

    def existing(self, secret_id: str, current: dict | None) -> None:
        """A secret Terraform created; current=None means it has no value yet."""
        description = {"ARN": arn(secret_id), "Name": secret_id}
        self.sm_stub.add_response("describe_secret", description, {"SecretId": secret_id})
        if current is None:
            self.sm_stub.add_client_error(
                "get_secret_value", service_error_code="ResourceNotFoundException",
                service_message="Secrets Manager can't find the specified secret value for staging label: AWSCURRENT",
                http_status_code=400, expected_params={"SecretId": secret_id},
            )
        else:
            self.sm_stub.add_response(
                "get_secret_value",
                {"ARN": arn(secret_id), "Name": secret_id, "VersionId": VERSION, "SecretString": json.dumps(current)},
                {"SecretId": secret_id},
            )

    def absent(self, secret_id: str) -> None:
        self.sm_stub.add_client_error(
            "describe_secret", service_error_code="ResourceNotFoundException",
            service_message="Secrets Manager can't find the specified secret.", http_status_code=400,
            expected_params={"SecretId": secret_id},
        )

    def put(self, secret_id: str, value: dict) -> None:
        self.sm_stub.add_response(
            "put_secret_value", {"ARN": arn(secret_id), "Name": secret_id, "VersionId": VERSION},
            {"SecretId": secret_id, "SecretString": json.dumps(value)},
        )

    def done(self) -> None:
        self.sts_stub.assert_no_pending_responses()
        self.sm_stub.assert_no_pending_responses()


class Case(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)

    def file(self, body: str, account_id: str = NONPROD_ID, name: str = "values.toml") -> Path:
        path = self.dir / name
        path.write_text(f'[nonprod]\naccount_id = "{account_id}"\nregion = ""\n{body}', encoding="utf-8")
        if os.name == "posix":
            path.chmod(0o600)
        return path

    def run_script(self, path: Path, aws: Aws, **options: object) -> tuple[int, str]:
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            status = ps.execute(ps.load_values(path, "nonprod"), aws.sts, aws.sm, **options)
        return status, output.getvalue()

    def assert_no_values(self, text: str) -> None:
        for value in SECRET_VALUES:
            self.assertNotIn(value, text)


class ReferenceAndSchema(unittest.TestCase):
    """The committed reference file, the script's schema and Terraform agree; no values are committed."""

    def test_reference_lists_every_secret_and_key_with_empty_values(self) -> None:
        reference = tomllib.loads((SCRIPTS / "secrets.example.toml").read_text(encoding="utf-8"))
        self.assertEqual(set(reference), set(ps.ACCOUNT_ENVIRONMENTS))
        for account, table in reference.items():
            self.assertEqual(table["account_id"], "")
            self.assertEqual(table["region"], "")
            secrets = {name: entry for name, entry in table.items() if isinstance(entry, dict)}
            expected = ps.secrets_for(account)
            self.assertEqual(list(secrets), list(expected), account)
            for secret_id, entry in secrets.items():
                keys = {key.removesuffix(ps.FILE_SUFFIX) for key in entry}
                self.assertEqual(keys, set(expected[secret_id]), secret_id)
                self.assertTrue(all(value == "" for value in entry.values()), f"{secret_id} has a value")

    def test_reference_loads_as_nothing_to_write(self) -> None:
        for account in ps.ACCOUNT_ENVIRONMENTS:
            with self.assertRaisesRegex(ps.InputError, "account_id"):  # empty account_id is the only complaint
                ps.load_values(SCRIPTS / "secrets.example.toml", account)

    @staticmethod
    def terraform_map(path: Path, name: str) -> dict[str, list[str]]:
        text = path.read_text(encoding="utf-8")
        block = re.search(rf"\n(\s*){name} = \{{\n(.*?)\n\1\}}", text, re.S)
        assert block, f"{name} not found in {path}"
        entries = {}
        for line in block.group(2).splitlines():
            match = re.match(r'\s*([a-z][a-z-]*)\s*=\s*"[^"{]*(?:\{([A-Za-z_, ]+)\})?[^"]*"', line)
            if match:
                entries[match.group(1)] = [key.strip() for key in (match.group(2) or "").split(",") if key.strip()]
        return entries

    def test_schema_matches_terraform(self) -> None:
        environment = self.terraform_map(REPOSITORY / "modules/app-environment/main.tf", "external_secrets")
        self.assertEqual(environment, {name: list(keys) for name, keys in ps.ENVIRONMENT_SECRETS.items()})
        platform = self.terraform_map(REPOSITORY / "modules/eks-platform/main.tf", "platform_secrets")
        self.assertEqual(platform, {name: list(keys) for name, keys in ps.PLATFORM_SECRETS.items()})
        generated = self.terraform_map(REPOSITORY / "modules/app-environment/main.tf", "generated_secrets")
        self.assertEqual(set(generated) | {"endpoints"}, set(ps.GENERATED_SECRETS))

    def test_environments_match_the_data_layers(self) -> None:
        for account, environments in ps.ACCOUNT_ENVIRONMENTS.items():
            layers = {path.name.removeprefix("data-") for path in (REPOSITORY / "live" / account).glob("data-*")}
            self.assertEqual(layers, set(environments), account)

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_filled_copies_are_git_ignored_and_the_reference_is_not(self) -> None:
        def ignored(name: str) -> bool:
            result = subprocess.run(["git", "check-ignore", "--no-index", "-q", name], cwd=REPOSITORY, check=False)
            return result.returncode == 0

        for name in ("voiceai-secrets.toml", "secrets.toml", "scripts/secrets.nonprod.toml", "secrets.dev.env"):
            self.assertTrue(ignored(name), name)
        self.assertFalse(ignored("scripts/secrets.example.toml"))


class ReadingTheFile(Case):
    """Parsing and validating the values file (before any AWS call)."""

    def test_reads_account_settings_and_only_non_empty_values(self) -> None:
        path = self.file(
            '[nonprod."voiceai/dev/providers"]\nOPENAI_API_KEY = "  sk-NEW-openai-VALUE  "\nDEEPGRAM_API_KEY = ""\n'
            'ELEVEN_API_KEY = "   "\n'
            '[nonprod."voiceai/qa/livekit"]\nLIVEKIT_API_KEY = ""\nLIVEKIT_API_SECRET = ""\n'
            '[nonprod."voiceai/platform/argocd-repository"]\nGITHUB_APP_ID = 123456\n'
        )
        values = ps.load_values(path, "nonprod")
        self.assertEqual(values.account_id, NONPROD_ID)
        self.assertIsNone(values.region)
        self.assertEqual(values.secrets, {
            "voiceai/platform/argocd-repository": {"GITHUB_APP_ID": "123456"},
            "voiceai/dev/providers": {"OPENAI_API_KEY": "sk-NEW-openai-VALUE"},
        })

    def test_region_from_the_file(self) -> None:
        path = self.dir / "r.toml"
        path.write_text(f'[nonprod]\naccount_id = "{NONPROD_ID}"\nregion = "eu-west-1"\n', encoding="utf-8")
        self.assertEqual(ps.load_values(path, "nonprod").region, "eu-west-1")

    def test_rejects_unknown_generated_and_foreign_secrets_and_keys_without_values(self) -> None:
        path = self.file(
            '[nonprod."voiceai/dev/app"]\nJWT_SECRET = "sk-NEW-openai-VALUE"\n'
            '[nonprod."voiceai/production/providers"]\nOPENAI_API_KEY = "dg-NEW-deepgram-VALUE"\n'
            '[nonprod."voiceai/dev/livekt"]\nLIVEKIT_API_KEY = "lk-NEW-key-VALUE"\n'
            '[nonprod."voiceai/dev/livekit"]\nLIVEKIT_APIKEY = "lk-NEW-secret-VALUE"\n'
            '[nonprod."voiceai/dev/providers"]\nOPENAI_API_KEY = true\n'
            '[surprise]\nx = "glc-TOKEN-VALUE"\n'
        )
        with self.assertRaises(ps.InputError) as caught:
            ps.load_values(path, "nonprod")
        message = str(caught.exception)
        self.assertIn('"voiceai/dev/app": generated by Terraform', message)
        self.assertIn('"voiceai/production/providers": belongs to the [production] table', message)
        self.assertIn('"voiceai/dev/livekt" in [nonprod]: not a secret this script writes', message)
        self.assertIn("voiceai/dev/livekit: unknown key LIVEKIT_APIKEY", message)
        self.assertIn("OPENAI_API_KEY must be a quoted string", message)
        self.assertIn("unknown top-level entries surprise", message)
        self.assert_no_values(message)

    def test_rejects_a_missing_table_and_a_bad_account_id(self) -> None:
        with self.assertRaisesRegex(ps.InputError, r"no \[production\] table"):
            ps.load_values(self.file(""), "production")
        with self.assertRaisesRegex(ps.InputError, "12-digit"):
            ps.load_values(self.file("", account_id="12345"), "nonprod")

    def test_invalid_toml_is_reported_without_content(self) -> None:
        path = self.dir / "broken.toml"
        path.write_text('[nonprod]\nOPENAI_API_KEY = "sk-NEW-openai-VALUE\n', encoding="utf-8")
        with self.assertRaisesRegex(ps.InputError, "not valid TOML") as caught:
            ps.load_values(path, "nonprod")
        self.assert_no_values(str(caught.exception))

    def test_value_shapes(self) -> None:
        cases = {
            '[nonprod."voiceai/dev/grafana-cloud"]\nGRAFANA_CLOUD_OTLP_ENDPOINT = "http://glc-TOKEN-VALUE"\n':
                "GRAFANA_CLOUD_OTLP_ENDPOINT must be an https:// URL",
            '[nonprod."voiceai/dev/grafana-cloud"]\nGRAFANA_CLOUD_INSTANCE_ID = "glc-TOKEN-VALUE"\n':
                "GRAFANA_CLOUD_INSTANCE_ID must be the numeric instance id",
            '[nonprod."voiceai/platform/argocd-repository"]\nGITHUB_APP_INSTALLATION_ID = "x1"\n':
                "GITHUB_APP_INSTALLATION_ID must be the numeric installation id",
            '[nonprod."voiceai/platform/argocd-repository"]\nGITHUB_APP_PRIVATE_KEY = "MIIEsecretPEMbodyVALUE"\n':
                "GITHUB_APP_PRIVATE_KEY must be a PEM private key",
            '[nonprod."voiceai/dev/providers"]\nOPENAI_API_KEY = """sk-NEW-openai-VALUE\nsecond"""\n':
                "OPENAI_API_KEY must be a single line",
        }
        for body, expected in cases.items():
            with self.subTest(expected), self.assertRaises(ps.InputError) as caught:
                ps.load_values(self.file(body), "nonprod")
            self.assertIn(expected, str(caught.exception))
            self.assert_no_values(str(caught.exception))

    def test_multi_line_pem_and_key_file(self) -> None:
        (self.dir / "app.pem").write_text(PEM + "\n", encoding="utf-8")
        path = self.file(
            f"[nonprod.\"voiceai/platform/argocd-repository\"]\nGITHUB_APP_PRIVATE_KEY = '''\n{PEM}\n'''\n"
            '[nonprod."voiceai/platform/argocd-notifications"]\nGITHUB_APP_PRIVATE_KEY = ""\n'
            'GITHUB_APP_PRIVATE_KEY_FILE = "app.pem"\n'
        )
        secrets = ps.load_values(path, "nonprod").secrets
        self.assertEqual(secrets["voiceai/platform/argocd-repository"]["GITHUB_APP_PRIVATE_KEY"], PEM)
        self.assertEqual(secrets["voiceai/platform/argocd-notifications"]["GITHUB_APP_PRIVATE_KEY"], PEM)

    def test_key_file_errors(self) -> None:
        (self.dir / "app.pem").write_text(PEM, encoding="utf-8")
        both = self.file(
            f"[nonprod.\"voiceai/platform/argocd-repository\"]\nGITHUB_APP_PRIVATE_KEY = '''{PEM}'''\n"
            'GITHUB_APP_PRIVATE_KEY_FILE = "app.pem"\n'
        )
        with self.assertRaisesRegex(ps.InputError, "both GITHUB_APP_PRIVATE_KEY and GITHUB_APP_PRIVATE_KEY_FILE"):
            ps.load_values(both, "nonprod")
        missing = self.file(
            '[nonprod."voiceai/platform/argocd-repository"]\nGITHUB_APP_PRIVATE_KEY_FILE = "nope.pem"\n',
            name="missing.toml",
        )
        with self.assertRaisesRegex(ps.InputError, "cannot read .*nope.pem"):
            ps.load_values(missing, "nonprod")

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_warns_about_a_file_other_users_can_read(self) -> None:
        path = self.file("")
        self.assertFalse(ps.readable_by_others(path))
        path.chmod(0o644)
        self.assertTrue(ps.readable_by_others(path))


class Writing(Case):
    """Account check, merge, skip, idempotence, confirmation; never a value in the output."""

    PROVIDERS = "voiceai/dev/providers"
    LIVEKIT = "voiceai/dev/livekit"

    def test_merges_the_filled_keys_into_the_current_value(self) -> None:
        path = self.file(
            f'[nonprod."{self.PROVIDERS}"]\nOPENAI_API_KEY = "sk-NEW-openai-VALUE"\nDEEPGRAM_API_KEY = ""\n'
            'ELEVEN_API_KEY = "el-current-VALUE"\n'
        )
        current = {"OPENAI_API_KEY": "old-openai-VALUE", "DEEPGRAM_API_KEY": "dg-current-VALUE",
                   "ELEVEN_API_KEY": "el-current-VALUE"}
        with Aws() as aws:
            aws.caller()
            aws.existing(self.PROVIDERS, current)
            aws.put(self.PROVIDERS, {**current, "OPENAI_API_KEY": "sk-NEW-openai-VALUE"})
            status, output = self.run_script(path, aws, assume_yes=True)
            aws.done()
        self.assertEqual(status, 0)
        self.assertIn(f"write      {self.PROVIDERS}: change OPENAI_API_KEY", output)
        self.assertIn(f"wrote {self.PROVIDERS}", output)
        self.assert_no_values(output)

    def test_first_values_skipped_secrets_and_still_empty_keys(self) -> None:
        path = self.file(
            f'[nonprod."{self.LIVEKIT}"]\nLIVEKIT_API_KEY = "lk-NEW-key-VALUE"\nLIVEKIT_API_SECRET = ""\n'
            '[nonprod."voiceai/qa/livekit"]\nLIVEKIT_API_KEY = "lk-NEW-key-VALUE"\n'
            '[nonprod."voiceai/staging/livekit"]\nLIVEKIT_API_KEY = ""\nLIVEKIT_API_SECRET = ""\n'
        )
        with Aws() as aws:
            aws.caller()
            aws.existing(self.LIVEKIT, None)  # created by Terraform, no value yet
            aws.absent("voiceai/qa/livekit")  # data-qa not applied yet
            aws.put(self.LIVEKIT, {"LIVEKIT_API_KEY": "lk-NEW-key-VALUE"})
            status, output = self.run_script(path, aws, assume_yes=True)
            aws.done()  # nothing was asked about voiceai/staging/livekit (all values empty)
        self.assertEqual(status, 0)
        self.assertIn(f"{self.LIVEKIT}: set LIVEKIT_API_KEY; still empty: LIVEKIT_API_SECRET", output)
        self.assertIn("skip       voiceai/qa/livekit: does not exist yet", output)
        self.assertIn("voiceai/staging/livekit", output.split("no values in the file")[1])
        self.assert_no_values(output)

    def test_unchanged_values_write_nothing(self) -> None:
        path = self.file(f'[nonprod."{self.LIVEKIT}"]\nLIVEKIT_API_KEY = "lk-NEW-key-VALUE"\n')
        with Aws() as aws:
            aws.caller()
            current = {"LIVEKIT_API_KEY": "lk-NEW-key-VALUE", "LIVEKIT_API_SECRET": "lk-NEW-secret-VALUE"}
            aws.existing(self.LIVEKIT, current)
            status, output = self.run_script(path, aws, assume_yes=True)
            aws.done()
        self.assertEqual(status, 0)
        self.assertIn(f"unchanged  {self.LIVEKIT}: already up to date", output)
        self.assertIn("Nothing to write.", output)

    def test_wrong_account_stops_before_secrets_manager(self) -> None:
        path = self.file(f'[nonprod."{self.LIVEKIT}"]\nLIVEKIT_API_KEY = "lk-NEW-key-VALUE"\n')
        with Aws() as aws:
            aws.caller(PROD_ID)
            with self.assertRaisesRegex(ps.AwsError, f"credentials are for account {PROD_ID}.*refusing"):
                self.run_script(path, aws, assume_yes=True)
            aws.done()  # no Secrets Manager call was made (the Stubber would have failed on one)

    def test_dry_run_and_declined_confirmation_write_nothing(self) -> None:
        path = self.file(f'[nonprod."{self.LIVEKIT}"]\nLIVEKIT_API_KEY = "lk-NEW-key-VALUE"\n')
        for options, expected_status, expected_text in (
            ({"dry_run": True}, 0, "Dry run: 1 secret(s) would be written"),
            ({"confirm": lambda prompt: False}, 1, "Aborted: nothing written."),
        ):
            with self.subTest(options), Aws() as aws:
                aws.caller()
                aws.existing(self.LIVEKIT, {})
                status, output = self.run_script(path, aws, **options)
                aws.done()  # no put_secret_value was queued: a write would have failed the test
                self.assertEqual(status, expected_status)
                self.assertIn(expected_text, output)

    def test_confirmation_prompt_and_no_terminal(self) -> None:
        path = self.file(f'[nonprod."{self.LIVEKIT}"]\nLIVEKIT_API_KEY = "lk-NEW-key-VALUE"\n')
        prompts: list[str] = []
        with Aws() as aws:
            aws.caller()
            aws.existing(self.LIVEKIT, {})
            aws.put(self.LIVEKIT, {"LIVEKIT_API_KEY": "lk-NEW-key-VALUE"})
            status, _ = self.run_script(path, aws, confirm=lambda prompt: prompts.append(prompt) or True)
            aws.done()
        self.assertEqual(status, 0)
        self.assertEqual(prompts, [f"Write 1 secret(s) to account {NONPROD_ID}? Type yes to continue: "])
        with mock.patch.object(sys.stdin, "isatty", return_value=False), \
                self.assertRaisesRegex(ps.InputError, "no terminal"):
            ps.ask("?")

    def test_a_secret_scheduled_for_deletion_stops_the_run(self) -> None:
        path = self.file(f'[nonprod."{self.LIVEKIT}"]\nLIVEKIT_API_KEY = "lk-NEW-key-VALUE"\n')
        with Aws() as aws:
            aws.caller()
            aws.sm_stub.add_response(
                "describe_secret",
                {"ARN": arn(self.LIVEKIT), "Name": self.LIVEKIT, "DeletedDate": "2026-12-19T00:00:00Z"},
                {"SecretId": self.LIVEKIT},
            )
            with self.assertRaisesRegex(ps.AwsError, "scheduled for deletion"):
                self.run_script(path, aws, assume_yes=True)


class CommandLine(Case):
    """Exit codes of main() for input problems (no AWS call is reached)."""

    def test_invalid_file_exits_2_without_values_in_the_output(self) -> None:
        path = self.file('[nonprod."voiceai/dev/providers"]\nOPENAI_APIKEY = "sk-NEW-openai-VALUE"\n')
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            status = ps.main([str(path), "--account", "nonprod", "--yes"])
        self.assertEqual(status, 2)
        self.assertIn("error: voiceai/dev/providers: unknown key OPENAI_APIKEY", output.getvalue())
        self.assert_no_values(output.getvalue())

    def test_no_region_exits_2(self) -> None:
        path = self.file(f'[nonprod."{Writing.LIVEKIT}"]\nLIVEKIT_API_KEY = "lk-NEW-key-VALUE"\n')
        empty = self.dir / "empty-aws-config"
        empty.write_text("", encoding="utf-8")
        environment = {"AWS_CONFIG_FILE": str(empty), "AWS_SHARED_CREDENTIALS_FILE": str(empty)}
        output = io.StringIO()
        with mock.patch.dict(os.environ, environment, clear=False), contextlib.redirect_stderr(output):
            for variable in ("AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE"):
                os.environ.pop(variable, None)
            status = ps.main([str(path), "--account", "nonprod"])
        self.assertEqual(status, 2)
        self.assertIn("no AWS region", output.getvalue())


if __name__ == "__main__":
    unittest.main()
