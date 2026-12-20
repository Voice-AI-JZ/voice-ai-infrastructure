#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["boto3>=1.34"]
# ///
"""Write externally issued credentials into the Secrets Manager secrets that Terraform created.

    python3 scripts/populate_secrets.py <values.toml> --account nonprod|production
                                        [--profile NAME] [--region REGION] [--dry-run] [--yes]

<values.toml> is your filled copy of scripts/secrets.example.toml, kept outside every repository (for example
~/secure/voiceai-secrets.toml, mode 600). For the selected account the script

1. validates the whole file: only the externally issued secrets of that account and their known keys are accepted,
   and an empty value means "leave this key as it is";
2. checks with STS that your credentials belong to the account_id written in the file;
3. reads the current value of every secret that has at least one value in the file, merges the new values in and
   prints the plan (secret IDs and key names, never values);
4. after you type "yes" (or with --yes) writes a new version of each secret that changes.

Terraform creates the secrets and generates the internal ones (JWT, database, Redis, smoke account); this script never
creates a secret and refuses the generated ones. A secret whose layer is not applied yet is skipped, so the same
command can be repeated after each layer. Requirements: Python 3.11+ and boto3 (`sudo apt-get install python3-boto3`,
or `uv run scripts/populate_secrets.py …`). AWS permissions: secretsmanager:DescribeSecret, GetSecretValue and
PutSecretValue, kms:Decrypt and kms:GenerateDataKey on the secrets' keys (the account's administrator role has them).

Exit status: 0 done or nothing to do, 1 AWS error or aborted, 2 invalid input or usage.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError
except ImportError:  # reported by main(); --help and the file checks work without boto3
    boto3 = None

    class BotoCoreError(Exception):  # type: ignore[no-redef]
        """Stand-in so the except clauses stay valid without botocore."""

    class ClientError(Exception):  # type: ignore[no-redef]
        """Stand-in so the except clauses stay valid without botocore."""


# ---------- what this script may write (mirrors Terraform; scripts/tests compares both) ----------
GITHUB_APP_KEYS = ("GITHUB_APP_ID", "GITHUB_APP_INSTALLATION_ID", "GITHUB_APP_PRIVATE_KEY")
GRAFANA_CLOUD_KEYS = ("GRAFANA_CLOUD_OTLP_ENDPOINT", "GRAFANA_CLOUD_INSTANCE_ID", "GRAFANA_CLOUD_API_TOKEN")

# voiceai/platform/<name>: modules/eks-platform, local.platform_secrets
PLATFORM_SECRETS: dict[str, tuple[str, ...]] = {
    "argocd-repository": GITHUB_APP_KEYS,
    "argocd-notifications": GITHUB_APP_KEYS,
    "grafana-cloud": GRAFANA_CLOUD_KEYS,
}
# voiceai/<environment>/<name>: modules/app-environment, local.external_secrets
ENVIRONMENT_SECRETS: dict[str, tuple[str, ...]] = {
    "livekit": ("LIVEKIT_API_KEY", "LIVEKIT_API_SECRET"),
    "providers": ("OPENAI_API_KEY", "DEEPGRAM_API_KEY", "ELEVEN_API_KEY"),
    "grafana-cloud": GRAFANA_CLOUD_KEYS,
}
# Written by Terraform only (modules/app-environment: local.generated_secrets and endpoints).
GENERATED_SECRETS = ("app", "database-app", "database-migrator", "redis", "smoke", "endpoints")
# Environments per account: the data-<environment> layers under live/<account>/.
ACCOUNT_ENVIRONMENTS: dict[str, tuple[str, ...]] = {
    "nonprod": ("dev", "qa", "staging"),
    "production": ("production",),
}
ACCOUNT_SETTINGS = ("account_id", "region")
FILE_SUFFIX = "_FILE"  # KEY_FILE = "path" reads KEY from a file (the GitHub App .pem)
MULTI_LINE_KEYS = ("GITHUB_APP_PRIVATE_KEY",)


def _digits(value: str) -> bool:
    return value.isascii() and value.isdigit()


def _pem_private_key(value: str) -> bool:
    lines = value.splitlines()
    return (
        len(lines) >= 3
        and lines[0].startswith("-----BEGIN ")
        and lines[0].endswith("PRIVATE KEY-----")
        and lines[-1].startswith("-----END ")
        and lines[-1].endswith("PRIVATE KEY-----")
    )


def _https_url(value: str) -> bool:
    return value.startswith("https://") and len(value) > len("https://") and not any(c.isspace() for c in value)


# Shape checks for the values whose format is known (messages never contain the value).
VALUE_CHECKS: dict[str, tuple[Callable[[str], bool], str]] = {
    "GITHUB_APP_ID": (_digits, "must be the numeric App ID"),
    "GITHUB_APP_INSTALLATION_ID": (_digits, "must be the numeric installation id"),
    "GITHUB_APP_PRIVATE_KEY": (_pem_private_key, "must be a PEM private key (-----BEGIN … PRIVATE KEY----- lines)"),
    "GRAFANA_CLOUD_OTLP_ENDPOINT": (_https_url, "must be an https:// URL"),
    "GRAFANA_CLOUD_INSTANCE_ID": (_digits, "must be the numeric instance id"),
}


def secrets_for(account: str) -> dict[str, tuple[str, ...]]:
    """Secret ID -> keys of every externally issued secret of the account (platform first, then environments)."""
    result = {f"voiceai/platform/{name}": keys for name, keys in PLATFORM_SECRETS.items()}
    for environment in ACCOUNT_ENVIRONMENTS[account]:
        result.update({f"voiceai/{environment}/{name}": keys for name, keys in ENVIRONMENT_SECRETS.items()})
    return result


class InputError(Exception):
    """Invalid values file or usage. Messages name tables, secret IDs and keys, never values."""


class AwsError(Exception):
    """Wrong account or an AWS state the script cannot handle."""


@dataclass
class Values:
    """The non-empty values of one account table, ready to merge."""

    account: str
    account_id: str
    region: str | None
    secrets: dict[str, dict[str, str]]  # secret ID -> key -> value, in the order of secrets_for()


@dataclass
class Step:
    """What happens to one secret. `value` is the merged value to write; it is never printed."""

    secret_id: str
    status: str  # "write" | "unchanged" | "absent"
    new: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)
    unset: list[str] = field(default_factory=list)
    value: dict[str, Any] | None = field(default=None, repr=False)


# ---------- reading the file ----------
def _rejection(secret_id: str, account: str, expected: dict[str, tuple[str, ...]]) -> str:
    parts = secret_id.split("/")
    if len(parts) == 3 and parts[0] == "voiceai":
        scope, name = parts[1], parts[2]
        if scope != "platform" and name in GENERATED_SECRETS:
            return f'"{secret_id}": generated by Terraform, never set by hand; remove it from [{account}]'
        for other, environments in ACCOUNT_ENVIRONMENTS.items():
            if other != account and scope in environments:
                return f'"{secret_id}": belongs to the [{other}] table, not [{account}]'
    return f'"{secret_id}" in [{account}]: not a secret this script writes (known: {", ".join(expected)})'


def _check(key: str, value: str) -> str | None:
    if key not in MULTI_LINE_KEYS and ("\n" in value or "\r" in value):
        return "must be a single line"
    check = VALUE_CHECKS.get(key)
    if check and not check[0](value):
        return check[1]
    return None


def _secret_values(
    secret_id: str, entry: dict[str, Any], keys: tuple[str, ...], base: Path, errors: list[str]
) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_key, raw_value in entry.items():
        key = raw_key.removesuffix(FILE_SUFFIX)
        from_file = key != raw_key
        if key not in keys:
            errors.append(f"{secret_id}: unknown key {raw_key} (expected {', '.join(keys)})")
            continue
        is_number = isinstance(raw_value, int) and not isinstance(raw_value, bool)
        if not (is_number or isinstance(raw_value, str)):
            errors.append(f'{secret_id}: {raw_key} must be a quoted string ("" to leave it as it is)')
            continue
        value = str(raw_value).strip()
        if not value:
            continue  # empty: keep whatever AWS has
        if from_file:
            path = Path(value).expanduser()
            path = path if path.is_absolute() else base / path
            try:
                value = path.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeDecodeError):
                errors.append(f"{secret_id}: {raw_key}: cannot read {path}")
                continue
            if not value:
                errors.append(f"{secret_id}: {raw_key}: {path} is empty")
                continue
        if key in values:
            errors.append(f"{secret_id}: both {key} and {key}{FILE_SUFFIX} are set; keep one of them")
            continue
        problem = _check(key, value)
        if problem:
            errors.append(f"{secret_id}: {key} {problem}")
            continue
        values[key] = value
    return values


def load_values(path: Path, account: str) -> Values:
    """Parse and validate the whole file before anything touches AWS."""
    try:
        with path.open("rb") as handle:
            document = tomllib.load(handle)
    except OSError as error:
        raise InputError(f"cannot read {path}: {error.strerror}") from None
    except tomllib.TOMLDecodeError as error:  # the message gives line and column, not content
        raise InputError(f"{path} is not valid TOML: {error}") from None

    errors: list[str] = []
    unknown = sorted(set(document) - set(ACCOUNT_ENVIRONMENTS))
    if unknown:
        errors.append(f"unknown top-level entries {', '.join(unknown)} (expected [nonprod] and [production])")
    table = document.get(account)
    if not isinstance(table, dict):
        raise InputError("\n".join([*errors, f"{path} has no [{account}] table"]))

    account_id = table.get("account_id", "")
    if not (isinstance(account_id, str) and len(account_id) == 12 and _digits(account_id)):
        errors.append(f'[{account}] account_id must be the 12-digit AWS account id in quotes, e.g. "111111111111"')
    region = table.get("region", "")
    if not isinstance(region, str):
        errors.append(f'[{account}] region must be a quoted string such as "ap-southeast-2" (or "" for the profile\'s)')
        region = ""

    expected = secrets_for(account)
    collected: dict[str, dict[str, str]] = {}
    for name, entry in table.items():
        if name in ACCOUNT_SETTINGS:
            continue
        if not isinstance(entry, dict):
            errors.append(f'[{account}] unknown setting {name} (secrets are tables: [{account}."voiceai/…"])')
            continue
        if name not in expected:
            errors.append(_rejection(name, account, expected))
            continue
        values = _secret_values(name, entry, expected[name], path.parent, errors)
        if values:
            collected[name] = values
    if errors:
        raise InputError("\n".join(errors))
    ordered = {secret_id: collected[secret_id] for secret_id in expected if secret_id in collected}
    return Values(account, str(account_id), region.strip() or None, ordered)


def readable_by_others(path: Path) -> bool:
    """True when other local users could read the values file (POSIX permissions only)."""
    if os.name != "posix":
        return False
    return bool(path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO))


# ---------- AWS ----------
def _error_code(error: Exception) -> str:
    response = getattr(error, "response", None) or {}
    return str(response.get("Error", {}).get("Code", ""))


def current_value(client: Any, secret_id: str) -> dict[str, Any] | None:
    """The secret's current JSON value; {} when it has none yet; None when the secret does not exist."""
    try:
        description = client.describe_secret(SecretId=secret_id)
    except ClientError as error:
        if _error_code(error) == "ResourceNotFoundException":
            return None
        raise
    if description.get("DeletedDate"):
        raise AwsError(
            f"{secret_id} is scheduled for deletion: restore it "
            f"(aws secretsmanager restore-secret --secret-id {secret_id}) or apply its layer again"
        )
    try:
        response = client.get_secret_value(SecretId=secret_id)
    except ClientError as error:
        if _error_code(error) == "ResourceNotFoundException":  # created by Terraform, no value yet
            return {}
        raise
    text = response.get("SecretString")
    try:
        current = json.loads(text) if text is not None else None
    except json.JSONDecodeError:
        current = None
    if not isinstance(current, dict):
        raise AwsError(f"{secret_id}: the current value is not a JSON object; correct it in the console first")
    return current


def plan(client: Any, values: Values) -> list[Step]:
    expected = secrets_for(values.account)
    steps: list[Step] = []
    for secret_id, wanted in values.secrets.items():
        current = current_value(client, secret_id)
        if current is None:
            steps.append(Step(secret_id, "absent"))
            continue
        merged = {**current, **wanted}
        new = [key for key in wanted if key not in current]
        changed = [key for key in wanted if key in current and current[key] != wanted[key]]
        unset = [key for key in expected[secret_id] if not str(merged.get(key, "")).strip()]
        if new or changed:
            steps.append(Step(secret_id, "write", new, changed, unset, merged))
        else:
            steps.append(Step(secret_id, "unchanged", unset=unset))
    return steps


def describe(step: Step) -> str:
    if step.status == "absent":
        return f"  skip       {step.secret_id}: does not exist yet (apply its Terraform layer, then run this again)"
    if step.status == "unchanged":
        detail = "already up to date"
    else:
        parts = []
        if step.new:
            parts.append("set " + ", ".join(step.new))
        if step.changed:
            parts.append("change " + ", ".join(step.changed))
        detail = "; ".join(parts)
    if step.unset:
        detail += f"; still empty: {', '.join(step.unset)}"
    label = "write" if step.status == "write" else "unchanged"
    return f"  {label:<10} {step.secret_id}: {detail}"


def ask(prompt: str) -> bool:
    """Interactive confirmation; refuses when there is no terminal to ask on."""
    if not sys.stdin.isatty():
        raise InputError("no terminal to confirm on: check the plan with --dry-run, then run again with --yes")
    return input(prompt).strip().lower() == "yes"


def execute(
    values: Values,
    sts: Any,
    secretsmanager: Any,
    *,
    dry_run: bool = False,
    assume_yes: bool = False,
    confirm: Callable[[str], bool] = ask,
) -> int:
    identity = sts.get_caller_identity()
    if identity["Account"] != values.account_id:
        raise AwsError(
            f"your credentials are for account {identity['Account']}, but [{values.account}] account_id is "
            f"{values.account_id}: refusing to continue (sign in with that account's profile)"
        )
    print(f"AWS account {identity['Account']} ({identity['Arn']}), region {secretsmanager.meta.region_name}")
    if not values.secrets:
        print(f"[{values.account}] has no values: nothing to do.")
        return 0

    steps = plan(secretsmanager, values)
    print("Plan (key names only, values are never shown):")
    for step in steps:
        print(describe(step))
    untouched = [secret_id for secret_id in secrets_for(values.account) if secret_id not in values.secrets]
    if untouched:
        print(f"  no values in the file (left as they are): {', '.join(untouched)}")

    writes = [step for step in steps if step.status == "write"]
    if not writes:
        print("Nothing to write.")
        return 0
    if dry_run:
        print(f"Dry run: {len(writes)} secret(s) would be written, nothing was written.")
        return 0
    if not assume_yes and not confirm(
        f"Write {len(writes)} secret(s) to account {values.account_id}? Type yes to continue: "
    ):
        print("Aborted: nothing written.")
        return 1

    written: list[str] = []
    for step in writes:
        try:
            response = secretsmanager.put_secret_value(SecretId=step.secret_id, SecretString=json.dumps(step.value))
        except ClientError:
            if written:
                print(f"Written before the error: {', '.join(written)}", file=sys.stderr)
            raise
        written.append(step.secret_id)
        print(f"  wrote {step.secret_id} (version {response['VersionId']})")
    print(
        "Done. External Secrets copies new values within its refresh interval (1 h); to use them now, force a sync "
        "and restart the workloads (voice-ai-application/docs/aws/secrets.md, 'How changes propagate')."
    )
    return 0


# ---------- command line ----------
def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="populate_secrets.py",
        description=__doc__.split("\n\n")[0] if __doc__ else None,
        epilog="Reference file with every secret and key: scripts/secrets.example.toml",
    )
    parser.add_argument("values_file", help="your filled copy of scripts/secrets.example.toml")
    parser.add_argument("--account", required=True, choices=sorted(ACCOUNT_ENVIRONMENTS), help="table to apply")
    parser.add_argument("--profile", help="AWS CLI profile (default: AWS_PROFILE or the default profile)")
    parser.add_argument("--region", help="AWS region (default: region in the file, then the profile's region)")
    parser.add_argument("--dry-run", action="store_true", help="show the plan, write nothing")
    parser.add_argument("--yes", action="store_true", help="write without asking (after checking with --dry-run)")
    return parser.parse_args(argv)


def _fail(message: str, status: int) -> int:
    for line in message.splitlines():
        print(f"error: {line}", file=sys.stderr)
    return status


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    path = Path(args.values_file).expanduser()
    try:
        values = load_values(path, args.account)
    except InputError as error:
        return _fail(str(error), 2)
    if readable_by_others(path):
        print(f"warning: other users can read {path}; restrict it with: chmod 600 {path}", file=sys.stderr)
    if boto3 is None:
        return _fail("boto3 is required: sudo apt-get install python3-boto3 (or uv run this script)", 2)
    try:
        session = boto3.session.Session(profile_name=args.profile, region_name=args.region or values.region)
        if not session.region_name:
            return _fail("no AWS region: set region in the file, pass --region or configure the profile's region", 2)
        return execute(
            values,
            session.client("sts"),
            session.client("secretsmanager"),
            dry_run=args.dry_run,
            assume_yes=args.yes,
        )
    except InputError as error:
        return _fail(str(error), 2)
    except AwsError as error:
        return _fail(str(error), 1)
    except ClientError as error:
        message = (getattr(error, "response", None) or {}).get("Error", {}).get("Message", "")
        return _fail(f"AWS {_error_code(error)}: {message}", 1)
    except BotoCoreError as error:
        # Parameter validation errors can quote the rejected value: report only their kind.
        text = "invalid request parameters" if type(error).__name__ == "ParamValidationError" else str(error)
        return _fail(text, 1)
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
