#!/usr/bin/env python3
"""Read and decrypt Env Manager vaults from a sync Worker."""

import argparse
import base64
import binascii
import getpass
import json
import os
import re
import sys
import unicodedata
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import Request, urlopen


API_PATH = "/api/v1/vault"
AAD = b"env-manager:v1"
PBKDF2_ITERATIONS = 600_000
MAX_RESPONSE_BYTES = 7 * 1024 * 1024 + 1024
KEY_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
TEMPLATE_SETTING_PATTERN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
BASE_PATH_PATTERN = re.compile(r"(?:/[A-Za-z0-9._~-]+)+/?$")
PROJECT_ROOT = Path(__file__).resolve().parent.parent


class CliError(Exception):
    """An expected command-line or remote-vault error."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read and decrypt a vault from Env Manager's sync Worker.",
        epilog=(
            "Environment fallbacks: ENV_MANAGER_ENDPOINT_URL, ENV_MANAGER_ENDPOINT_KEY, "
            "ENV_MANAGER_VAULT, ENV_MANAGER_ACTION, ENV_MANAGER_VARIABLE_KEY, "
            "ENV_MANAGER_OUTPUT, ENV_MANAGER_VAULT_PASSWORD."
        ),
    )
    parser.add_argument("--endpoint-url", metavar="URL", help="Worker origin or base URL")
    parser.add_argument(
        "--endpoint-key",
        help="Worker API key (prefer ENV_MANAGER_ENDPOINT_KEY to avoid shell history)",
    )
    parser.add_argument("--vault", metavar="NAME", help="vault alias; defaults to the active vault")
    parser.add_argument("--output", metavar="PATH", help="output path for --download; '-' writes to stdout")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--list-vaults", dest="action", action="store_const", const="list-vaults")
    actions.add_argument("--list-keys", dest="action", action="store_const", const="list-keys")
    actions.add_argument("--get", dest="get_key", metavar="KEY")
    actions.add_argument("--download", dest="action", action="store_const", const="download")
    parser.set_defaults(action=None)
    return parser


def parse_options(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = build_parser()
    options = parser.parse_args(argv)

    cli_action = options.action or ("get" if options.get_key is not None else None)
    action = cli_action or os.environ.get("ENV_MANAGER_ACTION")
    if action is None:
        parser.error("choose an action or set ENV_MANAGER_ACTION")
    action = action.strip().lower()
    if action not in {"list-vaults", "list-keys", "get", "download"}:
        parser.error("ENV_MANAGER_ACTION must be list-vaults, list-keys, get, or download")

    if options.output is not None and action != "download":
        parser.error("--output can only be used with --download")

    options.action = action
    options.endpoint_url = (
        options.endpoint_url
        if options.endpoint_url is not None
        else os.environ.get("ENV_MANAGER_ENDPOINT_URL")
    )
    options.endpoint_key = (
        options.endpoint_key
        if options.endpoint_key is not None
        else os.environ.get("ENV_MANAGER_ENDPOINT_KEY")
    )
    options.vault = options.vault if options.vault is not None else os.environ.get("ENV_MANAGER_VAULT")
    options.key_name = (
        options.get_key
        if options.get_key is not None
        else os.environ.get("ENV_MANAGER_VARIABLE_KEY")
    )
    options.output = (
        options.output
        if options.output is not None
        else os.environ.get("ENV_MANAGER_OUTPUT") if action == "download" else None
    )

    if not options.endpoint_url:
        parser.error("provide --endpoint-url or set ENV_MANAGER_ENDPOINT_URL")
    if action == "get" and not options.key_name:
        parser.error("provide --get KEY or set ENV_MANAGER_VARIABLE_KEY")
    return options


def normalize_endpoint(endpoint: str) -> str:
    try:
        parsed = urlsplit(endpoint.strip())
        hostname = parsed.hostname
        parsed.port
    except ValueError as error:
        raise CliError("Enter a valid Worker URL.") from error

    is_loopback = hostname in {"localhost", "127.0.0.1", "::1"}
    if (
        hostname is None
        or parsed.scheme not in {"https", "http"}
        or (parsed.scheme != "https" and not (parsed.scheme == "http" and is_loopback))
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or (parsed.path not in {"", "/"} and not BASE_PATH_PATTERN.fullmatch(parsed.path))
    ):
        raise CliError("Use an HTTPS Worker URL without credentials, query, or fragment.")

    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))


def validate_api_key(api_key: str) -> str:
    value = api_key.strip()
    if len(value) < 32 or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value):
        raise CliError("The Worker API key must be at least 32 printable ASCII characters.")
    return value


def prompt_secret(prompt: str, env_name: str) -> str:
    if not sys.stdin.isatty():
        raise CliError("Set {} to provide the secret in a non-interactive session.".format(env_name))
    try:
        return getpass.getpass("{}: ".format(prompt))
    except (EOFError, KeyboardInterrupt) as error:
        raise CliError("Secret input was cancelled.") from error


def fetch_remote_vault(endpoint: str, api_key: str) -> Optional[Dict[str, Any]]:
    request = Request(
        endpoint + API_PATH,
        headers={"Authorization": "Bearer " + api_key, "Accept": "application/json"},
        method="GET",
    )
    try:
        with urlopen(request, timeout=10) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as error:
        try:
            body = error.read(MAX_RESPONSE_BYTES + 1)
            error_data = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            error_data = None
        if error.code == 404 and isinstance(error_data, dict) and error_data.get("error") == "not_found":
            return None
        reason = None
        if isinstance(error_data, dict):
            worker_error = error_data.get("error")
            if isinstance(worker_error, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", worker_error):
                reason = worker_error
            elif error_data.get("cloudflare_error") is True:
                cloudflare_code = error_data.get("error_code")
                cloudflare_name = error_data.get("error_name")
                if isinstance(cloudflare_code, int) and not isinstance(cloudflare_code, bool):
                    reason = "Cloudflare {}".format(cloudflare_code)
                    if isinstance(cloudflare_name, str) and re.fullmatch(
                        r"[A-Za-z0-9_-]{1,64}", cloudflare_name
                    ):
                        reason += ": {}".format(cloudflare_name)
        reason = " ({})".format(reason) if reason else ""
        raise CliError("The sync Worker returned HTTP {}{}.".format(error.code, reason)) from error
    except URLError as error:
        raise CliError("Could not reach the sync Worker: {}.".format(error.reason)) from error

    if len(body) > MAX_RESPONSE_BYTES:
        raise CliError("The sync Worker response is too large.")
    try:
        response_data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CliError("The sync Worker returned invalid JSON.") from error

    if not isinstance(response_data, dict):
        raise CliError("The sync Worker returned an invalid response.")
    revision = response_data.get("revision")
    envelope = response_data.get("envelope")
    if (
        not isinstance(revision, int)
        or isinstance(revision, bool)
        or revision < 1
        or not isinstance(envelope, dict)
    ):
        raise CliError("The sync Worker returned an invalid vault.")
    return envelope


def decode_envelope(envelope: Dict[str, Any]) -> Tuple[bytes, bytes, bytes]:
    if (
        envelope.get("version") != 1
        or isinstance(envelope.get("version"), bool)
        or envelope.get("iterations") != PBKDF2_ITERATIONS
        or isinstance(envelope.get("iterations"), bool)
        or not isinstance(envelope.get("salt"), str)
        or not isinstance(envelope.get("iv"), str)
        or not isinstance(envelope.get("ciphertext"), str)
    ):
        raise CliError("The remote vault has an unsupported format.")

    try:
        salt = base64.b64decode(envelope["salt"], validate=True)
        iv = base64.b64decode(envelope["iv"], validate=True)
        ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
    except (binascii.Error, ValueError) as error:
        raise CliError("The remote vault has invalid encrypted data.") from error
    if len(salt) != 16 or len(iv) != 12 or len(ciphertext) < 16:
        raise CliError("The remote vault has invalid encrypted data.")
    return salt, iv, ciphertext


def is_string_record(value: Any) -> bool:
    return isinstance(value, dict) and all(
        isinstance(key, str) and isinstance(item, str) for key, item in value.items()
    )


def is_custom_entries(value: Any) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, dict)
        and isinstance(item.get("id"), str)
        and isinstance(item.get("key"), str)
        and isinstance(item.get("value"), str)
        for item in value
    )


def is_vault_data(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    counter = value.get("counter")
    if "counter" in value and (
        not isinstance(counter, int) or isinstance(counter, bool) or counter < 0
    ):
        return False

    if value.get("schemaVersion") == 2:
        vaults = value.get("vaults")
        active_id = value.get("activeVaultId")
        if not isinstance(vaults, list) or not vaults or not isinstance(active_id, str):
            return False
        ids = set()
        for vault in vaults:
            if (
                not isinstance(vault, dict)
                or not isinstance(vault.get("id"), str)
                or vault["id"] in ids
                or not isinstance(vault.get("alias"), str)
                or not isinstance(vault.get("sourceName"), str)
                or not isinstance(vault.get("isDefault"), bool)
                or not isinstance(vault.get("template"), str)
                or not is_string_record(vault.get("settings"))
                or not is_custom_entries(vault.get("custom"))
            ):
                return False
            ids.add(vault["id"])
        return active_id in ids

    return is_string_record(value.get("settings")) and is_custom_entries(value.get("custom"))


def decrypt_vault(envelope: Dict[str, Any], password: str) -> Dict[str, Any]:
    salt, iv, ciphertext = decode_envelope(envelope)
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    except ImportError as error:
        raise CliError(
            "Missing dependency 'cryptography'. Install it with: python -m pip install -r requirements.txt"
        ) from error

    normalized_password = unicodedata.normalize("NFKC", password)
    candidates = [normalized_password]
    if normalized_password != password:
        candidates.append(password)

    for candidate in candidates:
        key = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=PBKDF2_ITERATIONS,
        ).derive(candidate.encode("utf-8"))
        try:
            plaintext = AESGCM(key).decrypt(iv, ciphertext, AAD)
        except InvalidTag:
            continue
        try:
            data = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise CliError("The decrypted vault data is invalid.") from error
        if not is_vault_data(data):
            raise CliError("The decrypted vault data is invalid.")
        return data

    raise CliError("Could not decrypt the vault. Check the vault password.")


def unquote_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2:
        if value.startswith("'") and value.endswith("'"):
            return value[1:-1].replace("\\'", "'")
        if value.startswith('"') and value.endswith('"'):
            return re.sub(r'\\(["\\$])', r"\1", value[1:-1])
    return raw


def parse_template(template: str) -> List[Tuple[str, str]]:
    settings = []
    for line in re.split(r"\r?\n", template):
        match = TEMPLATE_SETTING_PATTERN.match(line)
        if match:
            settings.append((match.group(1), unquote_value(match.group(2))))
    return settings


def parse_template_alias(template: str) -> Optional[str]:
    match = re.search(r"^[ \t]*#[ \t]*Alias:[ \t]*(.+?)[ \t]*$", template, re.I | re.M)
    return match.group(1).strip() if match else None


def merge_vault_template(vault: Dict[str, Any], template: str) -> Dict[str, Any]:
    template_settings = parse_template(template)
    template_keys = {key for key, _ in template_settings}
    old_settings = dict(vault["settings"])
    custom = [dict(entry) for entry in vault["custom"]]

    for key, value in old_settings.items():
        if key not in template_keys and not any(entry["key"] == key for entry in custom):
            custom.append({"id": str(uuid.uuid4()), "key": key, "value": value})

    settings = {}
    for key, default_value in template_settings:
        old_custom = next((entry for entry in custom if entry["key"] == key), None)
        if old_custom is not None:
            custom.remove(old_custom)
        settings[key] = old_settings.get(key)
        if settings[key] is None:
            settings[key] = old_custom["value"] if old_custom is not None else default_value

    alias = vault["alias"].strip() or parse_template_alias(template) or vault["sourceName"]
    return {**vault, "alias": alias, "template": template, "settings": settings, "custom": custom}


def normalize_vault_data(
    data: Dict[str, Any],
    default_template: Optional[str] = None,
) -> Dict[str, Any]:
    if "vaults" in data:
        vaults = [
            merge_vault_template(
                vault,
                default_template
                if vault["isDefault"] and default_template is not None
                else vault["template"],
            )
            for vault in data["vaults"]
        ]
        active_id = data["activeVaultId"]
        if not any(vault["id"] == active_id for vault in vaults):
            active_id = vaults[0]["id"]
        normalized = {"schemaVersion": 2, "vaults": vaults, "activeVaultId": active_id}
    else:
        template = default_template or ""
        vault = {
            "id": str(uuid.uuid4()),
            "alias": parse_template_alias(template) or "Default",
            "sourceName": "env.example",
            "isDefault": True,
            "template": template,
            "settings": dict(data["settings"]),
            "custom": [dict(entry) for entry in data["custom"]],
        }
        vault = merge_vault_template(vault, template)
        normalized = {"schemaVersion": 2, "vaults": [vault], "activeVaultId": vault["id"]}

    if "counter" in data:
        normalized["counter"] = data["counter"]
    return normalized


def select_vault(data: Dict[str, Any], name: Optional[str]) -> Dict[str, Any]:
    if name is None:
        selected = next(
            (vault for vault in data["vaults"] if vault["id"] == data["activeVaultId"]),
            None,
        )
    else:
        normalized_name = name.strip().casefold()
        matches = [
            vault for vault in data["vaults"] if vault["alias"].casefold() == normalized_name
        ]
        if len(matches) > 1:
            raise CliError("More than one vault has the requested alias.")
        selected = matches[0] if matches else None
    if selected is None:
        if name is None:
            raise CliError("The active vault could not be found.")
        raise CliError("No vault named {} was found.".format(json.dumps(name)))
    return selected


def get_entries(vault: Dict[str, Any]) -> List[Tuple[str, str]]:
    entries = list(vault["settings"].items())
    entries.extend((entry["key"], entry["value"]) for entry in vault["custom"])
    seen = set()
    for key, _ in entries:
        if key in seen:
            raise CliError("Vault contains duplicate key {}.".format(json.dumps(key)))
        seen.add(key)
    return entries


def build_env_file(vault: Dict[str, Any]) -> str:
    template_keys = set()
    lines = []
    for line in re.split(r"\r?\n", vault["template"]):
        match = TEMPLATE_SETTING_PATTERN.match(line)
        if not match:
            lines.append(line)
            continue
        key, raw_default = match.groups()
        template_keys.add(key)
        value = vault["settings"].get(key, unquote_value(raw_default))
        lines.append("{}={}".format(key, format_compose_value(value)))

    custom_keys = set()
    for entry in vault["custom"]:
        key = entry["key"]
        if not KEY_PATTERN.fullmatch(key):
            raise CliError("A custom variable name is invalid.")
        if key in template_keys or key in custom_keys:
            raise CliError("The variable {} is duplicated.".format(json.dumps(key)))
        custom_keys.add(key)
        assert_single_line(entry["value"])

    output = "\n".join(lines).rstrip("\n")
    if not vault["custom"]:
        return output + "\n"
    custom_lines = [
        "{}={}".format(entry["key"], format_compose_value(entry["value"]))
        for entry in vault["custom"]
    ]
    return "{}\n\n# Additional variables added locally\n{}\n".format(
        output,
        "\n".join(custom_lines),
    )


def format_compose_value(value: str) -> str:
    assert_single_line(value)
    return "'" + value.replace("'", "\\'") + "'"


def assert_single_line(value: str) -> None:
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise CliError("Values must not contain line breaks or control characters.")


def default_output_name(alias: str) -> str:
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", unicodedata.normalize("NFKC", alias))
    safe_name = safe_name.strip(".-") or "vault"
    return safe_name + ".env"


def write_env_file(path_text: str, content: str, alias: str) -> None:
    if path_text == "-":
        sys.stdout.write(content)
        return

    path = Path(path_text).expanduser().resolve()
    try:
        file_descriptor = os.open(
            str(path),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except FileExistsError as error:
        raise CliError("Refusing to overwrite {}. Choose a different --output path.".format(path)) from error

    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as output_file:
            output_file.write(content)
    except OSError:
        path.unlink(missing_ok=True)
        raise
    print("Wrote {} to {} (mode 0600).".format(json.dumps(alias), path), file=sys.stderr)


def run(argv: Optional[Sequence[str]] = None) -> int:
    options = parse_options(argv)
    endpoint = normalize_endpoint(options.endpoint_url)
    api_key = options.endpoint_key
    if api_key is None:
        api_key = prompt_secret("Worker API key", "ENV_MANAGER_ENDPOINT_KEY")
    api_key = validate_api_key(api_key)

    remote = fetch_remote_vault(endpoint, api_key)
    if remote is None:
        raise CliError("No encrypted vault was found at this Worker endpoint.")

    password = os.environ.get("ENV_MANAGER_VAULT_PASSWORD")
    if password is None:
        password = prompt_secret("Vault password", "ENV_MANAGER_VAULT_PASSWORD")
    data = decrypt_vault(remote, password)
    template_path = PROJECT_ROOT / "env.example"
    default_template = (
        template_path.read_text(encoding="utf-8") if template_path.is_file() else None
    )
    vault_data = normalize_vault_data(data, default_template)

    if options.action == "list-vaults":
        for vault in vault_data["vaults"]:
            active = " (active)" if vault["id"] == vault_data["activeVaultId"] else ""
            print("{}{}".format(json.dumps(vault["alias"]), active))
        return 0

    vault = select_vault(vault_data, options.vault)
    if options.action == "list-keys":
        for key, _ in get_entries(vault):
            print(json.dumps(key))
        return 0

    if options.action == "get":
        entry = next(
            (item for item in get_entries(vault) if item[0] == options.key_name),
            None,
        )
        if entry is None:
            raise CliError(
                "Key {} was not found in vault {}.".format(
                    json.dumps(options.key_name),
                    json.dumps(vault["alias"]),
                )
            )
        sys.stdout.write(entry[1])
        return 0

    if options.action == "download":
        output_path = options.output or default_output_name(vault["alias"])
        write_env_file(output_path, build_env_file(vault), vault["alias"])
        return 0

    raise CliError("Unsupported action.")


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        return run(argv)
    except CliError as error:
        print(str(error), file=sys.stderr)
        return 1
    except OSError as error:
        print("File or network error: {}".format(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
