import base64
from contextlib import redirect_stderr
from io import BytesIO, StringIO
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List
from unittest.mock import patch
from urllib.error import HTTPError

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from tools.env_vault import CliError, decrypt_vault, fetch_remote_vault, normalize_vault_data, run


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "tools" / "env_vault.py"
API_KEY = "test-api-key-that-is-at-least-32-characters"
PASSWORD = "a sufficiently long vault password"
SALT = bytes(range(16))
IV = bytes(range(12))
AAD = b"env-manager:v1"
ITERATIONS = 600_000
JAVASCRIPT_ENVELOPE = {
    "version": 1,
    "iterations": 600_000,
    "salt": "gZJhmdQs79aBP71bHzoMjw==",
    "iv": "6xkm3ehNe11enjDh",
    "ciphertext": "9xI7mfdOW+dygISeUIERU93bsgds7V8jSPdaS6CS+lJutrZVnirRZiqlU86dOuLVAzGUIRPnXk3WkeIVVkhZzsa5pwG4dA==",
}


def encrypted_fixture() -> Dict[str, object]:
    data = {
        "schemaVersion": 2,
        "vaults": [
            {
                "id": "alpha-id",
                "alias": "Alpha",
                "sourceName": "alpha.example",
                "isDefault": False,
                "template": "# Alpha settings\nALPHA_TOKEN=\nEMPTY_VALUE=\n",
                "settings": {"ALPHA_TOKEN": "alpha-value", "EMPTY_VALUE": ""},
                "custom": [{"id": "custom-id", "key": "CUSTOM_TOKEN", "value": "custom-value"}],
            },
            {
                "id": "beta-id",
                "alias": "Beta",
                "sourceName": "beta.example",
                "isDefault": False,
                "template": "# Beta settings\nBETA_SECRET=\n",
                "settings": {"BETA_SECRET": "beta-value"},
                "custom": [],
            },
        ],
        "activeVaultId": "alpha-id",
        "counter": 1,
    }
    key = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=SALT,
        iterations=ITERATIONS,
    ).derive(PASSWORD.encode("utf-8"))
    ciphertext = AESGCM(key).encrypt(IV, json.dumps(data, separators=(",", ":")).encode(), AAD)
    return {
        "version": 1,
        "iterations": ITERATIONS,
        "salt": base64.b64encode(SALT).decode("ascii"),
        "iv": base64.b64encode(IV).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


class EnvVaultCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.methods: List[str] = []
        cls.authorization: List[str] = []
        envelope = encrypted_fixture()
        payload = json.dumps({"revision": 1, "envelope": envelope}).encode()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                cls.methods.append(self.command)
                cls.authorization.append(self.headers.get("Authorization", ""))
                if self.path != "/api/v1/vault":
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_PUT(self) -> None:
                cls.methods.append(self.command)
                self.send_error(405)

            def log_message(self, format: str, *args: object) -> None:
                del format, args

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        cls.endpoint = "http://127.0.0.1:{}".format(cls.server.server_port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join()

    def run_cli(self, arguments: List[str], environment: Dict[str, str]) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        for name in (
            "ENV_MANAGER_ENDPOINT_URL",
            "ENV_MANAGER_ENDPOINT_KEY",
            "ENV_MANAGER_VAULT",
            "ENV_MANAGER_ACTION",
            "ENV_MANAGER_VARIABLE_KEY",
            "ENV_MANAGER_OUTPUT",
            "ENV_MANAGER_VAULT_PASSWORD",
        ):
            env.pop(name, None)
        env.update(environment)
        return subprocess.run(
            [sys.executable, str(CLI), *arguments],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_environment_fallbacks_and_read_only_commands(self) -> None:
        base_environment = {
            "ENV_MANAGER_ENDPOINT_URL": self.endpoint,
            "ENV_MANAGER_ENDPOINT_KEY": API_KEY,
            "ENV_MANAGER_VAULT_PASSWORD": PASSWORD,
        }

        list_vaults = self.run_cli(
            [],
            {
                **base_environment,
                "ENV_MANAGER_ACTION": "list-vaults",
            },
        )
        self.assertEqual(list_vaults.returncode, 0, list_vaults.stderr)
        self.assertIn('"Alpha" (active)', list_vaults.stdout)
        self.assertIn('"Beta"', list_vaults.stdout)

        get_value = self.run_cli(
            [],
            {
                **base_environment,
                "ENV_MANAGER_ACTION": "get",
                "ENV_MANAGER_VARIABLE_KEY": "CUSTOM_TOKEN",
                "ENV_MANAGER_VAULT": "alpha",
            },
        )
        self.assertEqual(get_value.returncode, 0, get_value.stderr)
        self.assertEqual(get_value.stdout, "custom-value")

        with tempfile.TemporaryDirectory() as output_directory:
            output_path = Path(output_directory) / "beta.env"
            download_environment = {
                **base_environment,
                "ENV_MANAGER_ACTION": "download",
                "ENV_MANAGER_VAULT": "Beta",
                "ENV_MANAGER_OUTPUT": str(output_path),
            }
            download = self.run_cli([], download_environment)
            self.assertEqual(download.returncode, 0, download.stderr)
            self.assertEqual(
                output_path.read_text(encoding="utf-8"),
                "# Beta settings\nBETA_SECRET='beta-value'\n",
            )
            self.assertEqual(output_path.stat().st_mode & 0o777, 0o600)

            repeated_download = self.run_cli([], download_environment)
            self.assertNotEqual(repeated_download.returncode, 0)
            self.assertIn("Refusing to overwrite", repeated_download.stderr)

        cli_override = self.run_cli(
            ["--endpoint-url", self.endpoint, "--endpoint-key", API_KEY,
             "--list-keys", "--vault", "Alpha"],
            {
                **base_environment,
                "ENV_MANAGER_ENDPOINT_URL": "https://invalid.example",
                "ENV_MANAGER_ENDPOINT_KEY": "wrong-api-key-that-is-at-least-32-chars",
                "ENV_MANAGER_ACTION": "get",
                "ENV_MANAGER_VARIABLE_KEY": "NOT_A_KEY",
                "ENV_MANAGER_VAULT": "Beta",
            },
        )
        self.assertEqual(cli_override.returncode, 0, cli_override.stderr)
        self.assertEqual(
            cli_override.stdout.splitlines(),
            ['"ALPHA_TOKEN"', '"EMPTY_VALUE"', '"CUSTOM_TOKEN"'],
        )

        self.assertEqual(self.methods, ["GET"] * 5)
        self.assertEqual(self.authorization, ["Bearer " + API_KEY] * 5)

    def test_download_works_without_a_local_env_example(self) -> None:
        vault_data = {
            "schemaVersion": 2,
            "vaults": [
                {
                    "id": "hm-pos-id",
                    "alias": "HM POS",
                    "sourceName": "hm-pos.example",
                    "isDefault": True,
                    "template": "# HM POS settings\nPOS_TOKEN=\n",
                    "settings": {"POS_TOKEN": "remote-value"},
                    "custom": [],
                }
            ],
            "activeVaultId": "hm-pos-id",
        }
        with tempfile.TemporaryDirectory() as project_directory:
            output_path = Path(project_directory) / "hm-pos.env"
            arguments = [
                "--endpoint-url",
                self.endpoint,
                "--endpoint-key",
                API_KEY,
                "--vault",
                "HM POS",
                "--download",
                "--output",
                str(output_path),
            ]
            with (
                patch("tools.env_vault.PROJECT_ROOT", Path(project_directory)),
                patch("tools.env_vault.fetch_remote_vault", return_value={}),
                patch("tools.env_vault.decrypt_vault", return_value=vault_data),
                patch.dict(os.environ, {"ENV_MANAGER_VAULT_PASSWORD": PASSWORD}),
                redirect_stderr(StringIO()),
            ):
                result = run(arguments)

            self.assertEqual(result, 0)
            self.assertEqual(
                output_path.read_text(encoding="utf-8"),
                "# HM POS settings\nPOS_TOKEN='remote-value'\n",
            )

    def test_decrypts_a_legacy_envelope_created_by_the_app(self) -> None:
        legacy_data = decrypt_vault(
            JAVASCRIPT_ENVELOPE,
            "café cross-language test password",
        )
        normalized = normalize_vault_data(legacy_data, "# Alias: Legacy fixture\nTOKEN=\n")
        vault = normalized["vaults"][0]
        self.assertEqual(vault["alias"], "Legacy fixture")
        self.assertEqual(vault["settings"]["TOKEN"], "cross-language-ok")
        with self.assertRaises(CliError):
            decrypt_vault(JAVASCRIPT_ENVELOPE, "wrong vault password")

    def test_includes_worker_error_code_in_http_errors(self) -> None:
        response_error = HTTPError(
            "https://sync.example/api/v1/vault",
            403,
            "Forbidden",
            {},
            BytesIO(b'{"error":"origin_not_allowed"}'),
        )
        with patch("tools.env_vault.urlopen", side_effect=response_error):
            with self.assertRaisesRegex(CliError, r"HTTP 403 \(origin_not_allowed\)"):
                fetch_remote_vault("https://sync.example", API_KEY)

    def test_includes_cloudflare_error_code_in_http_errors(self) -> None:
        response_error = HTTPError(
            "https://sync.example/api/v1/vault",
            403,
            "Forbidden",
            {},
            BytesIO(b'{"cloudflare_error":true,"error_code":1010,"error_name":"browser_signature_banned"}'),
        )
        with patch("tools.env_vault.urlopen", side_effect=response_error):
            with self.assertRaisesRegex(
                CliError, r"HTTP 403 \(Cloudflare 1010: browser_signature_banned\)"
            ):
                fetch_remote_vault("https://sync.example", API_KEY)


if __name__ == "__main__":
    unittest.main()
