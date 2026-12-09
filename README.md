# Env Manager

A local-first progressive web app for creating `.env` files from templates. It does not read existing `.env` files,
upload imported templates, or send vault data anywhere unless optional sync is configured. Vault contents are stored in
the browser as encrypted ciphertext.

## Run locally

1. From the project directory, run `python3 serve.py`.
2. Open `http://127.0.0.1:8765/` in your browser. The server binds to loopback and serves an explicit file allowlist.
3. On first use, choose to restore an encrypted backup or create a new vault. Restoring asks for the backup password,
   which remains the vault password. To create a vault, enter the temporary code `1234` and set a new password of at
   least 12 characters. The code is not saved and cannot unlock the vault after setup.
4. Use the bundled `env.example` template or import another `.example` file with **File > Load template**. A
   `# Alias: Example` comment sets its initial alias; you can edit the alias in the form. Each vault keeps its own
   template, comments, defaults, values, and additional key/value pairs. Use **Edit > Manage templates** to edit a
   saved template's raw text with syntax highlighting or remove it. At least one saved template must remain; when
   editing, values for removed variables are preserved as additional key/value pairs.
5. Use the variable index to jump to a value. It appears on the left on wider screens and above the form on narrower
   screens.
6. Changes are saved automatically every five minutes. Save at any time with **Ctrl/Cmd+S**. Use **File > Download
   .env** (**Ctrl/Cmd+E**) to create an output file. The download contains plaintext secrets: keep it private and do
   not add it to version control.
7. Use **Vault > Export encrypted backup** to download every saved template and value as an encrypted JSON file
   (**Ctrl/Cmd+Shift+S**). To restore it, open or set up the app, choose **Vault > Import encrypted backup**, select
   the file, and enter the password used when that backup was created. Confirming replaces all vaults in this browser;
   the backup password becomes the restored vault password. The filename includes a sortable UTC timestamp.
8. Optional: deploy the [Cloudflare Worker](./worker/src/index.mjs) described below, then choose **Sync** and enter
   its HTTPS URL and API key. Both are required to enable sync. The app syncs after local saves and checks for remote
   changes when opened or brought back to the foreground. Configure the same Worker URL and key on each device.

Use **Ctrl/Cmd+O** to load a template from the keyboard. On macOS, use **Command** instead of **Ctrl** for these
shortcuts.

## Read-only command-line access

Use the Python CLI to inspect or download a vault from your sync Worker. It requires Python 3.9 or later and the
`cryptography` package for AES-GCM decryption. Set up an isolated environment and install the dependency:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

For Python installations without `pip`, create the environment with the Python distribution's venv support or install
its venv/pip package first. Then run the CLI with the environment's interpreter:

```sh
.venv/bin/python tools/env_vault.py --endpoint-url https://tools.hmsoftcr.com/env-manager-sync --list-vaults
.venv/bin/python tools/env_vault.py --endpoint-url https://tools.hmsoftcr.com/env-manager-sync --list-keys --vault Production
.venv/bin/python tools/env_vault.py --endpoint-url https://tools.hmsoftcr.com/env-manager-sync --get API_TOKEN --vault Production
.venv/bin/python tools/env_vault.py --endpoint-url https://tools.hmsoftcr.com/env-manager-sync --download --vault Production
```

Command-line options take precedence; if omitted, settings fall back to `ENV_MANAGER_ENDPOINT_URL`,
`ENV_MANAGER_ENDPOINT_KEY`, `ENV_MANAGER_VAULT`, `ENV_MANAGER_ACTION`, `ENV_MANAGER_VARIABLE_KEY`, and
`ENV_MANAGER_OUTPUT`. `ENV_MANAGER_ACTION` accepts `list-vaults`, `list-keys`, `get`, or `download`. The vault password
comes from `ENV_MANAGER_VAULT_PASSWORD` or a hidden interactive prompt. The API key is also prompted without echoing
if it is not provided. Avoid `--endpoint-key` when possible because command-line arguments may appear in shell history
or process listings.

Vault aliases are matched case-insensitively; if `--vault` is omitted, the active vault is used. `--list-keys` prints
names only, while `--get KEY` prints that value to stdout. `--download` writes `<vault-alias>.env` in the current
directory with owner-only permissions and refuses to overwrite an existing file. Use `--output PATH` to choose another
path or `--output -` to send the plaintext file to stdout. Remote access uses authenticated GET requests only: this CLI
cannot create, update, or delete remote vault data. Downloaded files and values printed to stdout are plaintext
secrets; protect them accordingly.

The app's default theme follows the operating system's light/dark setting. Its default language follows the browser's
preferred language (Spanish or English); use the language button to switch for the current session.

## Security notes

Templates and values are stored together, encrypted with the same password, in browser-local storage. Imported files are
read locally by the browser. The vault uses PBKDF2-SHA-256 (600,000 iterations) to derive an AES-256-GCM key. The
password is not stored; if it is lost or browser storage is cleared, the vault cannot be recovered.
Passwords are normalized (Unicode NFKC) before use, so the same visible password works on every device, and a vault
needs a password of at least 12 characters. Each save stores a counter inside the encrypted data. A device remembers the
highest counter it has seen and refuses to open an older copy (for example, an old copy replayed by the sync service);
it then restores the copy the sync replaced, if that is still on the device. Restoring a backup counts as a new save.
Encrypted backups use the same format and password as the vault when exported. Changing the vault password later does
not change previously exported backups, so keep each backup's password protected and up to date.

Sync is disabled unless both a Worker URL and API key are configured. The API key is stored in this browser's local
storage and is not included in encrypted backup files. The Worker receives the API key and encrypted envelope, but
never receives the vault password or plaintext values. Use HTTPS and treat the API key as a credential: anyone with it
can read or replace the encrypted remote copy. Concurrent changes are detected by revision; neither copy is
automatically overwritten when they conflict. The Worker stores one current encrypted envelope, so continue to export
backups for recovery.

Offline mode works after the app has loaded and its service worker has cached the template. The vault protects saved
data while locked, not a compromised browser or computer: values are in memory while editing and appear in the
downloaded `.env`. Keep the computer access-controlled and protect downloaded environment files with appropriate
permissions.

## Alternatives

Several tools overlap with parts of Env Manager, but use different workflows:

- [dotenvx](https://dotenvx.com/docs/encrypted-env-file) encrypts `.env` values and provides a CLI to decrypt them at
  runtime. It is a file-and-command-line workflow, rather than a browser-based template editor and vault.
- [Infisical](https://infisical.com/docs/documentation/getting-started/introduction) and
  [Doppler](https://docs.doppler.com/docs/getting-started) manage and synchronize secrets across projects, machines,
  and deployment environments. Infisical can be self-hosted; both are broader secrets-management platforms.
- [1Password CLI](https://developer.1password.com/docs/cli/secrets-environment-variables/) can provide secrets to a
  process as environment variables, avoiding a plaintext `.env` file. It requires a 1Password account.
- [direnv](https://direnv.net/) loads and unloads environment variables as you enter and leave project directories. It
  does not provide an encrypted vault or template editor.

Env Manager's focus is a lightweight, offline-capable browser interface for building `.env` files from templates and
keeping their values in a local encrypted vault, with optional encrypted sync. These alternatives may be a better fit
for teams that need centralized secret management, runtime injection, or automatic shell environment loading.

## Deploy the optional sync Worker

The Worker stores one encrypted vault per deployment in a Durable Object. It does not decrypt vault contents. Deploy a
separate Worker if you need separate sync vaults.

1. In `worker/wrangler.jsonc`, set `ALLOWED_ORIGINS` to the exact browser origins you will use. The defaults cover this
   project's GitHub Pages origin and the local development server.
2. From the `worker` directory, deploy once with `npx wrangler@latest deploy`.
3. Generate a strong API key, for example with `openssl rand -base64 32`, then set it as a Worker secret with
   `npx wrangler@latest secret put SYNC_API_KEY`. Wrangler prompts for the value; do not commit it.
4. In Env Manager, enter the Worker URL shown by Wrangler and the same API key under **Sync** on each device.

The Worker accepts authenticated `GET` and conditional `PUT` requests at `/api/v1/vault`. It uses `If-None-Match: *`
to create the first revision and `If-Match` for later writes. Stale writes return a conflict instead of replacing the
remote vault. If local and remote copies diverge, open **Sync** and explicitly choose which encrypted copy to keep.
The Worker limits each encrypted vault to 7 MiB to fit Cloudflare Durable Object storage limits.

The app's Content Security Policy permits HTTPS connections so a user-configured Worker origin can be contacted; the
app makes no sync requests until sync is configured.

## Disclaimer

This software is provided **"AS IS"**, without warranties or conditions of any kind, express or implied. You are
responsible for reviewing generated files and safeguarding secrets. No warranty is made that the software is secure,
error-free, or fit for any particular purpose.

## License

This project is licensed under the MIT License; see [LICENSE](./LICENSE) for the full terms.

## Tests

Run `node --test` and `python3 -m unittest discover -s tools -p 'test_*.py'` from the project directory. The Python
tests require the dependency in `requirements.txt`.

## Deploy to GitHub Pages

The included workflow deploys the static app when changes are pushed to `development` (the default branch; this is the beta/QA copy, production is Cloudflare). In the repository settings, set
**Pages > Build and deployment > Source** to **GitHub Actions**. The app and its service worker support repository
pages hosted under a project subpath.

## Deploy to Cloudflare (tools.hmsoftcr.com)

1. Run `./build-site.sh`, then `npx wrangler@4 deploy` from the project directory. The app is served at
   `https://tools.hmsoftcr.com/env-manager/`; the first deploy creates the DNS record and certificate.
2. From `worker/`, run `npx wrangler@4 deploy`, then `openssl rand -base64 32` and `npx wrangler@4 secret put SYNC_API_KEY`.
3. In the app, open **Sync** and enter `https://tools.hmsoftcr.com/env-manager-sync` and the same key.

The sync address may include a path prefix; the Worker's `BASE_PATH` variable must match it.

Pushing to the `production` branch runs the same steps in GitHub Actions
([deploy-cloudflare.yml](./.github/workflows/deploy-cloudflare.yml)) after the tests pass. Add the repository secrets
`CLOUDFLARE_API_TOKEN` (permissions: Workers Scripts Edit, Zone Read, DNS Edit for hmsoftcr.com) and
`CLOUDFLARE_ACCOUNT_ID`. Set `SYNC_API_KEY` once by hand as above.
