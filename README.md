# Env Manager

A local-first progressive web app for creating `.env` files from templates. It does not read existing `.env` files,
send data to external services, or upload imported templates. Vault contents are stored in the browser as encrypted
ciphertext.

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
   the backup password becomes the restored vault password. The filename includes a sortable UTC timestamp and the
   app's hostname; browsers do not expose the computer's hostname.

Use **Ctrl/Cmd+O** to load a template from the keyboard. On macOS, use **Command** instead of **Ctrl** for these
shortcuts.

The app's default theme follows the operating system's light/dark setting. Its default language follows the browser's
preferred language (Spanish or English); use the language button to switch for the current session.

## Security notes

Templates and values are stored together, encrypted with the same password, in browser-local storage. Imported files are
read locally by the browser. The vault uses PBKDF2-SHA-256 (600,000 iterations) to derive an AES-256-GCM key. The
password is not stored; if it is lost or browser storage is cleared, the vault cannot be recovered.
Encrypted backups use the same format and password as the vault when exported. Changing the vault password later does
not change previously exported backups, so keep each backup's password protected and up to date.

Offline mode works after the app has loaded and its service worker has cached the template. The vault protects saved
data while locked, not a compromised browser or computer: values are in memory while editing and appear in the
downloaded `.env`. Keep the computer access-controlled and protect downloaded environment files with appropriate
permissions.

## Disclaimer

This software is provided **"AS IS"**, without warranties or conditions of any kind, express or implied. You are
responsible for reviewing generated files and safeguarding secrets. No warranty is made that the software is secure,
error-free, or fit for any particular purpose.

## License

This project is licensed under the MIT License; see [LICENSE](./LICENSE) for the full terms.

## Tests

Run `node --test` from the project directory.

## Deploy to GitHub Pages

The included workflow deploys the static app when changes are pushed to `main`. In the repository settings, set
**Pages > Build and deployment > Source** to **GitHub Actions**. The app and its service worker support repository
pages hosted under a project subpath.
