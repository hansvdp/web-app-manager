# App Management — User Manual
This manual explains how to use the standalone update and recovery tools used to update web apps.

Assumption about URLs
- For the examples below we assume the tools are hosted at: http://app-manager/
  - Update tool: http://app-manager/index.php
  - Recovery tool: http://app-manager/recovery.php
- This is only an assumption for the purpose of this guide. Your actual URL could differ depending on your IIS or PHP built‑in server setup.

## What these tools do
- index.php: Upload and apply a signed update package (ZIP) to a managed app.
- recovery.php: Roll back the last installed version of a managed app (after a confirmation step).

## Before you start
- Make sure `.env` exists in the root directory and is configured:
  - UPDATE_PACKAGES_APPROVED_PUBLIC_KEYS: Comma‑separated list of base64url Ed25519 public keys allowed to sign packages (one of these must match the package signature).
  - LDAP_SERVER / LDAP_DEFAULT_DOMAIN: Used for sign‑in.
  - UPLOADS_DIR: Directory where uploads and working folders are stored (default points to the repo’s uploads/). Must be writable by PHP.
  - APPROVED_USERS: Comma‑separated usernames (uppercase, without domain) who can run updates and recovery.
  - MANAGED_APPS: Comma‑separated absolute paths to the root folder(s) of apps managed by this tool.
- You’ll need a package generated with the companion packager (package.php). It creates:
  - `manifest.json` (list of files + MD5 hashes + requirements)
  - `manifest.json.sig` (signature in a simple JSON format)
  - The ZIP contains your source tree plus the two files above at the ZIP root.

Security and sign‑in
- Sign‑in is performed against LDAP (username/password).
- After a valid LDAP login, your username is checked against APPROVED_USERS. Only approved users may proceed.

## How updates work (high‑level)
- Signature: The tool verifies manifest.json.sig using libsodium and the allow‑listed public keys. Only packages signed by an approved key are accepted.
- Integrity: Every file in the package is hashed (MD5) and checked against the manifest (except version.key which is intentionally excluded from hashing).
- Copy rules:
  - The update copies all normal files into the application folder.
  - Dot‑files (like .env, .gitignore, etc.) and SQL scripts named update[...].sql or rollback[...].sql are NOT copied into the app folder. They are still hashed and verified for integrity.
- Backups: Before overwriting, the tool copies original files into a backup folder. It also backs up the app’s version.key explicitly.
- Database updates: If update[NAME].sql is present, the tool loads pdo-NAME.env, connects using those credentials, and executes the SQL inside a transaction. On errors it attempts to roll back changes and restore files.
- Version: On success, version.key in the app folder is updated to the package’s version.

## Using the Update tool (index.php)
1) Navigate to http://app-manager/ (or your configured URL) and sign in.
2) Select a managed application from the dropdown. The list is derived from MANAGED_APPS; only the last folder name is shown.
3) Choose the update ZIP and click “Start update”.
4) The tool runs the update and writes a progress log. If a problem occurs, it will stop, restore files from backup, and run any rollback[...].sql scripts that are applicable.
5) On completion the page shows a link like “View log”. Click it to see the textual progress output.

Progress logs
- During update or recovery a status link is shown.
- The status link calls the tool with a token: `?status=<token>` and returns plain text log output.
- You can open it in a new tab and refresh to see near‑real‑time progress.

What gets written where
- UPLOADS_DIR\update_<timestamp>_<token>.zip: the uploaded ZIP (deleted when the process finishes).
- UPLOADS_DIR\updates\<app>\<version>\: the working area that contains the extracted package, the backup subfolder, and any SQL/env files.
- UPLOADS_DIR\updates\progress-<token>.log: the progress log.

Requirements check performed by the tool
- App name: manifest.app_name must match the selected app.
- PHP version: must be >= the value specified in manifest.min-requirements.php.
- PHP extensions: all listed in manifest.min-requirements.extensions must be loaded.
- Existing app version: current version.key in the app folder must be >= manifest.min-requirements.version.

## Using the Recovery tool (recovery.php)
1) Navigate to http://app-manager/recovery.php and sign in.
2) Select the managed app and click “Review recovery”.
3) Confirmation step: The tool shows which version will be restored (the latest installed version in the update history). If rollback SQL scripts are present, you’ll see a prominent warning that continuing may destruct or alter data.
4) Click “Confirm recovery” to start, or Cancel to go back.
5) The tool restores files from the backup subfolder, executes rollback[...].sql scripts (using corresponding pdo-*.env files), restores version.key from backup (or best effort), removes the version’s folder, and writes a progress log you can open.

## Frequently asked questions (FAQ)
- I don’t see my app in the selection list.
  - Ensure MANAGED_APPS in `.env` contains the absolute path to your app root and that PHP can read it.
- I get “Package signature failure”.
  - Ensure the public key used to sign your package (seed.pub content) is listed in UPDATE_PACKAGES_APPROVED_PUBLIC_KEYS.
  - Ensure the package includes manifest.json.sig.
- The update completed but some files didn’t change.
  - Dot‑files and SQL scripts are intentionally not copied into the app root. All other files listed in filesUpdated are copied.
- Where is version.key used?
  - It represents the installed version of your app. The updater writes the new version to it on success. It is also backed up during update and restored during recovery.
- Can I track progress live?
  - Yes. Follow the “View log” link shown on screen, which points to `?status=<token>`.

## Troubleshooting tips
- Ensure UPLOADS_DIR exists and is writable by the web user.
- Ensure PHP’s libsodium and ZipArchive extensions are enabled.
- Check the progress log to see exactly where a failure occurred (hash mismatch, SQL error, copy error, etc.).
- SQL failures: verify that the corresponding pdo-<name>.env file is present and contains PDO_DSN, PDO_USER, and PDO_PASSWORD.

## Contact & support
- If you encounter issues not covered here, copy the progress log output and your environment settings (without secrets) and share them with the maintainer or support team.
