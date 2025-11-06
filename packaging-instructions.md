# Packaging XNav Updates (package.php)

This guide explains how to generate signing keys and create a signed update package for a managed app using the standalone packager.

Tool location
- Script: `package.php`
- Output (packaging): a ZIP named like appname_1_2_3.zip (version dots replaced with underscores) containing your source tree (as-is) plus manifest.json and manifest.json.sig at the root.

Prerequisites
- PHP 8.x with the ZipArchive extension enabled
- PHP libsodium extension (usually built-in in PHP 8+)

## 1) Generating seeds (signing keys)
The packager can create a new Ed25519 seed (private) and matching public key.
- Command: add `--generate-seed-set`
- Output files (written to --out or the current directory):
  - seed.enc: the 32‑byte signing seed
    - If you pass a passphrase via --seed-pass or --seed-pass-file, seed.enc is an encrypted JSON using Argon2id (moderate) + XChaCha20‑Poly1305.
    - If no passphrase is provided, seed.enc is a raw 32‑byte binary file.
  - seed.pub: base64url‑encoded 32‑byte Ed25519 public key (single line). Add this value to UPDATE_PACKAGES_APPROVED_PUBLIC_KEYS on the verifier.

Examples (PowerShell)
- Generate encrypted keys into C:\secrets:
  `php package.php --generate-seed-set --seed-pass-file=C:\secrets\seed.pass --out=C:\secrets`
- Generate unencrypted keys into the current folder (for local testing only):
  `php package.php --generate-seed-set`

What to configure on the verifier side (.env where index.php resides):
- UPDATE_PACKAGES_APPROVED_PUBLIC_KEYS="<base64url-pubkey1>,<base64url-pubkey2>"
  - Copy the content of seed.pub into this list.

## 2) Packaging
Required arguments
- `--app`: Application name (must match the managed app name used during update)
- `--version`: Package version (e.g., 1.0.0). Also written to manifest.json
- `--source`: Folder to package (root of your app or a prepared subset). Contents go into the ZIP root
- Signer (choose one):
  - `--seed-file`=<file> (recommended) or `--seed`=<value>

Optional arguments
- `--min-php`: Minimal PHP version required (e.g., 8.3). Stored in manifest.json. Note that this is verified against the PHP environment running index.php when updating (which might not necessarily be the same environment running the web app itself which you update!)
- `--min-version`: Minimal installed app version required to accept the update (e.g., 1.0.0)
- `--extensions`: Comma-separated PHP extensions that must be loaded (e.g., curl,ldap). Note that this is verified against the PHP environment running index.php when updating (which might not necessarily be the same environment running the web app itself which you update!)
- `--out`: Output directory for the resulting ZIP (defaults to current directory)
- Seed decryption for encrypted seed.enc: `--seed-pass`=<pass> or `--seed-pass-file`=<file>

Examples (PowerShell)
- Package using an encrypted seed.enc:
  `php package.php --app=xnav --version=1.2.3 --source=. --seed-file=C:\secrets\seed.enc --seed-pass-file=C:\secrets\seed.pass --min-php=8.3 --extensions=curl,ldap`
- Package using an inline seed (base64url/base64/hex/raw 32 bytes):
  `php package.php --app=xnav --version=1.2.3 --source=. --seed="<your-seed>"`

## 3) Notes and technical details
What gets hashed and what is excluded
- The packager generates manifest.json with a filesUpdated list and MD5 hashes for integrity.
- Excluded from filesUpdated hashing:
  - Only version.key (if present) is excluded from hashing.
- Special files behavior during update:
  - Dot-files (e.g., .gitignore, .env) and SQL scripts update[name].sql / rollback[name].sql ARE hashed and listed in manifest.json.
  - The Update Manager will NOT copy dot-files or these SQL scripts into the application root during install; SQL files may be executed, and dot-files remain in the extracted working directory.

Signature format (pure-PHP/libsodium)
- manifest.json.sig (JSON) contains:
  - alg: "ed25519-blake2b-512"
  - pub: base64url-encoded Ed25519 public key (32 bytes)
  - sig: base64url-encoded Ed25519 signature (64 bytes) over the prehash "XNAV-MANIFEST\0" || blake2b_512(manifest.json bytes)
  - ts: Unix timestamp

Verifier behavior (Update Manager)
- Requires manifest.json.sig.
- Approved keys come from UPDATE_PACKAGES_APPROVED_PUBLIC_KEYS (.env) in the same folder as index.php/recovery.php.

Troubleshooting
- ZipArchive not found: enable/install the php-zip (ZipArchive) extension for your PHP
- libsodium missing: ensure sodium is enabled in your PHP build (php -m | findstr sodium)
- Signature verification fails:
  - Ensure the public key (seed.pub content) is listed in UPDATE_PACKAGES_APPROVED_PUBLIC_KEYS (.env)
  - Ensure you’re using the correct seed/seed-pass when packaging

Release checklist
- Bump version via --version
- Confirm required PHP version and extensions via --min-php and --extensions if applicable
- Run the package command and archive the generated ZIP
- Test installing through the Update Manager (index.php) in a safe environment first
