<?php
/**
 * XNav App Package Builder
 *
 * Creates a distributable ZIP package for an app folder:
 * - Generates manifest.json from the given source directory
 * - MD5 generation includes all files except version.key (if present)
 * - Signs manifest.json using Pure-PHP/libsodium producing manifest.json.sig (recommended and only supported method)
 * - Produces ZIP named app_name_1_0_0.zip (version dots replaced by underscores)
 *
 * Usage (PowerShell examples):
 *   php package.php --app xnav --version 1.0.0 --source ..\\.. --seed-file C:\\secrets\\xnav.seed.enc --seed-pass-file C:\\secrets\\seed.pass
 *   php package.php --help
 */

// --- Helpers (base64url + seed decrypt) ------------------------------------
function b64u(string $bin): string { return rtrim(strtr(base64_encode($bin), '+/', '-_'), '='); }
function b64u_dec(string $s): string {
    $s = strtr($s, '-_', '+/');
    $pad = strlen($s) % 4; if ($pad) $s .= str_repeat('=', 4 - $pad);
    $out = base64_decode($s, true);
    return $out === false ? '' : $out;
}
function prehash_manifest(string $bytes): string { return "XNAV-MANIFEST\0" . sodium_crypto_generichash($bytes, '', 64); }

function decrypt_seed_from_file(string $path, ?string $pass): string|false {
    $raw = @file_get_contents($path);
    if ($raw === false) return false;
    $trim = trim($raw);
    // Try JSON-encrypted format
    $o = json_decode($trim, true);
    if (is_array($o) && isset($o['ct'], $o['salt'], $o['nonce'])) {
        if ($pass === null) return false;
        $salt = b64u_dec($o['salt']);
        $nonce = b64u_dec($o['nonce']);
        $ct = b64u_dec($o['ct']);
        if (strlen($salt) !== 16) return false; // SODIUM_CRYPTO_PWHASH_SALTBYTES
        if (strlen($nonce) !== 24) return false; // SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES
        $key = sodium_crypto_pwhash(
            32, // key length
            $pass,
            $salt,
            3, // opslimit (moderate)
            67108864, // memlimit (64 MiB)
            2 // alg: Argon2id v1.3
        );
        $seed = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ct, "xnav-seed", $nonce, $key);
        return $seed === false ? false : $seed;
    }
    // Else, treat as: base64url(32), base64(32), hex(64), or raw 32 bytes
    $bin = b64u_dec($trim);
    if ($bin === '') $bin = base64_decode($trim, true) ?: '';
    if ($bin === '' && preg_match('/^[0-9a-fA-F]{64}$/', $trim)) $bin = hex2bin($trim);
    if ($bin !== '' && strlen($bin) === 32) return $bin;
    if (strlen($raw) === 32) return $raw; // raw bytes
    return false;
}

function encrypt_seed_to_json(string $seed, string $pass): string {
    // Create salt and derive key with Argon2id moderate params
    $salt = random_bytes(16); // SODIUM_CRYPTO_PWHASH_SALTBYTES
    $key = sodium_crypto_pwhash(
        32,
        $pass,
        $salt,
        3, // moderate opslimit
        67108864, // 64 MiB
        2 // Argon2id13
    );
    $nonce = random_bytes(24); // XChaCha20-Poly1305 IETF
    $ct = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($seed, "xnav-seed", $nonce, $key);
    return json_encode([
        'kdf' => 'argon2id13/moderate',
        'salt' => b64u($salt),
        'nonce' => b64u($nonce),
        'ct' => b64u($ct),
    ], JSON_UNESCAPED_SLASHES);
}

// --- Basic CLI parsing -----------------------------------------------------
function parse_args(array $argv): array {
    $opts = [
        'app' => null,
        'version' => null,
        'source' => null,
        // Libsodium seed options (only supported signing method)
        'seed' => null, // base64url/base64/hex/raw 32-byte seed inline (not recommended)
        'seed-file' => null, // seed file path (raw 32 bytes or encrypted JSON)
        'seed-pass' => null, // passphrase to decrypt seed-file (Argon2id + XChaCha20-Poly1305)
        'seed-pass-file' => null, // file containing passphrase
        // Seed generation
        'generate-seed-set' => null, // boolean flag (no value needed)
        // Manifest metadata
        'min-php' => null,
        'min-version' => null,
        'extensions' => null, // comma separated
        'out' => null, // output directory for zip (default: current working dir)
    ];
    foreach ($argv as $arg) {
        if (!str_starts_with($arg, '--')) continue;
        $arg = substr($arg, 2);
        if ($arg === 'generate-seed-set') { $opts['generate-seed-set'] = '1'; continue; }
        $parts = explode('=', $arg, 2);
        $k = $parts[0];
        $v = isset($parts[1]) ? $parts[1] : null;
        if ($v === null) continue;
        if (array_key_exists($k, $opts)) {
            $opts[$k] = $v;
        }
    }
    return $opts;
}

function print_help(): void {
    $help = "\nXNav App Package Builder\n\n" .
        "Seed generation:\n" .
        "  --generate-seed-set    Generate a new seed set (seed.enc + seed.pub) and exit.\n" .
        "                         Uses --seed-pass/--seed-pass-file to encrypt seed.enc.\n" .
        "                         Output files are written to --out (or current directory).\n\n" .
        "Required (for packaging):\n" .
        "  --app=<name>           Application name (e.g., xnav)\n" .
        "  --version=<ver>        Version (e.g., 1.0.0)\n" .
        "  --source=<dir>         Folder to package (walked recursively)\n\n" .
        "Signer (required for packaging):\n" .
        "  --seed-file=<file>     32-byte Ed25519 seed file (raw or encrypted JSON) [recommended]\n" .
        "    or --seed=<value>    Seed provided inline (base64url/base64/hex/raw)\n\n" .
        "Libsodium seed options:\n" .
        "  --seed-pass=<pass>     Passphrase to decrypt an encrypted seed-file (and to encrypt when generating)\n" .
        "  --seed-pass-file=<f>   File containing the passphrase for seed decryption/encryption\n\n" .
        "Manifest meta:\n" .
        "  --min-php=<ver>        Minimum PHP version required (e.g., 8.1)\n" .
        "  --min-version=<ver>    Minimum installed app version required (e.g., 0.9.0)\n" .
        "  --extensions=<list>    Comma-separated PHP extensions required (e.g., curl,ldap)\n" .
        "  --out=<dir>            Output directory for the resulting zip or generated keys (default: current dir)\n\n" .
        "Notes:\n" .
        "- filesUpdated includes all files except version.key (if present).\n" .
        "- Dotfiles and SQL scripts are hashed and listed, but the updater will NOT copy them into the application root.\n" .
        "- The ZIP includes the full source directory (as-is), plus manifest.json and manifest.json.sig at the root.\n" .
        "- ZIP filename pattern: <app>_<version with dots replaced by underscores>.zip\n\n" .
        "Examples:\n" .
        "  # Generate an encrypted seed set (writes seed.enc + seed.pub)\n" .
        "  php package.php --generate-seed-set --seed-pass-file=C:\\secrets\\seed.pass --out=C:\\secrets\n\n" .
        "  # Package using the encrypted seed\n" .
        "  php package.php --app=xnav --version=1.0.0 --source=..\\.. --seed-file=C:\\secrets\\seed.enc --seed-pass-file=C:\\secrets\\seed.pass\n\n";
    fwrite(STDOUT, $help);
}

if (in_array('--help', $argv, true) || in_array('-h', $argv, true)) {
    print_help();
    exit(0);
}

$args = parse_args($argv);

// Determine output directory early
$outDir = $args['out'] ? rtrim($args['out'], "\\/") : getcwd();
if (!is_dir($outDir)) { @mkdir($outDir, 0777, true); }

// Handle seed generation shortcut
if (!empty($args['generate-seed-set'])) {
    // Read passphrase (optional)
    $seedPassGen = null;
    if (!empty($args['seed-pass-file'])) {
        $spf = $args['seed-pass-file'];
        if (!is_file($spf) || !is_readable($spf)) { fwrite(STDERR, "Seed passphrase file not readable: {$spf}\n"); exit(5); }
        $seedPassGen = rtrim((string)file_get_contents($spf), "\r\n");
    } elseif (!empty($args['seed-pass'])) {
        $seedPassGen = $args['seed-pass'];
    }
    $seed = random_bytes(32);
    $kp = sodium_crypto_sign_seed_keypair($seed);
    $pk = sodium_crypto_sign_publickey($kp);

    $encPath = $outDir . DIRECTORY_SEPARATOR . 'seed.enc';
    $pubPath = $outDir . DIRECTORY_SEPARATOR . 'seed.pub';

    if ($seedPassGen !== null && $seedPassGen !== '') {
        $json = encrypt_seed_to_json($seed, $seedPassGen);
        if (@file_put_contents($encPath, $json) === false) { fwrite(STDERR, "Failed to write {$encPath}\n"); exit(7); }
    } else {
        if (@file_put_contents($encPath, $seed) === false) { fwrite(STDERR, "Failed to write {$encPath}\n"); exit(7); }
    }
    if (@file_put_contents($pubPath, b64u($pk) . "\n") === false) { fwrite(STDERR, "Failed to write {$pubPath}\n"); exit(7); }

    fwrite(STDOUT, "Seed set generated:\n  Private (seed.enc): {$encPath}\n  Public (seed.pub):  {$pubPath}\n  Public key (paste into UPDATE_PACKAGES_APPROVED_PUBLIC_KEYS):\n    " . b64u($pk) . "\n");
    exit(0);
}

// Validate required arguments for packaging
$missing = [];
foreach (['app', 'version', 'source'] as $req) {
    if (empty($args[$req])) $missing[] = $req;
}
if ($missing) {
    fwrite(STDERR, "Missing required arguments: " . implode(', ', $missing) . "\nUse --help for usage.\n");
    exit(2);
}
// Ensure seed-based signing is specified
if (empty($args['seed']) && empty($args['seed-file'])) {
    fwrite(STDERR, "Provide a signer: --seed-file or --seed.\n");
    exit(2);
}

$appName = $args['app'];
$version = $args['version'];
$sourceDir = rtrim($args['source'], "\\/");
$minPhp = $args['min-php'] ?? '8.0';
$minVersion = $args['min-version'] ?? null;
$extensions = isset($args['extensions']) && $args['extensions'] !== ''
    ? array_values(array_filter(array_map('trim', explode(',', $args['extensions']))))
    : [];

// Libsodium seed input
$seedPass = null;
if (!empty($args['seed-pass-file'])) {
    $spf = $args['seed-pass-file'];
    if (!is_file($spf) || !is_readable($spf)) { fwrite(STDERR, "Seed passphrase file not readable: {$spf}\n"); exit(5); }
    $seedPass = rtrim((string)file_get_contents($spf), "\r\n");
} elseif (!empty($args['seed-pass'])) {
    $seedPass = $args['seed-pass'];
}
$seed = null;
if (!empty($args['seed-file'])) {
    $seed = decrypt_seed_from_file($args['seed-file'], $seedPass);
    if ($seed === false) { fwrite(STDERR, "Could not read/decrypt seed file.\n"); exit(5); }
} elseif (!empty($args['seed'])) {
    // Try to decode inline seed
    $inline = $args['seed'];
    $bin = b64u_dec($inline); if ($bin === '') $bin = base64_decode($inline, true) ?: '';
    if ($bin === '' && preg_match('/^[0-9a-fA-F]{64}$/', $inline)) $bin = hex2bin($inline);
    if ($bin !== '' && strlen($bin) === 32) { $seed = $bin; }
    else { fwrite(STDERR, "Invalid inline seed: must be 32 bytes (base64url/base64/hex/raw).\n"); exit(5); }
}

if (!is_dir($sourceDir)) {
    fwrite(STDERR, "Source directory not found: {$sourceDir}\n");
    exit(3);
}
if (!is_dir($outDir)) {
    fwrite(STDERR, "Output directory not found: {$outDir}\n");
    exit(5);
}

// Create a temp working dir for manifest/signing
$work = sys_get_temp_dir() . DIRECTORY_SEPARATOR . ('xnav_pkg_' . getmypid() . '_' . time());
if (!@mkdir($work, 0777, true)) {
    fwrite(STDERR, "Failed to create working directory: {$work}\n");
    exit(6);
}

// Build filesUpdated list (relative paths, md5 hashes), honoring exclusions.
function should_skip_md5(string $relPath): bool {
    $base = basename($relPath);
    // Only skip version.key from hashing
    if (strcasecmp($base, 'version.key') === 0) return true;
    return false;
}

function iter_files(string $root): Generator {
    $rii = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
    foreach ($rii as $file) {
        /** @var SplFileInfo $file */
        if ($file->isFile()) yield $file->getPathname();
    }
}

$filesUpdated = [];
$sourceLen = strlen($sourceDir) + 1; // +1 for separator
foreach (iter_files($sourceDir) as $absPath) {
    $rel = str_replace(['\\', '/'], '/', substr($absPath, $sourceLen));
    if (should_skip_md5($rel)) continue;
    $hash = md5_file($absPath);
    if ($hash === false) {
        fwrite(STDERR, "Failed to hash file: {$rel}\n");
        // Non-fatal; skip this file
        continue;
    }
    $filesUpdated[] = [
        'file' => $rel,
        'md5' => $hash,
    ];
}

// Construct manifest structure
$manifest = [
    'app_name' => $appName,
    'version' => $version,
    'min-requirements' => [
        'php' => $minPhp ?: PHP_VERSION,
        'extensions' => $extensions,
        'version' => $minVersion ?: $version, // by default require current version
    ],
    'filesUpdated' => $filesUpdated,
];

$manifestPath = $work . DIRECTORY_SEPARATOR . 'manifest.json';
$manifestJson = json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
if ($manifestJson === false) {
    fwrite(STDERR, "Failed to encode manifest.json\n");
    exit(7);
}
file_put_contents($manifestPath, $manifestJson);

$generatedSigNew = null;

// Pure-PHP/libsodium signature (recommended)
if ($seed !== null) {
    $kp = sodium_crypto_sign_seed_keypair($seed);
    $sk = sodium_crypto_sign_secretkey($kp);
    $pk = sodium_crypto_sign_publickey($kp);
    $msg = prehash_manifest($manifestJson);
    $sig = sodium_crypto_sign_detached($msg, $sk);
    $sigObj = [
        'alg' => 'ed25519-blake2b-512',
        'pub' => b64u($pk),
        'sig' => b64u($sig),
        'ts'  => time(),
    ];
    $sigPath = $work . DIRECTORY_SEPARATOR . 'manifest.json.sig';
    file_put_contents($sigPath, json_encode($sigObj, JSON_UNESCAPED_SLASHES));
    $generatedSigNew = $sigPath;
}


// Create zip
if (!class_exists('ZipArchive')) {
    fwrite(STDERR, "PHP ZipArchive extension is required to create packages.\n");
    exit(11);
}
$zipName = sprintf('%s_%s.zip', $appName, str_replace('.', '_', $version));
$outZip = $outDir . DIRECTORY_SEPARATOR . $zipName;

$zip = new ZipArchive();
if ($zip->open($outZip, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
    fwrite(STDERR, "Failed to create ZIP: {$outZip}\n");
    exit(12);
}

// Add all source files preserving relative structure
foreach (iter_files($sourceDir) as $absPath) {
    $rel = str_replace(['\\', '/'], '/', substr($absPath, $sourceLen));
    $zip->addFile($absPath, $rel);
}
// Add manifest + signatures at the root
$zip->addFile($manifestPath, 'manifest.json');
if ($generatedSigNew) $zip->addFile($generatedSigNew, 'manifest.json.sig');
$zip->close();

// Cleanup temp work dir
$it = new RecursiveDirectoryIterator($work, FilesystemIterator::SKIP_DOTS);
$files = new RecursiveIteratorIterator($it, RecursiveIteratorIterator::CHILD_FIRST);
foreach ($files as $file) {
    /** @var SplFileInfo $file */
    if ($file->isDir()) @rmdir($file->getPathname()); else @unlink($file->Pathname);
}
@rmdir($work);

fwrite(STDOUT, "Package created: {$outZip}\n");
exit(0);
