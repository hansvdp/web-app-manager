<?php
// Standalone helpers for app-management (do not depend on main project)
// Minimal .env loader (compatible with simple KEY="VALUE" or KEY=VALUE)
function load_env_file(string $path): void {
  if (!file_exists($path)) return;
  $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
  foreach ($lines as $line) {
    $line = trim($line);
    if ($line === '' || $line[0] === '#' ) continue;
    $pos = strpos($line, '=');
    if ($pos === false) continue;
    $key = trim(substr($line, 0, $pos));
    $val = trim(substr($line, $pos+1));
    if ((str_starts_with($val, '"') && str_ends_with($val, '"')) || (str_starts_with($val, "'") && str_ends_with($val, "'"))) {
      $val = substr($val, 1, -1);
    }
    $_ENV[$key] = $val;
  }
}

function env(string $key, $default = null) {
  return array_key_exists($key, $_ENV) ? $_ENV[$key] : $default;
}

function ensure_dir(string $dir): void {
  if (!is_dir($dir)) {
    @mkdir($dir, 0777, true);
  }
}

function get_last_path_segment(string $path): string {
  $path = rtrim($path, "\\/ ");
  $parts = preg_split('/[\\\\\/]/', $path);
  return end($parts) ?: $path;
}

function compare_versions(string $a, string $b): int {
  return version_compare($a, $b);
}

function random_token(int $len = 16): string {
  return rtrim(strtr(base64_encode(random_bytes($len)), '+/', '-_'), '=');
}

function write_progress(string $file, string $message): void {
  $ts = date('Y-m-d H:i:s');
  @file_put_contents($file, "[$ts] $message\n", FILE_APPEND);
}

function read_progress(string $file): string {
  return file_exists($file) ? file_get_contents($file) : '';
}

function extract_zip(string $zipPath, string $toDir): bool|string {
  $zip = new ZipArchive();
  if ($zip->open($zipPath) !== true) return 'Could not open ZIP file';
  ensure_dir($toDir);
  if (!$zip->extractTo($toDir)) { $zip->close(); return 'Could not extract ZIP file'; }
  $zip->close();
  return true;
}

function rrmdir(string $dir): void {
  if (!is_dir($dir)) return;
  $items = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::CHILD_FIRST
  );
  foreach ($items as $item) {
    if ($item->isDir()) rmdir($item->getPathname()); else @unlink($item->getPathname());
  }
  @rmdir($dir);
}

function rrcopy(string $src, string $dst): void {
  $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($src, FilesystemIterator::SKIP_DOTS));
  foreach ($it as $file) {
    $target = $dst . DIRECTORY_SEPARATOR . substr($file->getPathname(), strlen($src) + 1);
    ensure_dir(dirname($target));
    copy($file->getPathname(), $target);
  }
}

function file_put_contents_atomic(string $filename, string $data): bool {
  $tmp = $filename . '.tmp.' . uniqid('', true);
  if (file_put_contents($tmp, $data) === false) return false;
  return @rename($tmp, $filename);
}

// ---- Base64URL helpers -----------------------------------------------------
function b64u(string $bin): string { return rtrim(strtr(base64_encode($bin), '+/', '-_'), '='); }
function b64u_dec(string $s): string {
  $s = strtr($s, '-_', '+/');
  $pad = strlen($s) % 4; if ($pad) $s .= str_repeat('=', 4 - $pad);
  $out = base64_decode($s, true);
  return $out === false ? '' : $out;
}

// ---- Signing prehash (domain-separated) ------------------------------------
function prehash_manifest(string $bytes): string {
  return "XNAV-MANIFEST\0" . sodium_crypto_generichash($bytes, '', 64);
}

// Simple LDAP authentication similar to main project
function ldap_authenticate(string $username, string $password): string|false {
  $ldapServer = env('LDAP_SERVER', '');
  $defaultDomain = env('LDAP_DEFAULT_DOMAIN', 'komax.org');
  if ($ldapServer === '') return false;
  // Normalize username, allow DOMAIN\user or user@domain or user
  $user = $username;
  if (!str_contains($user, '\\') && !str_contains($user, '@')) {
    $user = $defaultDomain . '\\' . $user;
  }
  $conn = @ldap_connect($ldapServer);
  if ($conn === false) return false;
  if (defined('LDAP_OPT_PROTOCOL_VERSION')) @ldap_set_option($conn, LDAP_OPT_PROTOCOL_VERSION, 3);
  if (defined('LDAP_OPT_REFERRALS')) @ldap_set_option($conn, LDAP_OPT_REFERRALS, 0);
  $bind = @ldap_bind($conn, $user, $password);
  if (!$bind) return false;
  // Determine simple username in uppercase (strip domain if present)
  if (str_contains($username, '\\')) {
    $simple = strtoupper(substr($username, strpos($username, '\\')+1));
  } elseif (str_contains($username, '@')) {
    $simple = strtoupper(substr($username, 0, strpos($username, '@')));
  } else {
    $simple = strtoupper($username);
  }
  return $simple;
}

function list_managed_apps(): array {
  $apps = array_map('trim', array_filter(explode(',', env('MANAGED_APPS', ''))));
  $out = [];
  foreach ($apps as $path) {
    $name = get_last_path_segment($path);
    $out[$name] = $path;
  }
  return $out;
}


// ---- New pure-PHP signature verification (manifest.json.sig) ---------------
function verify_manifest_sig(string $manifestPath, string $sigPath): bool {
  if (!function_exists('sodium_crypto_sign_verify_detached')) return false;
  $m = @file_get_contents($manifestPath);
  $sj = @file_get_contents($sigPath);
  if ($m === false || $sj === false) return false;
  $o = json_decode($sj, true);
  if (!is_array($o)) return false;
  if (($o['alg'] ?? '') !== 'ed25519-blake2b-512') return false;
  $pub = b64u_dec($o['pub'] ?? '');
  $sig = b64u_dec($o['sig'] ?? '');
  if (strlen($pub) !== 32) return false;
  if (strlen($sig) !== 64) return false;
  // Approved keys: list base64url(pub32) in UPDATE_PACKAGES_APPROVED_PUBLIC_KEYS
  $keysEnv = env('UPDATE_PACKAGES_APPROVED_PUBLIC_KEYS', '');
  $approved = array_map('trim', array_filter(explode(',', $keysEnv)));
  $pubB64u = b64u($pub);
  if (!in_array($pubB64u, $approved, true)) return false;
  $msg = prehash_manifest($m);
  return sodium_crypto_sign_verify_detached($sig, $msg, $pub);
}

function parse_manifest(string $path): array|string {
  $json = @file_get_contents($path);
  if ($json === false) return 'Could not read manifest.json';
  $data = json_decode($json, true);
  if (!is_array($data)) return 'manifest.json is not valid JSON';
  return $data;
}

function validate_md5s(string $root, array $filesUpdated): array {
  $failed = [];
  foreach ($filesUpdated as $entry) {
    if (!isset($entry['file']) || !isset($entry['md5'])) { $failed[] = $entry['file'] ?? '(unknown)'; continue; }
    $p = $root . DIRECTORY_SEPARATOR . str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $entry['file']);
    if (!file_exists($p)) { $failed[] = $entry['file']; continue; }
    $hash = md5_file($p);
    if (strtolower($hash) !== strtolower($entry['md5'])) $failed[] = $entry['file'];
  }
  return $failed;
}

function sql_run_file(PDO $pdo, string $sqlFile): bool|string {
  $sql = @file_get_contents($sqlFile);
  if ($sql === false) return 'Could not read SQL file';
  try {
    $pdo->beginTransaction();
    $pdo->exec($sql);
    $pdo->commit();
    return true;
  } catch (Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    return $e->getMessage();
  }
}

function load_pdo_env(string $file): bool|string {
  if (!file_exists($file)) return 'Missing PDO env file ' . basename($file);
  load_env_file($file);
  foreach (['PDO_DSN','PDO_USER','PDO_PASSWORD'] as $k) {
    if (!isset($_ENV[$k])) return 'Missing ' . $k . ' in ' . basename($file);
  }
  return true;
}

function make_pdo_from_env(): PDO|string {
  try {
    $pdo = new PDO(env('PDO_DSN', ''), env('PDO_USER', ''), env('PDO_PASSWORD', ''));
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    return $pdo;
  } catch (Throwable $e) {
    return $e->getMessage();
  }
}
