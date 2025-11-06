<?php
// Standalone Update Manager (Task 3) - index.php
// Do not rely on main project includes. Uses local helpers.php
session_start();
ignore_user_abort(true);
set_time_limit(0);

require_once __DIR__ . DIRECTORY_SEPARATOR . 'helpers.php';

// Load .env (local to this folder)
load_env_file(__DIR__ . DIRECTORY_SEPARATOR . '.env');
$uploadsDir = rtrim(env('UPLOADS_DIR', '..' . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'uploads' . DIRECTORY_SEPARATOR), "\\/") . DIRECTORY_SEPARATOR;
ensure_dir($uploadsDir);
ensure_dir($uploadsDir . 'updates' . DIRECTORY_SEPARATOR);

$approvedUsers = array_map('trim', array_filter(explode(',', env('APPROVED_USERS', ''))));
$approvedUsers = array_map('strtoupper', $approvedUsers);

function is_logged_in(): bool
{
  return isset($_SESSION['am_user']);
}

function render_header(string $title = 'App management')
{
  echo "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>";
  echo "<title>" . htmlspecialchars($title) . "</title>";
  // Use repo bootstrap.css if present, otherwise CDN
  $localBootstrap = '../../bootstrap.css';
  if (file_exists(__DIR__ . '/../../bootstrap.css')) {
    echo "<link rel='stylesheet' href='" . $localBootstrap . "'>";
  } else {
    echo "<link href='https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css' rel='stylesheet'>";
  }
  echo "</head><body class='container py-4'>";
}

function render_footer()
{
  echo "</body></html>";
}

// Status endpoint for progress polling
if (isset($_GET['status'])) {
  $token = preg_replace('/[^A-Za-z0-9_-]/', '', $_GET['status']);
  $logFile = $uploadsDir . 'updates' . DIRECTORY_SEPARATOR . 'progress-' . $token . '.log';
  header('Content-Type: text/plain');
  echo read_progress($logFile);
  exit;
}

$err = '';
$ok = '';

// Handle login
if (isset($_POST['action']) && $_POST['action'] === 'login') {
  $u = trim($_POST['username'] ?? '');
  $p = (string)($_POST['password'] ?? '');
  $auth = ldap_authenticate($u, $p);
  if ($auth === false) {
    $err = 'Login failed';
  } else if (!in_array(strtoupper($auth), $approvedUsers)) {
    $err = 'User not approved for upgrades';
  } else {
    $_SESSION['am_user'] = strtoupper($auth);
    header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
    exit;
  }
}

// Handle logout
if (isset($_GET['logout'])) {
  session_destroy();
  header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
  exit;
}

// Handle upload + update
if (is_logged_in() && isset($_POST['action']) && $_POST['action'] === 'upload') {
  $managedName = trim($_POST['managed_app'] ?? '');
  $apps = list_managed_apps();
  if ($managedName === '' || !isset($apps[$managedName])) {
    $err = 'Please select a valid managed app.';
  } elseif (!isset($_FILES['zipfile']) || $_FILES['zipfile']['error'] !== UPLOAD_ERR_OK) {
    $err = 'Please choose a ZIP file to upload.';
  } else {
    $token = random_token(12);
    $progressFile = $uploadsDir . 'updates' . DIRECTORY_SEPARATOR . 'progress-' . $token . '.log';
    @unlink($progressFile);
    write_progress($progressFile, 'Starting update for ' . $managedName);

    $destZip = $uploadsDir . 'update_' . time() . '_' . $token . '.zip';
    if (!@move_uploaded_file($_FILES['zipfile']['tmp_name'], $destZip)) {
      $err = 'Could not save uploaded ZIP.';
    } else {
      // Begin process
      $appRoot = rtrim($apps[$managedName], "\\/");
      $stamp = (string)time();
      $workTemp = $uploadsDir . 'updates' . DIRECTORY_SEPARATOR . $stamp;
      ensure_dir($workTemp);

      write_progress($progressFile, 'Uploaded ZIP saved, extracting...');
      $ext = extract_zip($destZip, $workTemp);
      if ($ext !== true) {
        $err = (string)$ext;
      } else {
        // Verify manifest with new pure-PHP signature only
        $manifestPath = $workTemp . DIRECTORY_SEPARATOR . 'manifest.json';
        $sigNew = $workTemp . DIRECTORY_SEPARATOR . 'manifest.json.sig';
        if (!file_exists($manifestPath)) {
          $err = 'Missing manifest.json';
        } elseif (!file_exists($sigNew)) {
          $err = 'Missing manifest.json.sig (new signature)';
        } else {
          $verified = verify_manifest_sig($manifestPath, $sigNew);
          if (!$verified) {
            $err = 'Package signature failure';
          } else {
            $manifest = parse_manifest($manifestPath);
            if (!is_array($manifest)) {
              $err = $manifest;
            } else {
              // Validate manifest basics
              $mn = $manifest['app_name'] ?? '';
              $ver = $manifest['version'] ?? '';
              $minReq = $manifest['min-requirements'] ?? [];
              $minPhp = $minReq['php'] ?? '0.0.0';
              $minVersion = $minReq['version'] ?? '0.0.0';
              $exts = $minReq['extensions'] ?? [];

              if ($mn !== $managedName) {
                $err = 'Manifest app_name does not match selected app.';
              }
              if ($err === '' && compare_versions(PHP_VERSION, $minPhp) < 0) {
                $err = 'PHP version too low for this package.';
              }
              if ($err === '' && is_array($exts)) {
                foreach ($exts as $e) {
                  if (!extension_loaded($e)) {
                    $err = 'Missing PHP extension: ' . $e;
                    break;
                  }
                }
              }
              // Check current version
              if ($err === '') {
                $currentVer = '0.0.0';
                $vk = $appRoot . DIRECTORY_SEPARATOR . 'version.key';
                if (file_exists($vk)) $currentVer = trim((string)file_get_contents($vk));
                if (compare_versions($currentVer, $minVersion) < 0) {
                  $err = 'Installed version is below required minimum version (' . $minVersion . ').';
                }
              }

              // Validate md5s
              if ($err === '' && isset($manifest['filesUpdated']) && is_array($manifest['filesUpdated'])) {
                $failed = validate_md5s($workTemp, $manifest['filesUpdated']);
                if (count($failed) > 0) {
                  $err = sprintf('Package integrity failure: %s files hash mismatch', count($failed));
                }
              }

              // Prepare workdir rename to final structure
              if ($err === '') {
                $finalDir = $uploadsDir . 'updates' . DIRECTORY_SEPARATOR . $managedName . DIRECTORY_SEPARATOR . $ver;
                ensure_dir(dirname($finalDir));
                if (!@rename($workTemp, $finalDir)) {
                  $err = 'Could not prepare working directory.';
                } else {
                  $workTemp = $finalDir; // continue working here
                }
              }

              // Backup originals
              $backupDir = $workTemp . DIRECTORY_SEPARATOR . 'backup';
              if ($err === '') {
                ensure_dir($backupDir);
                foreach ($manifest['filesUpdated'] as $fu) {
                  $rel = str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $fu['file']);
                  $src = $appRoot . DIRECTORY_SEPARATOR . $rel;
                  $dst = $backupDir . DIRECTORY_SEPARATOR . $rel;
                  if (file_exists($src)) {
                    ensure_dir(dirname($dst));
                    if (!@copy($src, $dst)) {
                      $err = 'Failed creating backup for ' . $rel;
                      break;
                    }
                  }
                }
                // Also back up version.key explicitly if present (even though it is not part of filesUpdated)
                if ($err === '') {
                  $vkSrc = $appRoot . DIRECTORY_SEPARATOR . 'version.key';
                  if (file_exists($vkSrc)) {
                    $vkDst = $backupDir . DIRECTORY_SEPARATOR . 'version.key';
                    ensure_dir(dirname($vkDst));
                    if (!@copy($vkSrc, $vkDst)) {
                      // Do not hard-fail the entire update, but record progress for diagnostics
                      write_progress($progressFile, 'Warning: could not back up version.key');
                    }
                  }
                }
              }

              // Apply updated files
              if ($err === '') {
                write_progress($progressFile, 'Copying files...');
                foreach ($manifest['filesUpdated'] as $fu) {
                  $rel = str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $fu['file']);
                  // Skip copying dot-files and SQL scripts (but they were hashed)
                  $base = basename($rel);
                  $hasDotSegment = preg_match('/(^\.|\\\\\.|\/\.)/', str_replace(DIRECTORY_SEPARATOR, '/', $rel)) === 1;
                  $isSqlScript = preg_match('/^(update|rollback)\[[^\]]+\]\.sql$/i', $base) === 1;
                  if ($hasDotSegment || $isSqlScript) {
                    continue;
                  }
                  $from = $workTemp . DIRECTORY_SEPARATOR . $rel;
                  $to = $appRoot . DIRECTORY_SEPARATOR . $rel;
                  ensure_dir(dirname($to));
                  if (!@copy($from, $to)) {
                    $err = 'Failed updating file ' . $rel;
                    break;
                  }
                }
              }

              // Execute SQL updates if present
              $executedDBs = [];
              if ($err === '') {
                // Look for update[name].sql files in root of package
                $it = new DirectoryIterator($workTemp);
                foreach ($it as $f) {
                  if ($f->isFile() && preg_match('/^update\[(.+)]\.sql$/', $f->getFilename(), $m)) {
                    $name = $m[1];
                    $pdoEnv = $workTemp . DIRECTORY_SEPARATOR . 'pdo-' . $name . '.env';
                    $chk = load_pdo_env($pdoEnv);
                    if ($chk !== true) {
                      $err = (string)$chk;
                      break;
                    }
                    $pdo = make_pdo_from_env();
                    if (!($pdo instanceof PDO)) {
                      $err = (string)$pdo;
                      break;
                    }
                    write_progress($progressFile, 'Running SQL update for ' . $name . '...');
                    $res = sql_run_file($pdo, $f->getPathname());
                    if ($res !== true) {
                      $err = 'SQL update failed for ' . $name . ': ' . $res;
                      break;
                    }
                    $executedDBs[] = $name;
                  }
                }
              }

              // Rollback on errors
              if ($err !== '') {
                write_progress($progressFile, 'Error encountered, rolling back...');
                // Restore files
                if (is_dir($backupDir)) {
                  rrcopy($backupDir, $appRoot);
                }
                // Execute rollback for executed DBs and if failed DB known
                $namesToRollback = $executedDBs;
                // Also rollback the failing one if we have its name
                if (preg_match('/SQL update failed for (.+):/', $err, $mm)) $namesToRollback[] = $mm[1];
                $namesToRollback = array_unique($namesToRollback);
                foreach ($namesToRollback as $name) {
                  $pdoEnv = $workTemp . DIRECTORY_SEPARATOR . 'pdo-' . $name . '.env';
                  if (file_exists($pdoEnv)) {
                    $chk = load_pdo_env($pdoEnv);
                    if ($chk === true) {
                      $pdo = make_pdo_from_env();
                      if ($pdo instanceof PDO) {
                        $rb = $workTemp . DIRECTORY_SEPARATOR . 'rollback[' . $name . '].sql';
                        if (file_exists($rb)) {
                          write_progress($progressFile, 'Running rollback for ' . $name . '...');
                          sql_run_file($pdo, $rb);
                        }
                      }
                    }
                  }
                }
              } else {
                // Success => update version.key
                $vk = $appRoot . DIRECTORY_SEPARATOR . 'version.key';
                if (!file_put_contents_atomic($vk, (string)$ver)) {
                  $err = 'Could not update version.key';
                }
              }

              // Cleanup uploaded zip either way
              @unlink($destZip);

              if ($err === '') {
                write_progress($progressFile, 'Update finished successfully.');
                $ok = 'Update completed. <a href=?status=' . urlencode($token) . ' target=_blank>View log</a>';
              } else {
                write_progress($progressFile, 'Update failed: ' . $err);
              }
            }
          }
        }
        // If extraction failed, ensure temp dir is removed
        if ($err !== '' && is_dir($workTemp ?? '')) rrmdir($workTemp);
        if ($err !== '') {
          $ok = '<a href=?status=' . urlencode($token) . ' target=_blank>View log</a>';
        }
      }
    }
  }
}

// UI rendering
render_header('App management');
if ($err !== '') echo "<div class='alert alert-danger'>" . htmlspecialchars($err) . "</div>";
if ($ok !== '') echo "<div class='alert alert-success'>" . $ok . "</div>";

if (!is_logged_in()) {
  echo "<div class='row justify-content-center'><div class='col-md-6'><div class='card'><div class='card-header'>Sign in</div><div class='card-body'>";
  echo "<form method='post'><div class='mb-3'><label class='form-label'>Username</label><input class='form-control' name='username' required></div>";
  echo "<div class='mb-3'><label class='form-label'>Password</label><input type='password' class='form-control' name='password' required></div>";
  echo "<button class='btn btn-primary' name='action' value='login'>Sign in</button></form>";
  echo "</div></div></div></div>";
} else {
  $apps = list_managed_apps();
  echo "<div class='d-flex justify-content-between align-items-center mb-3'><h3>Upload and apply update</h3><div><span class='me-2'>Signed in as <strong>" . htmlspecialchars($_SESSION['am_user']) . "</strong></span><a class='btn btn-outline-secondary btn-sm' href='?logout=1'>Logout</a></div></div>";
  if (count($apps) === 0) {
    echo "<div class='alert alert-warning'>No managed apps configured. Set MANAGED_APPS in .env.</div>";
  } else {
    echo "<form method='post' enctype='multipart/form-data' class='card p-3'>";
    echo "<div class='mb-3'><label class='form-label'>Managed application</label><select class='form-select' name='managed_app' required>";
    echo "<option value=''>-- select --</option>";
    foreach ($apps as $name => $path) {
      echo "<option value='" . htmlspecialchars($name) . "'>" . htmlspecialchars($name) . "</option>";
    }
    echo "</select><div class='form-text'>Apps read from MANAGED_APPS (.env). Only last folder name is shown.</div></div>";
    echo "<div class='mb-3'><label class='form-label'>Update package (ZIP)</label><input type='file' class='form-control' name='zipfile' accept='.zip' required></div>";
    echo "<button class='btn btn-primary' name='action' value='upload'>Start update</button>";
    echo "</form>";
  }
}
render_footer();
