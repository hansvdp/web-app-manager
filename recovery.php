<?php
// Standalone Update Manager - recovery.php
session_start();
ignore_user_abort(true);
set_time_limit(0);

require_once __DIR__ . DIRECTORY_SEPARATOR . 'helpers.php';
load_env_file(__DIR__ . DIRECTORY_SEPARATOR . '.env');

$uploadsDir = rtrim(env('UPLOADS_DIR', '..' . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'uploads' . DIRECTORY_SEPARATOR), "\\/") . DIRECTORY_SEPARATOR;
ensure_dir($uploadsDir);
ensure_dir($uploadsDir . 'updates' . DIRECTORY_SEPARATOR);

$approvedUsers = array_map('strtoupper', array_map('trim', array_filter(explode(',', env('APPROVED_USERS', '')))));

function is_logged_in(): bool { return isset($_SESSION['am_user']); }
function render_header(string $title = 'App recovery') {
  echo "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>";
  echo "<title>" . htmlspecialchars($title) . "</title>";
  $localBootstrap = '../../bootstrap.css';
  if (file_exists(__DIR__ . '/../../bootstrap.css')) echo "<link rel='stylesheet' href='" . $localBootstrap . "'>"; else echo "<link href='https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css' rel='stylesheet'>";
  echo "</head><body class='container py-4'>";
}
function render_footer(){ echo "</body></html>"; }

if (isset($_GET['status'])) {
  $token = preg_replace('/[^A-Za-z0-9_-]/', '', $_GET['status']);
  $logFile = $uploadsDir . 'updates' . DIRECTORY_SEPARATOR . 'progress-' . $token . '.log';
  header('Content-Type: text/plain');
  echo read_progress($logFile);
  exit;
}

$err = '';
$ok = '';

// Login handling
if (isset($_POST['action']) && $_POST['action'] === 'login') {
  $u = trim($_POST['username'] ?? '');
  $p = (string)($_POST['password'] ?? '');
  $auth = ldap_authenticate($u, $p);
  if ($auth === false) {
    $err = 'Login failed';
  } elseif (!in_array(strtoupper($auth), $approvedUsers)) {
    $err = 'User not approved for recovery';
  } else {
    $_SESSION['am_user'] = strtoupper($auth);
    header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
    exit;
  }
}
if (isset($_GET['logout'])) { session_destroy(); header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?')); exit; }

// Two-step Recovery flow
$confirmPending = false;
$confirmData = null;

// Step 1: prepare confirmation (determine target version and warn if rollback SQL exists)
if (is_logged_in() && isset($_POST['action']) && $_POST['action'] === 'prepare') {
  $managedName = trim($_POST['managed_app'] ?? '');
  $apps = list_managed_apps();
  if ($managedName === '' || !isset($apps[$managedName])) {
    $err = 'Please select a valid managed app.';
  } else {
    $baseDir = $uploadsDir . 'updates' . DIRECTORY_SEPARATOR . $managedName . DIRECTORY_SEPARATOR;
    if (!is_dir($baseDir)) {
      $err = 'No update history found for this app.';
    } else {
      $versions = [];
      foreach (new DirectoryIterator($baseDir) as $f) {
        if ($f->isDir() && !$f->isDot()) $versions[] = $f->getFilename();
      }
      if (count($versions) === 0) {
        $err = 'No versions found in update history.';
      } else {
        usort($versions, 'version_compare');
        $version = end($versions);
        $workDir = $baseDir . $version;
        $hasRollbackSql = false;
        if (is_dir($workDir)) {
          foreach (new DirectoryIterator($workDir) as $f) {
            if ($f->isFile() && preg_match('/^rollback\[(.+)]\.sql$/', $f->getFilename())) { $hasRollbackSql = true; break; }
          }
        }
        $confirmPending = true;
        $confirmData = [
          'managed_app' => $managedName,
          'version' => $version,
          'hasRollback' => $hasRollbackSql,
        ];
      }
    }
  }
}

// Step 2: actual recovery after confirmation
if (is_logged_in() && isset($_POST['action']) && $_POST['action'] === 'recover-confirm') {
  $managedName = trim($_POST['managed_app'] ?? '');
  $postedVersion = trim($_POST['version'] ?? '');
  $apps = list_managed_apps();
  if ($managedName === '' || !isset($apps[$managedName])) {
    $err = 'Please select a valid managed app.';
  } else {
    $token = random_token(12);
    $progressFile = $uploadsDir . 'updates' . DIRECTORY_SEPARATOR . 'progress-' . $token . '.log';
    @unlink($progressFile);
    write_progress($progressFile, 'Starting recovery for ' . $managedName);

    $baseDir = $uploadsDir . 'updates' . DIRECTORY_SEPARATOR . $managedName . DIRECTORY_SEPARATOR;
    if (!is_dir($baseDir)) {
      $err = 'No update history found for this app.';
    } else {
      // Determine target version: prefer the posted version if it exists; else use latest available
      $versions = [];
      foreach (new DirectoryIterator($baseDir) as $f) {
        if ($f->isDir() && !$f->isDot()) $versions[] = $f->getFilename();
      }
      if (count($versions) === 0) {
        $err = 'No versions found in update history.';
      } else {
        usort($versions, 'version_compare');
        $version = in_array($postedVersion, $versions, true) ? $postedVersion : end($versions);
        $workDir = $baseDir . $version;
        $backupDir = $workDir . DIRECTORY_SEPARATOR . 'backup';
        if (!is_dir($backupDir)) {
          $err = 'Backup folder missing for version ' . $version;
        } else {
          $appRoot = rtrim($apps[$managedName], "\\/");
          // Restore files from backup
          write_progress($progressFile, 'Restoring files from backup for version ' . $version . ' ...');
          rrcopy($backupDir, $appRoot);

          // Execute all rollback[name].sql files
          $it = new DirectoryIterator($workDir);
          foreach ($it as $f) {
            if ($f->isFile() && preg_match('/^rollback\[(.+)]\.sql$/', $f->getFilename(), $m)) {
              $name = $m[1];
              $pdoEnv = $workDir . DIRECTORY_SEPARATOR . 'pdo-' . $name . '.env';
              $chk = load_pdo_env($pdoEnv);
              if ($chk === true) {
                $pdo = make_pdo_from_env();
                if ($pdo instanceof PDO) {
                  write_progress($progressFile, 'Running rollback SQL for ' . $name . '...');
                  sql_run_file($pdo, $f->getPathname());
                }
              }
            }
          }

          // Restore version.key from backup if present; otherwise, fall back to previous version value
          $vk = $appRoot . DIRECTORY_SEPARATOR . 'version.key';
          $backupVK = $backupDir . DIRECTORY_SEPARATOR . 'version.key';
          if (file_exists($backupVK)) {
            @copy($backupVK, $vk);
          } else {
            $prev = (count($versions) >= 2) ? $versions[count($versions)-2] : '0.0.0';
            file_put_contents_atomic($vk, (string)$prev);
          }

          // Remove the version folder
          write_progress($progressFile, 'Cleaning version folder ' . $version . ' ...');
          rrmdir($workDir);

          write_progress($progressFile, 'Recovery finished.');
          $ok = 'Recovered to previous state. <a href=?status=' . urlencode($token) . ' target=_blank>View log</a>';
        }
      }
    }
  }
}

render_header('App recovery');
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
  echo "<div class='d-flex justify-content-between align-items-center mb-3'><h3>Recover last installed version</h3><div><span class='me-2'>Signed in as <strong>" . htmlspecialchars($_SESSION['am_user']) . "</strong></span><a class='btn btn-outline-secondary btn-sm' href='?logout=1'>Logout</a></div></div>";
  if ($confirmPending && is_array($confirmData)) {
    $mn = htmlspecialchars($confirmData['managed_app']);
    $vv = htmlspecialchars($confirmData['version']);
    echo "<div class='card border-warning mb-3'><div class='card-body'>";
    echo "<h5 class='card-title'>Confirm recovery</h5>";
    echo "<p class='card-text'>You are about to recover <strong>{$mn}</strong> to version <strong>{$vv}</strong>.</p>";
    if (!empty($confirmData['hasRollback'])) {
      echo "<div class='alert alert-danger'><strong>Warning:</strong> rollback SQL scripts were found for this update. Continuing will execute database rollbacks which may destroy or alter data.</div>";
    }
    echo "<form method='post' class='d-flex gap-2'>";
    echo "<input type='hidden' name='managed_app' value='{$mn}'>";
    echo "<input type='hidden' name='version' value='{$vv}'>";
    echo "<button class='btn btn-danger' name='action' value='recover-confirm'>Confirm recovery</button>";
    echo "<a class='btn btn-secondary' href='" . htmlspecialchars(strtok($_SERVER['REQUEST_URI'], '?')) . "'>Cancel</a>";
    echo "</form>";
    echo "</div></div>";
  } else {
    if (count($apps) === 0) {
      echo "<div class='alert alert-warning'>No managed apps configured. Set MANAGED_APPS in .env.</div>";
    } else {
      echo "<form method='post' class='card p-3'>";
      echo "<div class='mb-3'><label class='form-label'>Managed application</label><select class='form-select' name='managed_app' required>";
      echo "<option value=''>-- select --</option>";
      foreach ($apps as $name => $path) {
        echo "<option value='" . htmlspecialchars($name) . "'>" . htmlspecialchars($name) . "</option>";
      }
      echo "</select><div class='form-text'>After selecting an app, you will be asked to confirm the target version before recovery starts.</div></div>";
      echo "<button class='btn btn-primary' name='action' value='prepare'>Review recovery</button>";
      echo "</form>";
    }
  }
}
render_footer();
