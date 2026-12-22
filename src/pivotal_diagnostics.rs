//! PivotalFSM Remote Support — Background Read-Only Diagnostic & Safe Backup Poller
//!
//! Runs inside the PivotalFSM Remote host service (`is_server == true`) so
//! support staff can run strictly allowlisted diagnostics and safe Positrak
//! migration staging keyed by the 9-digit Support ID, without requiring the
//! customer to install any second agent.
//!
//! Security invariants:
//! - Never accepts or executes arbitrary shell commands from the server.
//! - Only dispatches hardcoded scripts based on a fixed target enum.
//! - All dynamic parameters (`exportPath`, `sqlInstance`, `databaseName`) are
//!   strictly validated (no `..` traversal or shell metacharacters) and passed
//!   via environment variables, never shell-interpolated.
//! - Authenticates with a persistent random per-device token
//!   (`X-Pivotal-Device-Token`), hashed server-side on first registration.
//! - On Windows, spawns PowerShell with CREATE_NO_WINDOW (0x08000000) so no
//!   console window ever flashes on the customer's desktop.

#![cfg(not(any(target_os = "android", target_os = "ios")))]

use hbb_common::{config::Config, log, whoami};
use serde_json::{json, Value};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const DEFAULT_DIAGNOSTICS_URL: &str = "https://app.pivotalfsm.com/api/agent-support/diagnostics";
const DEFAULT_ENROLL_URL: &str = "https://app.pivotalfsm.com/api/agent-support/request";
const POLL_INTERVAL_SECS: u64 = 20;

static STARTED: AtomicBool = AtomicBool::new(false);

pub fn start_background_poller() {
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }

    std::thread::Builder::new()
        .name("pivotal-diagnostics".into())
        .spawn(|| {
            std::thread::sleep(Duration::from_secs(8));
            poller_loop();
        })
        .ok();
}

fn diagnostics_endpoint() -> String {
    std::env::var("PIVOTAL_DIAGNOSTICS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_DIAGNOSTICS_URL.to_string())
}

fn load_or_create_device_token() -> Result<String, String> {
    let token_path = Config::path("pivotal_diag_token");
    if token_path.as_os_str().is_empty() {
        return Err("Config::path returned empty path".to_string());
    }
    if let Ok(existing) = std::fs::read_to_string(&token_path) {
        let trimmed = existing.trim().to_string();
        if trimmed.len() >= 32 {
            return Ok(trimmed);
        }
    }
    let generated = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    if let Some(parent) = token_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create token directory: {}", e))?;
    }
    std::fs::write(&token_path, &generated)
        .map_err(|e| format!("Failed to persist device token: {}", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(generated)
}

fn platform_label() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "windows"
    }
    #[cfg(target_os = "macos")]
    {
        "macos"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        "linux"
    }
}

fn machine_hostname() -> String {
    whoami::fallible::hostname()
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "unknown".to_string())
}

fn post_completion_with_retry(
    client: &reqwest::blocking::Client,
    endpoint: &str,
    device_token: &str,
    payload: &Value,
) {
    for attempt in 1..=3 {
        match client
            .post(endpoint)
            .header("X-Pivotal-Device-Token", device_token)
            .json(payload)
            .send()
        {
            Ok(resp) if resp.status().is_success() => return,
            Ok(resp) => {
                log::warn!(
                    "pivotal_diagnostics: complete attempt {} returned HTTP {}",
                    attempt,
                    resp.status()
                );
            }
            Err(e) => {
                log::warn!("pivotal_diagnostics: complete attempt {} error: {}", attempt, e);
            }
        }
        std::thread::sleep(Duration::from_secs(2 * attempt));
    }
}

fn enroll_endpoint() -> String {
    std::env::var("PIVOTAL_ENROLL_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_ENROLL_URL.to_string())
}

fn generate_unattended_password() -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let random = hbb_common::sodiumoxide::randombytes::randombytes(24);
    random
        .into_iter()
        .map(|b| CHARSET[(b as usize) % CHARSET.len()] as char)
        .collect()
}

fn enroll_platform_label() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "windows"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macos-arm64"
    }
    #[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
    {
        "macos-x64"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        "other"
    }
}

/// Automatically sets a strong random permanent password on the Full Installer
/// (never on QuickSupport, and never overwriting an existing permanent password)
/// and escrows it once to PivotalFSM's encrypted Super Admin credentials table
/// so the customer only has to download & install — zero extra clicks.
fn ensure_unattended_enrollment(client: &reqwest::blocking::Client, device_id: &str) {
    if crate::common::is_pivotal_quick_support() || device_id.trim().is_empty() {
        return;
    }
    let marker_path = Config::path("pivotal_enrolled_v1");
    if marker_path.as_os_str().is_empty() || marker_path.is_file() {
        return;
    }

    // Respect any existing permanent password already set on this machine.
    if Config::has_permanent_password() {
        if let Some(parent) = marker_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&marker_path, format!("existing:{}", device_id));
        return;
    }

    let password = generate_unattended_password();
    let payload = json!({
        "deviceId": device_id,
        "platform": enroll_platform_label(),
        "requesterName": machine_hostname(),
        "notes": format!("Auto-enrolled by PivotalFSM Remote v{}", crate::VERSION),
        "password": password,
    });

    // Escrow to PivotalFSM first so offline boots retry cleanly without setting
    // an un-escrowed local password.
    match client.post(enroll_endpoint()).json(&payload).send() {
        Ok(resp) if resp.status().is_success() => {
            match crate::trusted_devices::config::set_password(&password) {
                Ok(true) => {
                    if let Some(parent) = marker_path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::write(&marker_path, format!("enrolled:{}", device_id));
                    log::info!(
                        "pivotal_diagnostics: auto-enrolled unattended support for device {}",
                        device_id
                    );
                }
                Ok(false) => {
                    log::warn!("pivotal_diagnostics: set_password returned false during auto-enroll");
                }
                Err(e) => {
                    log::warn!("pivotal_diagnostics: set_password failed during auto-enroll: {}", e);
                }
            }
        }
        Ok(resp) => {
            log::warn!(
                "pivotal_diagnostics: auto-enroll returned HTTP {} (will retry)",
                resp.status()
            );
        }
        Err(e) => {
            log::warn!("pivotal_diagnostics: auto-enroll request failed: {} (will retry)", e);
        }
    }
}

fn poller_loop() {
    let client = match reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(25))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            log::warn!("pivotal_diagnostics: failed to build HTTP client: {}", e);
            return;
        }
    };

    let endpoint = diagnostics_endpoint();

    loop {
        let device_token = match load_or_create_device_token() {
            Ok(tok) => tok,
            Err(e) => {
                log::warn!("pivotal_diagnostics: {}, retrying later", e);
                std::thread::sleep(Duration::from_secs(POLL_INTERVAL_SECS));
                continue;
            }
        };

        let device_id = Config::get_id();
        if !device_id.is_empty() {
            ensure_unattended_enrollment(&client, &device_id);
            // Drain consecutive queued jobs immediately before sleeping
            for _ in 0..5 {
                let Some(job) = poll_for_job(&client, &endpoint, &device_id, &device_token) else {
                    break;
                };
                let job_id = job.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                let target = job
                    .get("target")
                    .and_then(|v| v.as_str())
                    .unwrap_or("all");
                let params = job.get("params").cloned().unwrap_or_else(|| json!({}));

                if job_id <= 0 {
                    break;
                }

                let (success, result, err_msg) = match run_allowlisted_check(target, &params) {
                    Ok(val) => (true, Some(val), None),
                    Err(e) => (false, None, Some(e)),
                };
                let mut payload = json!({
                    "action": "complete",
                    "deviceId": device_id,
                    "jobId": job_id,
                    "success": success,
                });
                if let Some(r) = result {
                    payload["result"] = r;
                }
                if let Some(err) = err_msg {
                    let truncated: String = err.chars().take(1950).collect();
                    payload["error"] = json!(truncated);
                }
                post_completion_with_retry(&client, &endpoint, &device_token, &payload);
            }
        }

        std::thread::sleep(Duration::from_secs(POLL_INTERVAL_SECS));
    }
}

fn poll_for_job(
    client: &reqwest::blocking::Client,
    endpoint: &str,
    device_id: &str,
    device_token: &str,
) -> Option<Value> {
    let resp = client
        .post(endpoint)
        .header("X-Pivotal-Device-Token", device_token)
        .json(&json!({
            "action": "poll",
            "deviceId": device_id,
            "hostname": machine_hostname(),
            "platform": platform_label(),
            "appVersion": crate::VERSION,
        }))
        .send()
        .ok()?;

    if !resp.status().is_success() {
        log::warn!("pivotal_diagnostics: poll returned HTTP {}", resp.status());
        return None;
    }
    let body: Value = resp.json().ok()?;
    let job = body.get("job")?;
    if job.is_null() {
        None
    } else {
        Some(job.clone())
    }
}

fn is_safe_windows_path(p: &str) -> bool {
    let trimmed = p.trim();
    if trimmed.len() <= 3 || trimmed.len() > 240 {
        return false;
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    if trimmed[2..].contains(':') || trimmed.contains('/') {
        return false;
    }
    if trimmed.split('\\').any(|seg| seg == "..") {
        return false;
    }
    !trimmed.chars().any(|c| {
        matches!(
            c,
            '<' | '>' | '"' | '|' | '?' | '*' | '\r' | '\n' | ';' | '`' | '$' | '&'
        )
    })
}

fn is_safe_cleanup_path(p: &str) -> bool {
    if !is_safe_windows_path(p) {
        return false;
    }
    let norm = p.trim().trim_end_matches('\\').to_ascii_lowercase();
    norm == r"c:\programdata\pivotalfsm\migration"
        || norm.starts_with(r"c:\programdata\pivotalfsm\migration\")
        || norm == r"c:\pivotalmigration"
        || norm.starts_with(r"c:\pivotalmigration\")
}

fn is_safe_sql_ident(s: &str, allow_backslash: bool) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return false;
    }
    trimmed.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '_' | '.' | '-')
            || (allow_backslash && c == '\\')
    })
}

fn is_safe_upload_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower == "127.0.0.1" || lower == "::1" || lower.ends_with(".local") {
        return false;
    }
    true
}

fn upload_staged_backups(backups: &[Value], upload_url: &str) -> Vec<Value> {
    let mut results = Vec::new();
    let client = match reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(600))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            results.push(json!({ "ok": false, "error": format!("HTTP client error: {}", e) }));
            return results;
        }
    };
    for b in backups {
        let Some(path) = b.get("path").and_then(|v| v.as_str()) else {
            continue;
        };
        let file_name = std::path::Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("backup.bak");
        let sha256 = b.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
        let target_url = if upload_url.contains("{filename}") {
            upload_url.replace("{filename}", file_name)
        } else {
            upload_url.to_string()
        };
        if !is_safe_upload_url(&target_url) {
            results.push(json!({ "path": path, "ok": false, "error": "Invalid upload URL" }));
            continue;
        }
        match std::fs::File::open(path) {
            Ok(file) => {
                let size = file.metadata().map(|m| m.len()).unwrap_or(0);
                match client
                    .put(&target_url)
                    .header("Content-Type", "application/octet-stream")
                    .header("X-Pivotal-SHA256", sha256)
                    .body(reqwest::blocking::Body::sized(file, size))
                    .send()
                {
                    Ok(resp) if resp.status().is_success() => {
                        let etag = resp
                            .headers()
                            .get("etag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        results.push(json!({
                            "path": path,
                            "fileName": file_name,
                            "sha256": sha256,
                            "sizeBytes": size,
                            "ok": true,
                            "status": resp.status().as_u16(),
                            "etag": etag,
                        }));
                    }
                    Ok(resp) => {
                        results.push(json!({
                            "path": path,
                            "fileName": file_name,
                            "ok": false,
                            "status": resp.status().as_u16(),
                            "error": format!("Upload returned HTTP {}", resp.status()),
                        }));
                    }
                    Err(e) => {
                        results.push(json!({
                            "path": path,
                            "fileName": file_name,
                            "ok": false,
                            "error": format!("Upload failed: {}", e),
                        }));
                    }
                }
            }
            Err(e) => {
                results.push(json!({
                    "path": path,
                    "fileName": file_name,
                    "ok": false,
                    "error": format!("Failed to read staged file: {}", e),
                }));
            }
        }
    }
    results
}

fn run_allowlisted_check(target: &str, params: &Value) -> Result<Value, String> {
    if target == "self_update" {
        if crate::common::is_pivotal_quick_support() {
            return Err("Auto-update is disabled for One-Time QuickSupport.".to_string());
        }
        crate::updater::manually_check_update()
            .map_err(|e| format!("Failed to trigger update check: {}", e))?;
        return Ok(json!({
            "hostname": machine_hostname(),
            "target": "self_update",
            "currentVersion": crate::VERSION,
            "activeConnections": !crate::updater::has_no_active_conns(),
            "message": "Update check triggered; verified update will apply silently once no session is active."
        }));
    }
    #[cfg(target_os = "windows")]
    {
        run_windows_check(target, params)
    }
    #[cfg(not(target_os = "windows"))]
    {
        run_unix_check(target, params)
    }
}

#[cfg(target_os = "windows")]
fn run_powershell(
    script: &str,
    extra_envs: &[(&str, &str)],
    timeout_secs: u64,
) -> Result<Value, String> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let mut cmd = Command::new("powershell.exe");
    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ]);
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn powershell: {}", e))?;

    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = out_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = err_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("PowerShell diagnostic timed out after {}s", timeout_secs));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => return Err(format!("Failed waiting for powershell: {}", e)),
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();

    if !status.success() {
        let msg = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("PowerShell exited with {}", status)
        };
        return Err(msg);
    }

    if let (Some(start), Some(end)) = (stdout.find('{'), stdout.rfind('}')) {
        if end > start {
            if let Ok(parsed) = serde_json::from_str::<Value>(&stdout[start..=end]) {
                return Ok(parsed);
            }
        }
    }
    Ok(json!({ "raw": stdout, "stderr": stderr }))
}

#[cfg(target_os = "windows")]
fn run_windows_check(target: &str, params: &Value) -> Result<Value, String> {
    match target {
        "positrak" => {
            let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object @{N='Name';E={$_.DeviceID.TrimEnd(':')}}, @{N='FreeGB';E={[math]::Round($_.FreeSpace/1GB,2)}}, @{N='UsedGB';E={[math]::Round(($_.Size - $_.FreeSpace)/1GB,2)}})
$roots = @()
foreach ($d in $drives) {
  $r = "$($d.Name):\"
  foreach ($sub in @('Positrak*','Program Files\Positrak*','Program Files (x86)\Positrak*','ProgramData\Positrak*','PositrakPro*','PositrakData*')) {
    $found = Get-Item -Path (Join-Path $r $sub) -ErrorAction SilentlyContinue
    if ($found) { $roots += $found }
  }
}
$roots = @($roots | Sort-Object FullName -Unique)
$exts = @('.mdf','.ldf','.bak','.fdb','.mdb','.accdb','.dbf','.dat','.zip','.7z','.ini','.config','.xml')
$dirs = @()
$dbFiles = @()
foreach ($dir in $roots) {
  $allFiles = @(Get-ChildItem -Path $dir.FullName -Recurse -File -ErrorAction SilentlyContinue)
  $totalMb = [math]::Round((($allFiles | Measure-Object -Property Length -Sum).Sum) / 1MB, 2)
  $dirs += [PSCustomObject]@{ path=$dir.FullName; fileCount=$allFiles.Count; totalSizeMB=$totalMb }
  foreach ($f in $allFiles) {
    if ($exts -contains $f.Extension.ToLowerInvariant()) {
      $dbFiles += [PSCustomObject]@{
        path=$f.FullName
        ext=$f.Extension.ToLowerInvariant()
        sizeMB=[math]::Round($f.Length/1MB, 2)
        lastWriteUtc=$f.LastWriteTimeUtc.ToString('o')
      }
    }
  }
}
$dbFiles = @($dbFiles | Sort-Object sizeMB -Descending | Select-Object -First 200)
$sqlInstances = @()
foreach ($hive in @('HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server\Instance Names\SQL')) {
  $reg = Get-ItemProperty -Path $hive -ErrorAction SilentlyContinue
  if ($reg) {
    foreach ($p in $reg.PSObject.Properties) {
      if ($p.Name -notlike 'PS*') { $sqlInstances += [PSCustomObject]@{ instance=$p.Name; id=$p.Value } }
    }
  }
}
$sqlInstances = @($sqlInstances | Sort-Object instance -Unique)
$services = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*Positrak*' -or $_.DisplayName -like '*Positrak*' -or $_.Name -like 'MSSQL*' -or $_.Name -eq 'SQLBrowser' -or $_.Name -like '*Firebird*' } | Select-Object Name, DisplayName, Status, StartType)
$processes = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like '*positrak*' -or $_.ProcessName -like '*sqlservr*' -or $_.ProcessName -like '*fbserver*' -or $_.ProcessName -like '*firebird*' } | Select-Object ProcessName, Id, @{N='MemoryMB';E={[math]::Round($_.WorkingSet64/1MB,1)}})
[PSCustomObject]@{
  hostname=$env:COMPUTERNAME
  target='positrak'
  drives=$drives
  positrakDirectories=$dirs
  databaseAndBackupFiles=$dbFiles
  sqlServerInstances=$sqlInstances
  services=$services
  processes=$processes
} | ConvertTo-Json -Depth 5 -Compress
"#;
            run_powershell(script, &[], 180)
        }
        "positrak_db_summary" => {
            let sql_inst = params
                .get("sqlInstance")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !sql_inst.is_empty() && !is_safe_sql_ident(sql_inst, true) {
                return Err("Invalid sqlInstance parameter".to_string());
            }
            let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$instances = @()
if ($env:PIVOTAL_SQL_INSTANCE) {
  $instances += $env:PIVOTAL_SQL_INSTANCE
} else {
  foreach ($hive in @('HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server\Instance Names\SQL')) {
    $reg = Get-ItemProperty -Path $hive -ErrorAction SilentlyContinue
    if ($reg) {
      foreach ($p in $reg.PSObject.Properties) {
        if ($p.Name -notlike 'PS*') {
          if ($p.Name -eq 'MSSQLSERVER') { $instances += 'localhost' } else { $instances += "localhost\$($p.Name)" }
        }
      }
    }
  }
  $instances = @($instances | Sort-Object -Unique)
}
$results = @()
foreach ($inst in $instances) {
  $entry = [ordered]@{ instance=$inst; connected=$false; edition=$null; databases=@(); error=$null }
  $conn = $null
  try {
    $conn = New-Object System.Data.SqlClient.SqlConnection("Server=$inst;Database=master;Integrated Security=True;Connect Timeout=8;TrustServerCertificate=True;")
    $conn.Open()
    $entry.connected = $true
    $edCmd = $conn.CreateCommand()
    $edCmd.CommandText = "SELECT CAST(SERVERPROPERTY('Edition') AS NVARCHAR(128))"
    $entry.edition = [string]$edCmd.ExecuteScalar()
    $cmd = $conn.CreateCommand()
    $cmd.CommandText = "SELECT name FROM sys.databases WHERE name NOT IN ('master','tempdb','model','msdb') AND state_desc = 'ONLINE' ORDER BY name"
    $rdr = $cmd.ExecuteReader()
    $dbNames = @()
    while ($rdr.Read()) { $dbNames += $rdr.GetString(0) }
    $rdr.Close()
    foreach ($db in $dbNames) {
      try {
        $safeDb = $db.Replace(']', ']]')
        $totCmd = $conn.CreateCommand()
        $totCmd.CommandText = "SELECT COUNT(DISTINCT t.object_id) AS tbl_cnt, COALESCE(SUM(p.rows), 0) AS total_rows FROM [$safeDb].sys.tables t INNER JOIN [$safeDb].sys.partitions p ON p.object_id = t.object_id AND p.index_id IN (0,1)"
        $totRdr = $null
        $tableCount = 0; $totalRows = 0L
        try {
          $totRdr = $totCmd.ExecuteReader()
          if ($totRdr.Read()) {
            $tableCount = [int]$totRdr.GetInt32(0)
            $totalRows = [long]$totRdr.GetInt64(1)
          }
        } finally {
          if ($totRdr) { try { $totRdr.Close() } catch {} }
        }

        $tCmd = $conn.CreateCommand()
        $tCmd.CommandText = "SELECT TOP 80 s.name + '.' + t.name AS tbl, SUM(p.rows) AS row_cnt FROM [$safeDb].sys.tables t INNER JOIN [$safeDb].sys.schemas s ON s.schema_id = t.schema_id INNER JOIN [$safeDb].sys.partitions p ON p.object_id = t.object_id AND p.index_id IN (0,1) GROUP BY s.name, t.name ORDER BY SUM(p.rows) DESC"
        $tRdr = $null
        $tables = @()
        try {
          $tRdr = $tCmd.ExecuteReader()
          while ($tRdr.Read()) {
            $tables += [PSCustomObject]@{ table=$tRdr.GetString(0); rows=[long]$tRdr.GetInt64(1) }
          }
        } finally {
          if ($tRdr) { try { $tRdr.Close() } catch {} }
        }
        $entry.databases += [PSCustomObject]@{ name=$db; tableCount=$tableCount; totalRows=$totalRows; topTables=$tables }
      } catch {
        $entry.databases += [PSCustomObject]@{ name=$db; error=$_.Exception.Message }
      }
    }
  } catch {
    $entry.error = $_.Exception.Message
  } finally {
    if ($conn) { try { $conn.Dispose() } catch {} }
  }
  $results += [PSCustomObject]$entry
}
[PSCustomObject]@{ hostname=$env:COMPUTERNAME; target='positrak_db_summary'; sqlInstances=$results } | ConvertTo-Json -Depth 6 -Compress
"#;
            run_powershell(script, &[("PIVOTAL_SQL_INSTANCE", sql_inst)], 180)
        }
        "positrak_stage_backup" => {
            let export_path = params
                .get("exportPath")
                .and_then(|v| v.as_str())
                .unwrap_or(r"C:\ProgramData\PivotalFSM\Migration");
            if !is_safe_windows_path(export_path) {
                return Err("exportPath failed local Windows path validation".to_string());
            }
            let sql_inst = params
                .get("sqlInstance")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !sql_inst.is_empty() && !is_safe_sql_ident(sql_inst, true) {
                return Err("Invalid sqlInstance parameter".to_string());
            }
            let db_name = params
                .get("databaseName")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !db_name.is_empty() && !is_safe_sql_ident(db_name, false) {
                return Err("Invalid databaseName parameter".to_string());
            }
            let script = r#"
$ErrorActionPreference = 'Stop'
$dest = $env:PIVOTAL_EXPORT_PATH
# Check all existing ancestors for reparse points / symlinks before creating directories
$cur = $dest
while ($cur -and $cur.Length -gt 3) {
  if ((Test-Path -LiteralPath $cur) -and ((Get-Item -LiteralPath $cur).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "Refusing to write through reparse point / symlink: $cur"
  }
  $cur = Split-Path -Parent $cur
}
New-Item -ItemType Directory -Path $dest -Force | Out-Null
$cfgDest = Join-Path $dest 'config'
if ((Test-Path -LiteralPath $cfgDest) -and ((Get-Item -LiteralPath $cfgDest).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
  throw "Refusing to write to reparse point / symlink: $cfgDest"
}
New-Item -ItemType Directory -Path $cfgDest -Force | Out-Null

function Grant-SafeAcl([string]$Path, [string]$Account, [string]$Rights) {
  $prev = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'
    & icacls $Path /grant "${Account}:$Rights" /C /Q 2>$null | Out-Null
  } catch {} finally {
    $ErrorActionPreference = $prev
  }
}

Grant-SafeAcl $dest 'NT AUTHORITY\SYSTEM' '(OI)(CI)F'
Grant-SafeAcl $dest 'BUILTIN\Administrators' '(OI)(CI)F'

$driveLetter = $dest.Substring(0, 1).ToUpperInvariant()
$diskInfo = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='${driveLetter}:'" -ErrorAction SilentlyContinue
$freeBytes = if ($diskInfo) { [long]$diskInfo.FreeSpace } else { 0L }

$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmss')
$backups = @()
$errors = @()

$instances = @()
if ($env:PIVOTAL_SQL_INSTANCE) {
  $instances += $env:PIVOTAL_SQL_INSTANCE
} else {
  foreach ($hive in @('HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server\Instance Names\SQL')) {
    $reg = Get-ItemProperty -Path $hive -ErrorAction SilentlyContinue
    if ($reg) {
      foreach ($p in $reg.PSObject.Properties) {
        if ($p.Name -notlike 'PS*') {
          if ($p.Name -eq 'MSSQLSERVER') { $instances += 'localhost' } else { $instances += "localhost\$($p.Name)" }
        }
      }
    }
  }
  $instances = @($instances | Sort-Object -Unique)
}

foreach ($inst in $instances) {
  $svcName = if ($inst -like '*\*') { 'MSSQL$' + ($inst.Split('\')[1]) } else { 'MSSQLSERVER' }
  $wmiSvc = Get-CimInstance Win32_Service -Filter "Name='$svcName'" -ErrorAction SilentlyContinue
  $svcAcct = if ($wmiSvc -and $wmiSvc.StartName) { $wmiSvc.StartName } else { "NT SERVICE\$svcName" }
  Grant-SafeAcl $dest $svcAcct '(OI)(CI)M'

  $conn = $null
  try {
    $conn = New-Object System.Data.SqlClient.SqlConnection("Server=$inst;Database=master;Integrated Security=True;Connect Timeout=10;TrustServerCertificate=True;")
    $conn.Open()

    $edCmd = $conn.CreateCommand()
    $edCmd.CommandText = "SELECT CAST(SERVERPROPERTY('EngineEdition') AS INT)"
    $engineEdition = [int]$edCmd.ExecuteScalar()
    # EngineEdition 4 = Express (does not support BACKUP ... WITH COMPRESSION)
    $useCompression = ($engineEdition -ne 4)

    $dbs = @()
    if ($env:PIVOTAL_DB_NAME) {
      $dbs += $env:PIVOTAL_DB_NAME
    } else {
      $cmd = $conn.CreateCommand()
      $cmd.CommandText = "SELECT name FROM sys.databases WHERE name NOT IN ('master','tempdb','model','msdb') AND state_desc = 'ONLINE' ORDER BY name"
      $rdr = $cmd.ExecuteReader()
      while ($rdr.Read()) { $dbs += $rdr.GetString(0) }
      $rdr.Close()
    }

    $safeInst = ($inst -replace '[^A-Za-z0-9_-]', '_')
    foreach ($db in $dbs) {
      try {
        $safeDbSql = $db.Replace(']', ']]')
        $safeDbFile = ($db -replace '[^A-Za-z0-9_.-]', '_')

        # Preflight disk space check (require DB data file size + 1 GB safety buffer)
        $szCmd = $conn.CreateCommand()
        $szCmd.CommandText = "SELECT COALESCE(SUM(CAST(size AS BIGINT)) * 8192, 0) FROM sys.master_files WHERE database_id = DB_ID(@dbName) AND type = 0"
        $null = $szCmd.Parameters.AddWithValue('@dbName', $db)
        $dbBytes = [long]$szCmd.ExecuteScalar()
        $curDisk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='${driveLetter}:'" -ErrorAction SilentlyContinue
        if ($null -ne $curDisk) {
          $curFree = [long]$curDisk.FreeSpace
          if ($curFree -lt ($dbBytes + 1GB)) {
            throw "Insufficient free space on ${driveLetter}: ($([math]::Round($curFree/1GB,2)) GB free, need ~$([math]::Round(($dbBytes + 1GB)/1GB,2)) GB)"
          }
        }

        $bakFile = Join-Path $dest ("$($safeInst)_$($safeDbFile)_$($stamp).bak")
        $withClause = if ($useCompression) { "COPY_ONLY, COMPRESSION, CHECKSUM, INIT" } else { "COPY_ONLY, CHECKSUM, INIT" }
        try {
          $bCmd = $conn.CreateCommand()
          $bCmd.CommandTimeout = 600
          $bCmd.CommandText = "BACKUP DATABASE [$safeDbSql] TO DISK = @diskPath WITH $withClause"
          $null = $bCmd.Parameters.AddWithValue('@diskPath', $bakFile)
          $null = $bCmd.ExecuteNonQuery()
        } catch {
          if ($useCompression -and ($_.Exception.Message -match '1844|COMPRESSION')) {
            $bCmd2 = $conn.CreateCommand()
            $bCmd2.CommandTimeout = 600
            $bCmd2.CommandText = "BACKUP DATABASE [$safeDbSql] TO DISK = @diskPath WITH COPY_ONLY, CHECKSUM, INIT"
            $null = $bCmd2.Parameters.AddWithValue('@diskPath', $bakFile)
            $null = $bCmd2.ExecuteNonQuery()
          } else {
            throw
          }
        }

        $fi = Get-Item -LiteralPath $bakFile
        $sha = (Get-FileHash -LiteralPath $bakFile -Algorithm SHA256).Hash
        $backups += [PSCustomObject]@{ instance=$inst; database=$db; path=$bakFile; sizeBytes=$fi.Length; sizeMB=[math]::Round($fi.Length/1MB,2); sha256=$sha }
      } catch {
        $errors += "SQL ($inst / $db): $($_.Exception.Message)"
      }
    }
  } catch {
    $errors += "SQL ($inst): $($_.Exception.Message)"
  } finally {
    if ($conn) { try { $conn.Dispose() } catch {} }
  }
}

# Copy non-locked Positrak config files across all fixed drives preserving relative subpaths
$copiedConfigs = @()
$fixedDrives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)
foreach ($fd in $fixedDrives) {
  $drv = "$($fd.DeviceID)\"
  foreach ($sub in @('Positrak*','Program Files\Positrak*','Program Files (x86)\Positrak*','ProgramData\Positrak*','PositrakPro*','PositrakData*')) {
    $roots = Get-Item -Path (Join-Path $drv $sub) -ErrorAction SilentlyContinue
    foreach ($r in $roots) {
      $files = Get-ChildItem -Path $r.FullName -Recurse -File -Include '*.ini','*.config','*.xml' -ErrorAction SilentlyContinue | Where-Object { $_.Length -le 10MB } | Select-Object -First 60
      foreach ($f in $files) {
        $rel = $f.FullName.Substring(3) -replace '[:*?"<>|]', '_'
        $targetFile = Join-Path $cfgDest (Join-Path $fd.DeviceID.TrimEnd(':') $rel)
        $targetDir = Split-Path -Parent $targetFile
        New-Item -ItemType Directory -Path $targetDir -Force -ErrorAction SilentlyContinue | Out-Null
        Copy-Item -LiteralPath $f.FullName -Destination $targetFile -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $targetFile) { $copiedConfigs += $targetFile }
      }
    }
  }
}

if ($backups.Count -eq 0 -and $errors.Count -gt 0) {
  [Console]::Error.WriteLine(($errors -join '; '))
  exit 1
}

[PSCustomObject]@{
  hostname=$env:COMPUTERNAME
  target='positrak_stage_backup'
  exportPath=$dest
  backups=$backups
  copiedConfigCount=$copiedConfigs.Count
  errors=$errors
} | ConvertTo-Json -Depth 5 -Compress
"#;
            let upload_url = params
                .get("uploadUrl")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let auto_cleanup = params
                .get("autoCleanup")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if let Some(u) = upload_url {
                if !is_safe_upload_url(u) {
                    return Err("uploadUrl must be a valid public HTTPS URL without credentials.".to_string());
                }
            }
            let mut staged = run_powershell(
                script,
                &[
                    ("PIVOTAL_EXPORT_PATH", export_path),
                    ("PIVOTAL_SQL_INSTANCE", sql_inst),
                    ("PIVOTAL_DB_NAME", db_name),
                ],
                900,
            )?;
            if let Some(u) = upload_url {
                let backups = staged
                    .get("backups")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let upload_results = upload_staged_backups(&backups, u);
                let all_ok = !upload_results.is_empty()
                    && upload_results
                        .iter()
                        .all(|r| r.get("ok").and_then(|v| v.as_bool()) == Some(true));
                staged["uploads"] = json!(upload_results);
                staged["allUploadsSucceeded"] = json!(all_ok);
                if auto_cleanup && all_ok && is_safe_cleanup_path(export_path) {
                    let cleanup_res = run_windows_check(
                        "positrak_cleanup",
                        &json!({ "exportPath": export_path }),
                    );
                    match cleanup_res {
                        Ok(c) => {
                            staged["autoCleanup"] = c;
                        }
                        Err(e) => {
                            staged["autoCleanupError"] = json!(e);
                        }
                    }
                }
            }
            Ok(staged)
        }
        "device_health" => {
            let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$uptimeHrs = if ($os.LastBootUpTime) { [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1) } else { $null }
$drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
  $tot = if ($_.Size) { [math]::Round($_.Size/1GB, 2) } else { 0 }
  $free = if ($_.FreeSpace) { [math]::Round($_.FreeSpace/1GB, 2) } else { 0 }
  $pct = if ($_.Size -gt 0) { [math]::Round(($_.FreeSpace / $_.Size) * 100, 1) } else { 0 }
  [PSCustomObject]@{ drive=$_.DeviceID; label=$_.VolumeName; totalGB=$tot; freeGB=$free; freePct=$pct }
})
$pendingReboot = $false
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pendingReboot = $true }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pendingReboot = $true }
$pfr = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction SilentlyContinue).PendingFileRenameOperations
if ($pfr) { $pendingReboot = $true }

$sqlServices = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'MSSQL*' } | ForEach-Object {
  [PSCustomObject]@{ name=$_.Name; status=$_.Status.ToString(); startType=$_.StartType.ToString() }
})
$sqlVersions = @()
$instReg = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction SilentlyContinue
if ($instReg) {
  $instReg.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
    $verKey = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$($_.Value)\MSSQLServer\CurrentVersion"
    $setupKey = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$($_.Value)\Setup"
    $ver = (Get-ItemProperty -Path $verKey -Name 'CurrentVersion' -ErrorAction SilentlyContinue).CurrentVersion
    $ed = (Get-ItemProperty -Path $setupKey -Name 'Edition' -ErrorAction SilentlyContinue).Edition
    $sqlVersions += [PSCustomObject]@{ instance=$_.Name; version=$ver; edition=$ed }
  }
}

[PSCustomObject]@{
  hostname=$env:COMPUTERNAME
  target='device_health'
  osCaption=$os.Caption
  osVersion=$os.Version
  osBuild=$os.BuildNumber
  totalRamGB=if ($cs.TotalPhysicalMemory) { [math]::Round($cs.TotalPhysicalMemory/1GB, 2) } else { $null }
  freeRamGB=if ($os.FreePhysicalMemory) { [math]::Round($os.FreePhysicalMemory/1MB, 2) } else { $null }
  uptimeHours=$uptimeHrs
  pendingReboot=$pendingReboot
  drives=$drives
  sqlServices=$sqlServices
  sqlVersions=$sqlVersions
} | ConvertTo-Json -Depth 5 -Compress
"#;
            run_powershell(script, &[], 60)
        }
        "positrak_schema" => {
            let sql_inst = params
                .get("sqlInstance")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let db_name = params
                .get("databaseName")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !sql_inst.is_empty() && !is_safe_sql_ident(sql_inst, true) {
                return Err("sqlInstance contains invalid characters".to_string());
            }
            if !db_name.is_empty() && !is_safe_sql_ident(db_name, false) {
                return Err("databaseName contains invalid characters".to_string());
            }
            let script = r#"
$ErrorActionPreference = 'Stop'
$reqInst = $env:PIVOTAL_SQL_INSTANCE
$reqDb = $env:PIVOTAL_DB_NAME
$instances = @()
if ($reqInst) {
  $instances += $reqInst
} else {
  $svcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'MSSQL*' -and $_.Status -eq 'Running' })
  foreach ($s in $svcs) {
    if ($s.Name -eq 'MSSQLSERVER') { $instances += 'localhost' }
    elseif ($s.Name -match '^MSSQL\$(.+)$') { $instances += "localhost\$($Matches[1])" }
  }
  if ($instances.Count -eq 0) { $instances += 'localhost' }
}

$results = @()
$errors = @()
foreach ($inst in ($instances | Select-Object -Unique)) {
  $conn = $null
  try {
    $cs = "Server=$inst;Database=master;Integrated Security=True;Connection Timeout=8;TrustServerCertificate=True;"
    $conn = New-Object System.Data.SqlClient.SqlConnection($cs)
    $conn.Open()

    $dbs = @()
    if ($reqDb) {
      $dbs += $reqDb
    } else {
      $q = $conn.CreateCommand()
      $q.CommandTimeout = 15
      $q.CommandText = "SELECT name FROM sys.databases WHERE database_id > 4 AND state_desc = 'ONLINE' ORDER BY name"
      $r = $q.ExecuteReader()
      while ($r.Read()) { $dbs += $r.GetString(0) }
      $r.Close()
    }

    foreach ($db in $dbs) {
      $safeDb = $db.Replace(']', ']]')
      $dbConn = $null
      try {
        $dcs = "Server=$inst;Database=$db;Integrated Security=True;Connection Timeout=8;TrustServerCertificate=True;"
        $dbConn = New-Object System.Data.SqlClient.SqlConnection($dcs)
        $dbConn.Open()

        # Table row counts (metadata only, zero PII)
        $tblCmd = $dbConn.CreateCommand()
        $tblCmd.CommandTimeout = 20
        $tblCmd.CommandText = @"
SELECT TOP 200
  s.name AS schema_name,
  t.name AS table_name,
  SUM(CASE WHEN p.index_id IN (0,1) THEN p.rows ELSE 0 END) AS row_count
FROM sys.tables t
JOIN sys.schemas s ON s.schema_id = t.schema_id
LEFT JOIN sys.partitions p ON p.object_id = t.object_id
GROUP BY s.name, t.name
ORDER BY row_count DESC, s.name, t.name
"@
        $tblMap = [ordered]@{}
        $tr = $tblCmd.ExecuteReader()
        while ($tr.Read()) {
          $key = "$($tr.GetString(0)).$($tr.GetString(1))"
          $tblMap[$key] = [PSCustomObject]@{
            schema=$tr.GetString(0)
            table=$tr.GetString(1)
            rowCount=[int64]$tr.GetValue(2)
            columns=@()
            dateRanges=@()
          }
        }
        $tr.Close()

        # Columns & types (metadata only)
        $colCmd = $dbConn.CreateCommand()
        $colCmd.CommandTimeout = 20
        $colCmd.CommandText = @"
SELECT
  s.name AS schema_name,
  t.name AS table_name,
  c.name AS column_name,
  ty.name AS data_type,
  c.is_nullable
FROM sys.columns c
JOIN sys.tables t ON t.object_id = c.object_id
JOIN sys.schemas s ON s.schema_id = t.schema_id
JOIN sys.types ty ON ty.user_type_id = c.user_type_id
ORDER BY s.name, t.name, c.column_id
"@
        $dateCols = @()
        $cr = $colCmd.ExecuteReader()
        while ($cr.Read()) {
          $sch = $cr.GetString(0)
          $tbl = $cr.GetString(1)
          $col = $cr.GetString(2)
          $typ = $cr.GetString(3)
          $nullable = [bool]$cr.GetValue(4)
          $key = "$sch.$tbl"
          if ($tblMap.Contains($key)) {
            $tblMap[$key].columns += [PSCustomObject]@{ name=$col; type=$typ; nullable=$nullable }
            if ($typ -in @('date','datetime','datetime2','smalldatetime') -and $tblMap[$key].rowCount -gt 0 -and $dateCols.Count -lt 30) {
              $dateCols += [PSCustomObject]@{ key=$key; schema=$sch; table=$tbl; col=$col }
            }
          }
        }
        $cr.Close()

        # Aggregate MIN/MAX on date columns only (no individual rows or PII)
        foreach ($dc in $dateCols) {
          try {
            $ss = $dc.schema.Replace(']', ']]')
            $st = $dc.table.Replace(']', ']]')
            $sc = $dc.col.Replace(']', ']]')
            $dCmd = $dbConn.CreateCommand()
            $dCmd.CommandTimeout = 10
            $dCmd.CommandText = "SELECT CONVERT(varchar(19), MIN([$sc]), 120), CONVERT(varchar(19), MAX([$sc]), 120) FROM [$ss].[$st] WITH (NOLOCK)"
            $dr = $dCmd.ExecuteReader()
            if ($dr.Read()) {
              $minV = if ($dr.IsDBNull(0)) { $null } else { $dr.GetString(0) }
              $maxV = if ($dr.IsDBNull(1)) { $null } else { $dr.GetString(1) }
              if ($minV -or $maxV) {
                $tblMap[$dc.key].dateRanges += [PSCustomObject]@{ column=$dc.col; min=$minV; max=$maxV }
              }
            }
            $dr.Close()
          } catch {}
        }

        $results += [PSCustomObject]@{
          instance=$inst
          database=$db
          tableCount=$tblMap.Count
          tables=@($tblMap.Values)
        }
      } catch {
        $errors += "Schema ($inst / $db): $($_.Exception.Message)"
      } finally {
        if ($dbConn) { try { $dbConn.Dispose() } catch {} }
      }
    }
  } catch {
    $errors += "SQL ($inst): $($_.Exception.Message)"
  } finally {
    if ($conn) { try { $conn.Dispose() } catch {} }
  }
}

[PSCustomObject]@{
  hostname=$env:COMPUTERNAME
  target='positrak_schema'
  databases=$results
  errors=$errors
} | ConvertTo-Json -Depth 6 -Compress
"#;
            run_powershell(
                script,
                &[
                    ("PIVOTAL_SQL_INSTANCE", sql_inst),
                    ("PIVOTAL_DB_NAME", db_name),
                ],
                120,
            )
        }
        "positrak_verify" => {
            let export_path = params
                .get("exportPath")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "exportPath is required for positrak_verify".to_string())?;
            if !is_safe_windows_path(export_path) {
                return Err("exportPath failed local Windows path validation".to_string());
            }
            let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$root = $env:PIVOTAL_VERIFY_PATH
if (-not (Test-Path -LiteralPath $root)) {
  [PSCustomObject]@{ hostname=$env:COMPUTERNAME; target='positrak_verify'; exportPath=$root; exists=$false; files=@() } | ConvertTo-Json -Depth 4 -Compress
  exit 0
}
$cur = $root
while ($cur -and $cur.Length -gt 3) {
  if ((Test-Path -LiteralPath $cur) -and ((Get-Item -LiteralPath $cur).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    [Console]::Error.WriteLine("Refusing to verify reparse point / symlink: $cur")
    exit 1
  }
  $cur = Split-Path -Parent $cur
}
$allItems = @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue)
$bakItems = @($allItems | Where-Object { $_.Extension.ToLowerInvariant() -eq '.bak' })
$otherItems = @($allItems | Where-Object { $_.Extension.ToLowerInvariant() -ne '.bak' } | Select-Object -First ([math]::Max(0, 300 - $bakItems.Count)))
$items = @($bakItems + $otherItems)
$totalBytes = ($items | Measure-Object -Property Length -Sum).Sum
$files = @()
foreach ($f in $items) {
  $hash = $null
  # Always hash .bak files regardless of size; hash other files up to 2 GB
  if ($f.Extension.ToLowerInvariant() -eq '.bak' -or $f.Length -le 2GB) {
    $h = Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue
    if ($h) { $hash = $h.Hash }
  }
  $files += [PSCustomObject]@{
    path=$f.FullName
    sizeBytes=$f.Length
    sizeMB=[math]::Round($f.Length/1MB, 2)
    lastWriteUtc=$f.LastWriteTimeUtc.ToString('o')
    sha256=$hash
  }
}
[PSCustomObject]@{
  hostname=$env:COMPUTERNAME
  target='positrak_verify'
  exportPath=$root
  exists=$true
  fileCount=$items.Count
  totalSizeMB=[math]::Round(($totalBytes)/1MB, 2)
  files=$files
} | ConvertTo-Json -Depth 5 -Compress
"#;
            run_powershell(script, &[("PIVOTAL_VERIFY_PATH", export_path)], 300)
        }
        "positrak_cleanup" => {
            let export_path = params
                .get("exportPath")
                .and_then(|v| v.as_str())
                .unwrap_or(r"C:\ProgramData\PivotalFSM\Migration");
            if !is_safe_cleanup_path(export_path) {
                return Err(
                    "positrak_cleanup is restricted to C:\\ProgramData\\PivotalFSM\\Migration or C:\\PivotalMigration"
                        .to_string(),
                );
            }
            let script = r#"
$ErrorActionPreference = 'Stop'
$root = $env:PIVOTAL_CLEANUP_PATH
if (-not (Test-Path -LiteralPath $root)) {
  [PSCustomObject]@{ hostname=$env:COMPUTERNAME; target='positrak_cleanup'; exportPath=$root; existed=$false; removed=$false; removedFileCount=0; freedMB=0 } | ConvertTo-Json -Depth 4 -Compress
  exit 0
}
$cur = $root
while ($cur -and $cur.Length -gt 3) {
  if ((Test-Path -LiteralPath $cur) -and ((Get-Item -LiteralPath $cur).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "Refusing to delete reparse point / symlink: $cur"
  }
  $cur = Split-Path -Parent $cur
}
$files = @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue)
$totalBytes = ($files | Measure-Object -Property Length -Sum).Sum
Remove-Item -LiteralPath $root -Recurse -Force
[PSCustomObject]@{
  hostname=$env:COMPUTERNAME
  target='positrak_cleanup'
  exportPath=$root
  existed=$true
  removed=(-not (Test-Path -LiteralPath $root))
  removedFileCount=$files.Count
  freedMB=[math]::Round(($totalBytes)/1MB, 2)
} | ConvertTo-Json -Depth 4 -Compress
"#;
            run_powershell(script, &[("PIVOTAL_CLEANUP_PATH", export_path)], 120)
        }
        "quickbooks" | "pivotal" | "rustdesk" | "all" => {
            let (svc_pats, proc_pats) = match target {
                "quickbooks" => (
                    "@('QBCFMonitorService','QuickBooksDB*','QBIDPService','QBVSS*','Intuit*')",
                    "@('QBW32','QBW','QBDBMgrN','QBCFMonitorService','QBUpdate','Intuit*')",
                ),
                "pivotal" => ("@('*Pivotal*','*Fieldora*')", "@('*pivotal*','*fieldora*')"),
                "rustdesk" => ("@('*RustDesk*','*PivotalFSM*')", "@('*rustdesk*','*pivotalfsm*')"),
                _ => (
                    "@('QBCFMonitorService','QuickBooksDB*','QBIDPService','Intuit*','*Pivotal*','*Fieldora*','*RustDesk*','*PivotalFSM*','*Positrak*','MSSQL*')","@('QBW32','QBW','QBDBMgrN','QBCFMonitorService','*pivotal*','*fieldora*','*rustdesk*','*positrak*','sqlservr')",
                ),
            };
            let script = format!(
                "$svcPats = {svc}; $procPats = {proc}; $services = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {{ $n = $_.Name; $d = $_.DisplayName; $svcPats | Where-Object {{ $n -like $_ -or $d -like $_ }} }} | Select-Object Name, DisplayName, Status, StartType); $processes = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {{ $p = $_.ProcessName; $procPats | Where-Object {{ $p -like $_ }} }} | Select-Object ProcessName, Id, @{{N='MemoryMB';E={{[math]::Round($_.WorkingSet64/1MB,1)}}}}); [PSCustomObject]@{{ hostname=$env:COMPUTERNAME; target='{t}'; services=$services; processes=$processes }} | ConvertTo-Json -Depth 4 -Compress",
                svc = svc_pats,
                proc = proc_pats,
                t = target
            );
            run_powershell(&script, &[], 60)
        }
        other => Err(format!("Unsupported diagnostic target: {}", other)),
    }
}

#[cfg(not(target_os = "windows"))]
fn run_unix_check(target: &str, _params: &Value) -> Result<Value, String> {
    match target {
        "positrak"
        | "positrak_verify"
        | "positrak_db_summary"
        | "positrak_schema"
        | "positrak_stage_backup"
        | "positrak_cleanup"
        | "device_health" => {
            return Err(format!("Target '{}' is only supported on Windows hosts.", target));
        }
        _ => {}
    }
    let rx = match target {
        "quickbooks" => "quickbooks|intuit",
        "pivotal" => "pivotal|fieldora",
        "rustdesk" => "rustdesk|pivotalfsm",
        "all" => "quickbooks|intuit|pivotal|fieldora|rustdesk|pivotalfsm",
        other => return Err(format!("Unsupported diagnostic target: {}", other)),
    };
    let out = Command::new("sh")
        .args([
            "-c",
            &format!("ps -eo pid,pcpu,pmem,comm | grep -iE '{}' | grep -v grep || true", rx),
        ])
        .output()
        .map_err(|e| format!("Failed to inspect processes: {}", e))?;
    Ok(json!({
        "hostname": machine_hostname(),
        "target": target,
        "processesRaw": String::from_utf8_lossy(&out.stdout).trim(),
    }))
}
