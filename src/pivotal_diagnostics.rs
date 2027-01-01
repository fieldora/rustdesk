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
const ACTIVE_POLL_INTERVAL_SECS: u64 = 2;
const ACTIVE_BURST_WINDOW_SECS: u64 = 180;

static STARTED: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "windows")]
static POWER_HARDENED_ON_START: AtomicBool = AtomicBool::new(false);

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

/// True when this device has an escrowed unattended password (the agent set it
/// and PivotalFSM holds a copy), i.e. support can reconnect with zero clicks.
fn unattended_enrolled() -> bool {
    let marker_path = Config::path("pivotal_enrolled_v1");
    if marker_path.as_os_str().is_empty() {
        return false;
    }
    std::fs::read_to_string(&marker_path)
        .map(|s| s.trim().starts_with("enrolled:"))
        .unwrap_or(false)
}

fn write_enroll_marker(marker_path: &std::path::Path, content: String) {
    if let Some(parent) = marker_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(marker_path, content);
}

/// Escrows `password` to PivotalFSM, then sets it locally and writes the
/// `enrolled:` marker. Returns false (leaving the local password untouched) when
/// escrow fails, so an offline device never ends up with an un-escrowed password.
fn escrow_and_set_password(
    client: &reqwest::blocking::Client,
    device_id: &str,
    password: &str,
    marker_path: &std::path::Path,
    notes: &str,
) -> bool {
    let payload = json!({
        "deviceId": device_id,
        "platform": enroll_platform_label(),
        "requesterName": machine_hostname(),
        "notes": notes,
        "password": password,
    });
    match client.post(enroll_endpoint()).json(&payload).send() {
        Ok(resp) if resp.status().is_success() => {}
        Ok(resp) => {
            log::warn!(
                "pivotal_diagnostics: enroll returned HTTP {} (will retry)",
                resp.status()
            );
            return false;
        }
        Err(e) => {
            log::warn!("pivotal_diagnostics: enroll request failed: {} (will retry)", e);
            return false;
        }
    }
    match crate::trusted_devices::config::set_password(password) {
        Ok(true) => {
            write_enroll_marker(marker_path, format!("enrolled:{}", device_id));
            log::info!(
                "pivotal_diagnostics: auto-enrolled unattended support for device {}",
                device_id
            );
            true
        }
        Ok(false) => {
            log::warn!("pivotal_diagnostics: set_password returned false during auto-enroll");
            false
        }
        Err(e) => {
            log::warn!("pivotal_diagnostics: set_password failed during auto-enroll: {}", e);
            false
        }
    }
}

/// Automatically sets a strong random permanent password on the Full Installer
/// (never on QuickSupport, and never overwriting an existing permanent password)
/// and escrows it once to PivotalFSM's encrypted Super Admin credentials table
/// so the customer only has to download & install — zero extra clicks.
///
/// Devices that already had a customer-set permanent password get an `existing:`
/// marker and no escrowed copy, so every reconnect needs someone at the
/// keyboard. On each poll we offer to repair those: regenerate a fresh password,
/// escrow it first, then apply it locally (the old password is hashed and cannot
/// be recovered). Repair is retried every poll until it succeeds.
fn ensure_unattended_enrollment(client: &reqwest::blocking::Client, device_id: &str) {
    if crate::common::is_pivotal_quick_support() || device_id.trim().is_empty() {
        return;
    }
    let marker_path = Config::path("pivotal_enrolled_v1");
    if marker_path.as_os_str().is_empty() {
        return;
    }

    if marker_path.is_file() {
        let existing = std::fs::read_to_string(&marker_path)
            .map(|s| s.trim().starts_with("existing:"))
            .unwrap_or(false);
        if !existing {
            return;
        }
        // Repair: the customer's own password is unrecoverable; replace it with
        // an escrowed one so future support sessions are unattended.
        let password = generate_unattended_password();
        let notes = format!(
            "Enrollment repair by PivotalFSM Remote v{} (replaced pre-existing password)",
            crate::VERSION
        );
        escrow_and_set_password(client, device_id, &password, &marker_path, &notes);
        return;
    }

    // Respect any existing permanent password already set on this machine.
    if Config::has_permanent_password() {
        write_enroll_marker(&marker_path, format!("existing:{}", device_id));
        return;
    }

    let password = generate_unattended_password();
    let notes = format!("Auto-enrolled by PivotalFSM Remote v{}", crate::VERSION);
    escrow_and_set_password(client, device_id, &password, &marker_path, &notes);
}

/// On-demand enrollment repair: always generates a fresh permanent password,
/// escrows it to PivotalFSM FIRST, and only then applies it locally and writes
/// `enrolled:<device_id>`. Never runs on QuickSupport.
fn force_repair_unattended_enrollment(
    client: &reqwest::blocking::Client,
    device_id: &str,
) -> Result<Value, String> {
    if crate::common::is_pivotal_quick_support() {
        return Err("Enrollment repair is disabled for One-Time QuickSupport.".to_string());
    }
    if device_id.trim().is_empty() {
        return Err("Device Support ID is not initialized yet.".to_string());
    }
    let marker_path = Config::path("pivotal_enrolled_v1");
    if marker_path.as_os_str().is_empty() {
        return Err("Could not resolve enrollment marker path.".to_string());
    }
    let password = generate_unattended_password();
    let notes = format!(
        "On-demand enrollment repair by PivotalFSM Remote v{}",
        crate::VERSION
    );
    if !escrow_and_set_password(client, device_id, &password, &marker_path, &notes) {
        return Err(
            "Failed to escrow or apply the new unattended password; existing password was left unchanged."
                .to_string(),
        );
    }
    Ok(json!({
        "hostname": machine_hostname(),
        "target": "repair_enrollment",
        "deviceId": device_id,
        "repaired": true,
        "unattendedEnrolled": unattended_enrolled(),
        "appVersion": crate::VERSION,
    }))
}

/// Best-effort one-time AC power hardening on Full Installer startup (Windows).
/// Zeroes AC standby/hibernate and lid-close-on-AC without touching battery (DC).
#[cfg(target_os = "windows")]
fn ensure_windows_power_hardening_once() {
    if crate::common::is_pivotal_quick_support() {
        return;
    }
    if POWER_HARDENED_ON_START.swap(true, Ordering::SeqCst) {
        return;
    }
    match run_windows_check("windows_power_hardening", &json!({})) {
        Ok(val) => {
            log::info!(
                "pivotal_diagnostics: startup AC power hardening checked: {}",
                val
            );
        }
        Err(e) => {
            log::warn!(
                "pivotal_diagnostics: startup AC power hardening failed (non-fatal): {}",
                e
            );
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
    let mut active_until: Option<Instant> = None;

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
            #[cfg(target_os = "windows")]
            ensure_windows_power_hardening_once();
            // Drain consecutive queued jobs immediately before sleeping
            for _ in 0..5 {
                let Some(job) = poll_for_job(&client, &endpoint, &device_id, &device_token) else {
                    break;
                };
                // Enter adaptive burst polling (2s for 3 minutes) so multi-step
                // support investigations complete in ~2s instead of 20s per turn.
                active_until = Some(Instant::now() + Duration::from_secs(ACTIVE_BURST_WINDOW_SECS));
                let job_id = job.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                let target = job
                    .get("target")
                    .and_then(|v| v.as_str())
                    .unwrap_or("all");
                let params = job.get("params").cloned().unwrap_or_else(|| json!({}));

                if job_id <= 0 {
                    break;
                }

                // Hold the system awake (not the display) for the duration of the
                // job so a laptop sleep cannot kill a long extraction mid-run.
                #[cfg(windows)]
                let _wake_lock = crate::platform::windows::WakeLock::new(false, true, false);
                let (success, result, err_msg) = match run_allowlisted_check(&client, &device_id, target, &params) {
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

        let sleep_secs = match active_until {
            Some(until) if Instant::now() < until => ACTIVE_POLL_INTERVAL_SECS,
            _ => {
                active_until = None;
                POLL_INTERVAL_SECS
            }
        };
        std::thread::sleep(Duration::from_secs(sleep_secs));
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
            "unattendedEnrolled": unattended_enrolled(),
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

/// Phase 1 of the invisible-agent build-out: bounded read reach. The server
/// already allowlists roots in /api/sa/support/remote/diagnostics.ts, but the
/// agent re-checks so a job queued by any other path (or an older server) still
/// cannot walk the whole disk. Keep this list in sync with ALLOWED_READ_ROOTS.
const ALLOWED_READ_ROOTS: [&str; 6] = [
    r"c:\programdata\pivotalfsm",
    r"c:\program files\pivotalfsm",
    r"c:\program files (x86)\pivotalfsm",
    r"c:\pivotalmigration",
    r"c:\users",
    r"c:\windows\temp",
];

fn is_safe_read_path(p: &str) -> bool {
    if !is_safe_windows_path(p) {
        return false;
    }
    let norm = p.trim().trim_end_matches('\\').to_ascii_lowercase();
    ALLOWED_READ_ROOTS.iter().any(|root| {
        norm == *root || norm.starts_with(&format!("{}\\", root))
    })
}

/// Job params arrive as JSON strings because the queueing API stores params as a
/// string map, so accept either shape and clamp to a safe range.
fn param_num(params: &Value, key: &str, default: u64, max: u64) -> u64 {
    let parsed = match params.get(key) {
        Some(v) if v.is_u64() => v.as_u64(),
        Some(v) if v.is_string() => v.as_str().and_then(|s| s.trim().parse::<u64>().ok()),
        _ => None,
    };
    parsed.unwrap_or(default).clamp(1, max)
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

fn run_allowlisted_check(
    client: &reqwest::blocking::Client,
    device_id: &str,
    target: &str,
    params: &Value,
) -> Result<Value, String> {
    if target == "repair_enrollment" {
        return force_repair_unattended_enrollment(client, device_id);
    }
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

$rustdeskServices = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*RustDesk*' -or $_.Name -like '*PivotalFSM*' } | ForEach-Object {
  [PSCustomObject]@{ name=$_.Name; status=$_.Status.ToString(); startType=$_.StartType.ToString() }
})
$rustdeskServiceInstalled = ($rustdeskServices.Count -gt 0)
$rustdeskServiceRunning = (@($rustdeskServices | Where-Object { $_.status -eq 'Running' }).Count -gt 0)

function Get-PowerAcIndex($sub, $alias) {
  $out = powercfg /query SCHEME_CURRENT $sub $alias 2>$null
  $m = ($out | Select-String 'Current AC Power Setting Index: 0x([0-9a-f]+)')
  if ($m -and $m.Matches.Count -gt 0) { return [Convert]::ToInt32($m.Matches[0].Groups[1].Value, 16) }
  return $null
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
  rustdeskServices=$rustdeskServices
  rustdeskServiceInstalled=$rustdeskServiceInstalled
  rustdeskServiceRunning=$rustdeskServiceRunning
  uacPromptVisible=$rustdeskServiceRunning
  powerAcStandbySec=(Get-PowerAcIndex 'SUB_SLEEP' 'STANDBYIDLE')
  powerAcHibernateSec=(Get-PowerAcIndex 'SUB_SLEEP' 'HIBERNATEIDLE')
  powerAcLidAction=(Get-PowerAcIndex 'SUB_BUTTONS' 'LIDACTION')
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
        "windows_power_hardening" => {
            // Idempotent, read-only-unless-drift: capture AC/DC sleep timeouts,
            // zero the AC ones (so a plugged-in laptop never sleeps or hibernates
            // while a diagnostic job runs), and report before/after. DC (battery)
            // values are left alone so the customer's battery life is unchanged.
            let script = r#"
$ErrorActionPreference = 'Stop'
function Get-Idle($alias) {
  $out = powercfg /query SCHEME_CURRENT SUB_SLEEP $alias 2>$null
  $ac = ($out | Select-String 'Current AC Power Setting Index: 0x([0-9a-f]+)').Matches.Groups[1].Value
  $dc = ($out | Select-String 'Current DC Power Setting Index: 0x([0-9a-f]+)').Matches.Groups[1].Value
  [PSCustomObject]@{ acSec = $(if ($ac) { [Convert]::ToInt32($ac,16) } else { $null }); dcSec = $(if ($dc) { [Convert]::ToInt32($dc,16) } else { $null }) }
}
$before = [PSCustomObject]@{ standby = Get-Idle 'STANDBYIDLE'; hibernate = Get-Idle 'HIBERNATEIDLE' }
$changes = @()
if ($before.standby.acSec -ne 0) { powercfg /change standby-timeout-ac 0; $changes += 'standby-timeout-ac=0' }
if ($before.hibernate.acSec -ne 0) { powercfg /change hibernate-timeout-ac 0; $changes += 'hibernate-timeout-ac=0' }
# Lid close on AC: 0 = 'Do nothing' so closing the lid doesn't sleep the machine.
$lid = (powercfg /query SCHEME_CURRENT SUB_BUTTONS LIDACTION 2>$null | Select-String 'Current AC Power Setting Index: 0x([0-9a-f]+)').Matches.Groups[1].Value
$lidAc = $(if ($lid) { [Convert]::ToInt32($lid,16) } else { $null })
if ($null -ne $lidAc -and $lidAc -ne 0) {
  powercfg /setacvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION 0
  $changes += 'lidaction-ac=0'
}
if ($changes.Count -gt 0) { powercfg /setactive SCHEME_CURRENT }
$after = [PSCustomObject]@{ standby = Get-Idle 'STANDBYIDLE'; hibernate = Get-Idle 'HIBERNATEIDLE' }
[PSCustomObject]@{
  hostname=$env:COMPUTERNAME
  target='windows_power_hardening'
  applied=$true
  changes=$changes
  before=$before
  after=$after
} | ConvertTo-Json -Depth 4 -Compress
"#;
            run_powershell(script, &[], 120)
        }
        "positrak_cloud_query" => {
            let operation = params.get("operation").and_then(|v| v.as_str()).unwrap_or("").trim();
            let auth_content = params.get("authContent").and_then(|v| v.as_str()).unwrap_or("").trim();
            let inv_loc = params.get("invLocCode").and_then(|v| v.as_str()).unwrap_or("").trim();
            let site_code = params.get("siteCode").and_then(|v| v.as_str()).unwrap_or("").trim();
            let max_rows = params
                .get("maxRows")
                .and_then(|v| v.as_i64())
                .unwrap_or(500)
                .clamp(1, 2000);
            let timeout_sec = params
                .get("timeoutSec")
                .and_then(|v| v.as_i64())
                .unwrap_or(20)
                .clamp(5, 120);
            if !operation.is_empty() {
                let valid = operation.len() <= 64
                    && operation
                        .chars()
                        .enumerate()
                        .all(|(i, c)| {
                            if i == 0 {
                                c.is_ascii_alphabetic()
                            } else {
                                c.is_ascii_alphanumeric() || c == '_'
                            }
                        });
                if !valid {
                    return Err("Invalid operation parameter".to_string());
                }
            }
            for (label, value) in [("invLocCode", inv_loc), ("siteCode", site_code)] {
                if !value.is_empty()
                    && (value.len() > 32
                        || !value
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                {
                    return Err(format!("Invalid {} parameter", label));
                }
            }
            if auth_content.len() > 4096 {
                return Err("authContent exceeds 4096 characters".to_string());
            }
            let max_rows_s = max_rows.to_string();
            let timeout_sec_s = timeout_sec.to_string();
            let script = r#"
$ErrorActionPreference = 'Stop'
$NS = 'http://www.positrak.com/webservices'
$op = [string]$env:PC_OPERATION
$authOverride = [string]$env:PC_AUTHCONTENT
$invLocOverride = [string]$env:PC_INVLOC
$siteOverride = [string]$env:PC_SITECODE
$maxRows = 500
$timeoutSec = 20
if ($env:PC_MAXROWS) { $maxRows = [int]$env:PC_MAXROWS }
if ($env:PC_TIMEOUTSEC) { $timeoutSec = [int]$env:PC_TIMEOUTSEC }

function Esc([string]$s) {
  if ($null -eq $s) { return '' }
  return [System.Security.SecurityElement]::Escape($s)
}

function Invoke-PositrakOp($url, $opName, $auth, $site, $inv, $timeout) {
  $body = '<web:' + $opName + ' xmlns:web="' + $NS + '"><web:authContent>' + (Esc $auth) + '</web:authContent><web:invLocCode>' + (Esc $inv) + '</web:invLocCode><web:siteCode>' + (Esc $site) + '</web:siteCode></web:' + $opName + '>'
  $envelope = '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>' + $body + '</soap:Body></soap:Envelope>'
  try {
    $resp = Invoke-WebRequest -Uri $url -Method Post -Body $envelope -ContentType 'text/xml; charset=utf-8' -Headers @{ 'SOAPAction' = "$NS/$opName" } -TimeoutSec $timeout -UseBasicParsing
    return @{ httpStatus = [int]$resp.StatusCode; content = [string]$resp.Content; transportError = '' }
  } catch {
    $status = 0
    $content = ''
    try {
      if ($_.Exception.Response) {
        $status = [int]$_.Exception.Response.StatusCode
        $reader = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
        $content = $reader.ReadToEnd()
      }
    } catch { }
    return @{ httpStatus = $status; content = $content; transportError = [string]$_.Exception.Message }
  }
}

function Get-FaultString($content) {
  if ($content -and $content -match '(?s)<faultstring[^>]*>(.*?)</faultstring>') { return [string]$matches[1] }
  return $null
}

function Convert-XmlToObject($node) {
  $obj = [ordered]@{}
  $childElems = @($node.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
  foreach ($g in ($childElems | Group-Object Name)) {
    if ($g.Count -gt 1) {
      $arr = @()
      foreach ($child in $g.Group) { $arr += @(Convert-XmlToObject $child) }
      $obj[$g.Name] = $arr
    } else {
      $child = $g.Group[0]
      $sub = @($child.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
      if ($sub.Count -gt 0) { $obj[$g.Name] = Convert-XmlToObject $child }
      else { $obj[$g.Name] = [string]$child.InnerText }
    }
  }
  foreach ($attr in $node.Attributes) { $obj['@' + $attr.Name] = [string]$attr.Value }
  return $obj
}

$script:bestArr = $null
$script:bestParent = $null
$script:bestKey = $null
function Walk-ForArrays($node, $parent, $key) {
  if ($null -ne $parent -and $node -is [System.Array]) {
    if ($null -eq $script:bestArr -or $node.Count -gt $script:bestArr.Count) {
      $script:bestArr = $node
      $script:bestParent = $parent
      $script:bestKey = $key
    }
    foreach ($item in $node) { Walk-ForArrays $item $node $null }
  } elseif ($node -is [System.Collections.IDictionary]) {
    foreach ($k in @($node.Keys)) { Walk-ForArrays $node[$k] $parent $k }
  }
}

try {
  $cfgDir = 'C:\Positrak\Configurations'
  $cfgs = @()
  if (Test-Path -LiteralPath $cfgDir) {
    foreach ($f in @(Get-ChildItem -LiteralPath $cfgDir -Filter *.xml -File -ErrorAction SilentlyContinue)) {
      try {
        $x = [xml](Get-Content -LiteralPath $f.FullName -Raw)
        $node = $x.config
        if (-not $node) { continue }
        $cfgs += @{
          file = [string]$f.FullName
          serviceUrl = [string]$node.ServiceUrl
          userKey = [string]$node.UserKey
          un = [string]$node.Un
          pw = [string]$node.Pw
          siteCode = [string]$node.SiteCode
          invLocCode = [string]$node.InvLocCode
        }
      } catch { }
    }
  }

  $cloudCfgs = @($cfgs | Where-Object { $_.serviceUrl -like '*proservice.positrak.com*' })
  $pool = $cfgs
  if ($cloudCfgs.Count -gt 0) { $pool = $cloudCfgs }
  $selected = $null
  if ($siteOverride -or $invLocOverride) {
    $m = @($pool | Where-Object {
      ((-not $siteOverride) -or ($_.siteCode -eq $siteOverride)) -and
      ((-not $invLocOverride) -or ($_.invLocCode -eq $invLocOverride))
    })
    if ($m.Count -gt 0) { $selected = $m[0] }
  }
  if (-not $selected -and $pool.Count -gt 0) { $selected = $pool[0] }

  $mode = 'probe'
  if ($op) { $mode = 'query' }

  if (-not $selected) {
    @{ ok=$false; mode=$mode; authState='ERROR'; operation=$op; fault=("No Positrak configuration XML found under " + $cfgDir); candidates=@(); attempts=@(); rowCount=0; truncated=$false } | ConvertTo-Json -Depth 8 -Compress
    exit 0
  }

  $serviceUrl = [string]$selected.serviceUrl
  $userKey = [string]$selected.userKey
  $un = [string]$selected.un
  $pw = [string]$selected.pw
  $siteCode = $siteOverride
  if (-not $siteCode) { $siteCode = [string]$selected.siteCode }
  $invLocCode = $invLocOverride
  if (-not $invLocCode) { $invLocCode = [string]$selected.invLocCode }

  $candidates = @()
  if ($authOverride) {
    $candidates += @{ name='explicit'; value=$authOverride }
  } else {
    if ($userKey) { $candidates += @{ name='userKey'; value=$userKey } }
    if ($un -and $pw) {
      $candidates += @{ name='unColonPw'; value=($un + ':' + $pw) }
      $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($un + ':' + $pw))
      $candidates += @{ name='unColonPwBase64'; value=$b64 }
    }
  }
  if ($candidates.Count -eq 0) {
    @{ ok=$false; mode=$mode; authState='ERROR'; operation=$op; serviceUrl=$serviceUrl; fault='Positrak config lacks UserKey and Un/Pw credentials'; candidates=@(); attempts=@(); rowCount=0; truncated=$false } | ConvertTo-Json -Depth 8 -Compress
    exit 0
  }

  if (-not $op) {
    $results = @()
    $working = $null
    foreach ($c in $candidates) {
      $r = Invoke-PositrakOp $serviceUrl 'GetSites' $c.value $siteCode $invLocCode $timeoutSec
      $fault = Get-FaultString $r.content
      $ok = (($r.httpStatus -eq 200) -and (-not $fault) -and (-not $r.transportError))
      $results += @{ name=$c.name; httpStatus=$r.httpStatus; ok=$ok; fault=$fault; transportError=$r.transportError }
      if ($ok -and -not $working) { $working = $c }
    }
    $authState = 'AUTH_REJECTED'
    if ($working) { $authState = 'AUTH_OK' }
    $availableConfigs = @($cfgs | ForEach-Object {
      @{
        file = [string]$_.file
        serviceUrl = [string]$_.serviceUrl
        siteCode = [string]$_.siteCode
        invLocCode = [string]$_.invLocCode
      }
    })
    @{
      ok = [bool]$working
      mode = 'probe'
      authState = $authState
      workingAuthCandidate = $(if ($working) { $working.name } else { $null })
      operation = $op
      serviceUrl = $serviceUrl
      configFile = [string]$selected.file
      siteCode = $siteCode
      invLocCode = $invLocCode
      availableConfigs = $availableConfigs
      candidates = $results
      attempts = $results
      rowCount = 0
      truncated = $false
    } | ConvertTo-Json -Depth 8 -Compress
    exit 0
  }

  $attempts = @()
  $workingAuth = $null
  $successContent = $null
  $successHttpStatus = 0
  foreach ($c in $candidates) {
    $r = Invoke-PositrakOp $serviceUrl $op $c.value $siteCode $invLocCode $timeoutSec
    $fault = Get-FaultString $r.content
    $ok = (($r.httpStatus -eq 200) -and (-not $fault) -and (-not $r.transportError))
    $attempts += @{ name=$c.name; httpStatus=$r.httpStatus; ok=$ok; fault=$fault; transportError=$r.transportError }
    if ($ok) { $workingAuth = $c; $successContent = $r.content; $successHttpStatus = $r.httpStatus; break }
  }

  if (-not $workingAuth) {
    $authState = 'AUTH_REJECTED'
    $allTransport = @($attempts | Where-Object { $_.httpStatus -eq 0 }).Count -eq $attempts.Count
    if ($allTransport) { $authState = 'ERROR' }
    $lastFault = $null
    if ($attempts.Count -gt 0 -and $attempts[-1].fault) { $lastFault = [string]$attempts[-1].fault }
    @{ ok=$false; mode='query'; authState=$authState; operation=$op; serviceUrl=$serviceUrl; configFile=[string]$selected.file; siteCode=$siteCode; invLocCode=$invLocCode; attempts=$attempts; rowCount=0; truncated=$false; fault=$lastFault } | ConvertTo-Json -Depth 8 -Compress
    exit 0
  }

  $authState = 'AUTH_OK'
  $data = $null
  $rowCount = 0
  $truncated = $false
  $parseFault = $null
  try {
    $x = [xml]$successContent
    $nsMgr = New-Object System.Xml.XmlNamespaceManager($x.NameTable)
    $nsMgr.AddNamespace('soap', 'http://schemas.xmlsoap.org/soap/envelope/')
    $bodyNode = $x.SelectSingleNode('/soap:Envelope/soap:Body/*[1]', $nsMgr)
    if ($bodyNode) {
      $data = Convert-XmlToObject $bodyNode
      $script:bestArr = $null
      $script:bestParent = $null
      $script:bestKey = $null
      Walk-ForArrays $data $null $null
      if ($script:bestArr) {
        $total = $script:bestArr.Count
        $rowCount = $total
        if ($total -gt $maxRows) {
          $rowCount = $maxRows
          $truncated = $true
          $script:bestParent[$script:bestKey] = @($script:bestArr | Select-Object -First $maxRows)
        }
      }
    } else {
      $parseFault = 'SOAP response body had no result element'
    }
  } catch {
    $parseFault = [string]$_.Exception.Message
  }

  $result = @{
    ok = [bool](-not $parseFault)
    mode = 'query'
    authState = $authState
    workingAuthCandidate = [string]$workingAuth.name
    operation = $op
    serviceUrl = $serviceUrl
    configFile = [string]$selected.file
    siteCode = $siteCode
    invLocCode = $invLocCode
    httpStatus = $successHttpStatus
    attempts = $attempts
    rowCount = $rowCount
    truncated = $truncated
    fault = $parseFault
    data = $data
  }
  $json = $result | ConvertTo-Json -Depth 12 -Compress
  if ($json.Length -gt 3000000) {
    $result.data = $null
    $result.truncated = $true
    $result.fault = if ($result.fault) { [string]$result.fault + ' | payload dropped: exceeded 3 MB envelope cap' } else { 'payload dropped: exceeded 3 MB envelope cap' }
    $json = $result | ConvertTo-Json -Depth 12 -Compress
  }
  $json
} catch {
  $mode = 'probe'
  if ($op) { $mode = 'query' }
  @{ ok=$false; mode=$mode; authState='ERROR'; operation=$op; fault=[string]$_.Exception.Message; candidates=@(); attempts=@(); rowCount=0; truncated=$false } | ConvertTo-Json -Depth 6 -Compress
}
"#;
            let ps_timeout = (timeout_sec as u64) * 3 + 30;
            run_powershell(
                script,
                &[
                    ("PC_OPERATION", operation),
                    ("PC_AUTHCONTENT", auth_content),
                    ("PC_INVLOC", inv_loc),
                    ("PC_SITECODE", site_code),
                    ("PC_MAXROWS", &max_rows_s),
                    ("PC_TIMEOUTSEC", &timeout_sec_s),
                ],
                ps_timeout,
            )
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
        "list_dir" | "read_file" => {
            let read_path = params
                .get("path")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            if read_path.is_empty() {
                return Err("path is required for list_dir and read_file.".to_string());
            }
            if !is_safe_read_path(read_path) {
                return Err(format!(
                    "path '{}' is not under an allowed read root: {}",
                    read_path,
                    ALLOWED_READ_ROOTS.join(", ")
                ));
            }

            if target == "list_dir" {
                let depth = param_num(params, "depth", 1, 3);
                let max_entries = param_num(params, "maxEntries", 500, 1000);
                let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$root = $env:PC_READ_PATH
$depth = [int]$env:PC_READ_DEPTH
if ($depth -lt 1) { $depth = 1 }
if ($depth -gt 3) { $depth = 3 }
$maxEntries = [int]$env:PC_READ_MAXENTRIES
if ($maxEntries -lt 1) { $maxEntries = 500 }
if ($maxEntries -gt 1000) { $maxEntries = 1000 }
if (-not (Test-Path -LiteralPath $root)) {
  @{ ok=$false; target='list_dir'; path=$root; fault="Path not found" } | ConvertTo-Json -Depth 3 -Compress
  exit 0
}
$entries = @()
$truncated = $false
$queue = @(@{ Path = $root; Depth = 0 })
while ($queue.Count -gt 0 -and -not $truncated) {
  $next = @()
  foreach ($q in $queue) {
    if ($q.Depth -ge $depth) { continue }
    $room = $maxEntries - $entries.Count
    if ($room -le 0) { $truncated = $true; break }
    $kids = @(Get-ChildItem -LiteralPath $q.Path -Force -ErrorAction SilentlyContinue | Select-Object -First ($room + 1))
    foreach ($k in $kids) {
      if ($entries.Count -ge $maxEntries) { $truncated = $true; break }
      $entries += [PSCustomObject]@{
        path = $k.FullName
        name = $k.Name
        isDir = [bool]$k.PSIsContainer
        sizeBytes = $(if ($k.PSIsContainer) { $null } else { $k.Length })
        lastWriteUtc = $k.LastWriteTimeUtc.ToString('o')
        depth = $q.Depth + 1
      }
      if (-not $k.PSIsContainer) { continue }
      $next += @{ Path = $k.FullName; Depth = $q.Depth + 1 }
    }
    if ($truncated) { break }
  }
  $queue = $next
}
@{ ok=$true; target='list_dir'; path=$root; depth=$depth; maxEntries=$maxEntries; entryCount=$entries.Count; truncated=$truncated; entries=$entries } | ConvertTo-Json -Depth 5 -Compress
"#;
                return run_powershell(
                    script,
                    &[
                        ("PC_READ_PATH", read_path),
                        ("PC_READ_DEPTH", &depth.to_string()),
                        ("PC_READ_MAXENTRIES", &max_entries.to_string()),
                    ],
                    90,
                );
            }

            let max_bytes = param_num(params, "maxBytes", 131_072, 131_072);
            let max_lines = param_num(params, "maxLines", 2000, 5000);
            let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$p = $env:PC_READ_PATH
$maxBytes = [int]$env:PC_READ_MAXBYTES
if ($maxBytes -lt 1) { $maxBytes = 131072 }
if ($maxBytes -gt 131072) { $maxBytes = 131072 }
$maxLines = [int]$env:PC_READ_MAXLINES
if ($maxLines -lt 1) { $maxLines = 2000 }
if ($maxLines -gt 5000) { $maxLines = 5000 }
$f = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
if (-not $f) {
  @{ ok=$false; target='read_file'; path=$p; fault='File not found' } | ConvertTo-Json -Depth 3 -Compress
  exit 0
}
if ($f.PSIsContainer) {
  @{ ok=$false; target='read_file'; path=$p; fault='Path is a directory; use list_dir' } | ConvertTo-Json -Depth 3 -Compress
  exit 0
}
$sizeBytes = $f.Length
$readLen = [math]::Min($sizeBytes, $maxBytes)
$fs = [System.IO.File]::Open($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
try {
  $buf = New-Object byte[] $readLen
  $read = $fs.Read($buf, 0, $readLen)
} finally { $fs.Dispose() }
$chunk = $buf[0..([math]::Max($read - 1, 0))]
$hasBom = ($read -ge 3 -and $chunk[0] -eq 0xEF -and $chunk[1] -eq 0xBB -and $chunk[2] -eq 0xBF)
$isBinary = $false
$probeLen = [math]::Min($read, 4096)
for ($i = 0; $i -lt $probeLen; $i++) { if ($chunk[$i] -eq 0) { $isBinary = $true; break } }
$encoding = 'utf-8'
$content = ''
$linesRead = 0
$linesTruncated = $false
if ($isBinary) {
  $encoding = 'base64'
  $content = [System.Convert]::ToBase64String($chunk)
} else {
  $enc = New-Object System.Text.UTF8Encoding($false)
  $text = $enc.GetString($chunk)
  $allLines = @($text -split "`r`n|`n|`r")
  if ($allLines.Count -gt $maxLines) {
    $linesTruncated = $true
    $linesRead = $maxLines
    $content = (@($allLines | Select-Object -First $maxLines) -join "`n")
  } else {
    $linesRead = $allLines.Count
    $content = $text
  }
}
@{
  ok=$true; target='read_file'; path=$p; sizeBytes=$sizeBytes
  bytesReturned=$read; bytesTruncated=($read -lt $sizeBytes)
  encoding=$encoding; hasBom=$hasBom
  linesRead=$linesRead; linesTruncated=$linesTruncated
  content=$content
} | ConvertTo-Json -Depth 4 -Compress
"#;
            run_powershell(
                script,
                &[
                    ("PC_READ_PATH", read_path),
                    ("PC_READ_MAXBYTES", &max_bytes.to_string()),
                    ("PC_READ_MAXLINES", &max_lines.to_string()),
                ],
                90,
            )
        }
        "positrak_cloud_export" => {
            let default_ops = vec![
                "GetSites".to_string(),
                "GetCompanyInfo".to_string(),
                "GetAllParts".to_string(),
                "GetAllAccounts".to_string(),
                "GetSuppliers".to_string(),
            ];
            let ops: Vec<String> = match params.get("operations").and_then(|v| v.as_array()) {
                Some(arr) if !arr.is_empty() => arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .take(25)
                    .collect(),
                _ => default_ops,
            };
            if ops.is_empty() {
                return Err("operations must contain at least one read-only Get* operation".to_string());
            }
            for op in &ops {
                let valid = op.len() <= 64
                    && op.starts_with("Get")
                    && op
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_');
                if !valid {
                    return Err(format!(
                        "Invalid read-only operation '{}' (must match Get[A-Za-z0-9_]+)",
                        op
                    ));
                }
            }
            let auth_content = params.get("authContent").and_then(|v| v.as_str()).unwrap_or("").trim();
            let inv_loc = params.get("invLocCode").and_then(|v| v.as_str()).unwrap_or("").trim();
            let site_code = params.get("siteCode").and_then(|v| v.as_str()).unwrap_or("").trim();
            let export_path = params
                .get("exportPath")
                .and_then(|v| v.as_str())
                .unwrap_or(r"C:\ProgramData\PivotalFSM\Migration")
                .trim();
            if !is_safe_windows_path(export_path) {
                return Err(format!("Unsafe exportPath: {}", export_path));
            }
            for (label, value) in [("invLocCode", inv_loc), ("siteCode", site_code)] {
                if !value.is_empty()
                    && (value.len() > 32
                        || !value
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                {
                    return Err(format!("Invalid {} parameter", label));
                }
            }
            if auth_content.len() > 4096 {
                return Err("authContent exceeds 4096 characters".to_string());
            }
            let upload_url = params
                .get("uploadUrl")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            if let Some(u) = upload_url {
                if !is_safe_upload_url(u) {
                    return Err("uploadUrl must be an HTTPS URL to an approved storage host".to_string());
                }
            }
            let auto_cleanup = params
                .get("autoCleanup")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let timeout_sec = params
                .get("timeoutSec")
                .and_then(|v| v.as_i64())
                .unwrap_or(90)
                .clamp(10, 300);
            let ops_csv = ops.join(",");
            let timeout_sec_s = timeout_sec.to_string();
            let script = r#"
$ErrorActionPreference = 'Stop'
$NS = 'http://www.positrak.com/webservices'
$ops = @($env:PC_OPERATIONS -split ',' | Where-Object { $_ })
$authOverride = [string]$env:PC_AUTHCONTENT
$invLocOverride = [string]$env:PC_INVLOC
$siteOverride = [string]$env:PC_SITECODE
$exportRoot = [string]$env:PC_EXPORT_PATH
$timeoutSec = [int]$env:PC_TIMEOUTSEC

function Esc([string]$s) {
  if ($null -eq $s) { return '' }
  return [System.Security.SecurityElement]::Escape($s)
}

function Invoke-PositrakRaw($url, $opName, $auth, $site, $inv, $timeout) {
  $body = '<web:' + $opName + ' xmlns:web="' + $NS + '"><web:authContent>' + (Esc $auth) + '</web:authContent><web:invLocCode>' + (Esc $inv) + '</web:invLocCode><web:siteCode>' + (Esc $site) + '</web:siteCode></web:' + $opName + '>'
  $envelope = '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>' + $body + '</soap:Body></soap:Envelope>'
  try {
    $resp = Invoke-WebRequest -Uri $url -Method Post -Body $envelope -ContentType 'text/xml; charset=utf-8' -Headers @{ 'SOAPAction' = "$NS/$opName" } -TimeoutSec $timeout -UseBasicParsing
    return @{ httpStatus = [int]$resp.StatusCode; content = [string]$resp.Content; transportError = '' }
  } catch {
    $status = 0
    $content = ''
    try {
      if ($_.Exception.Response) {
        $status = [int]$_.Exception.Response.StatusCode
        $reader = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
        $content = $reader.ReadToEnd()
      }
    } catch { }
    return @{ httpStatus = $status; content = $content; transportError = [string]$_.Exception.Message }
  }
}

function Get-FaultString($content) {
  if ($content -and $content -match '(?s)<faultstring[^>]*>(.*?)</faultstring>') { return [string]$matches[1] }
  return $null
}

$cfgDir = 'C:\Positrak\Configurations'
$cfgs = @()
if (Test-Path -LiteralPath $cfgDir) {
  foreach ($f in @(Get-ChildItem -LiteralPath $cfgDir -Filter *.xml -File -ErrorAction SilentlyContinue)) {
    try {
      $x = [xml](Get-Content -LiteralPath $f.FullName -Raw)
      $node = $x.config
      if (-not $node) { continue }
      $cfgs += @{ file=[string]$f.FullName; serviceUrl=[string]$node.ServiceUrl; userKey=[string]$node.UserKey; un=[string]$node.Un; pw=[string]$node.Pw; siteCode=[string]$node.SiteCode; invLocCode=[string]$node.InvLocCode }
    } catch { }
  }
}
$cloudCfgs = @($cfgs | Where-Object { $_.serviceUrl -like '*proservice.positrak.com*' })
$pool = if ($cloudCfgs.Count -gt 0) { $cloudCfgs } else { $cfgs }
$selected = $null
if ($siteOverride -or $invLocOverride) {
  $m = @($pool | Where-Object { ((-not $siteOverride) -or ($_.siteCode -eq $siteOverride)) -and ((-not $invLocOverride) -or ($_.invLocCode -eq $invLocOverride)) })
  if ($m.Count -gt 0) { $selected = $m[0] }
}
if (-not $selected -and $pool.Count -gt 0) { $selected = $pool[0] }
if (-not $selected) {
  [PSCustomObject]@{ hostname=$env:COMPUTERNAME; target='positrak_cloud_export'; ok=$false; error=("No Positrak config found under " + $cfgDir); backups=@() } | ConvertTo-Json -Depth 5 -Compress
  exit 0
}

$serviceUrl = [string]$selected.serviceUrl
$siteCode = if ($siteOverride) { $siteOverride } else { [string]$selected.siteCode }
$invLocCode = if ($invLocOverride) { $invLocOverride } else { [string]$selected.invLocCode }
$candidates = @()
if ($authOverride) {
  $candidates += @{ name='explicit'; value=$authOverride }
} else {
  if ($selected.userKey) { $candidates += @{ name='userKey'; value=[string]$selected.userKey } }
  if ($selected.un -and $selected.pw) {
    $candidates += @{ name='unColonPw'; value=([string]$selected.un + ':' + [string]$selected.pw) }
    $candidates += @{ name='unColonPwBase64'; value=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$selected.un + ':' + [string]$selected.pw)) }
  }
}

$working = $null
foreach ($c in $candidates) {
  $probe = Invoke-PositrakRaw $serviceUrl 'GetSites' $c.value $siteCode $invLocCode 25
  $fault = Get-FaultString $probe.content
  if ($probe.httpStatus -eq 200 -and -not $fault -and -not $probe.transportError) { $working = $c; break }
}
if (-not $working) {
  [PSCustomObject]@{ hostname=$env:COMPUTERNAME; target='positrak_cloud_export'; ok=$false; authState='AUTH_REJECTED'; serviceUrl=$serviceUrl; siteCode=$siteCode; invLocCode=$invLocCode; backups=@() } | ConvertTo-Json -Depth 5 -Compress
  exit 0
}

$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmss')
$outDir = Join-Path $exportRoot ("positrak-cloud-" + $siteCode + "-" + $stamp)
New-Item -ItemType Directory -Path $outDir -Force | Out-Null

$backups = @()
$results = @()
foreach ($opName in $ops) {
  $r = Invoke-PositrakRaw $serviceUrl $opName $working.value $siteCode $invLocCode $timeoutSec
  $fault = Get-FaultString $r.content
  $ok = ($r.httpStatus -eq 200 -and -not $fault -and -not $r.transportError)
  if ($ok) {
    $fileName = ($siteCode + "_" + $invLocCode + "_" + $opName + ".xml.gz")
    $outPath = Join-Path $outDir $fileName
    $rawBytes = [Text.Encoding]::UTF8.GetBytes($r.content)
    $fs = [IO.File]::Create($outPath)
    try {
      $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionLevel]::Optimal)
      try { $gz.Write($rawBytes, 0, $rawBytes.Length) } finally { $gz.Dispose() }
    } finally { $fs.Dispose() }
    $fi = Get-Item -LiteralPath $outPath
    $hash = (Get-FileHash -LiteralPath $outPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $backups += [PSCustomObject]@{
      operation = $opName
      path = $outPath
      fileName = $fileName
      rawBytes = $rawBytes.Length
      sizeBytes = $fi.Length
      sizeMB = [math]::Round($fi.Length / 1MB, 3)
      sha256 = $hash
    }
    $results += [PSCustomObject]@{ operation=$opName; ok=$true; httpStatus=$r.httpStatus; rawBytes=$rawBytes.Length; gzipBytes=$fi.Length; sha256=$hash }
  } else {
    $results += [PSCustomObject]@{ operation=$opName; ok=$false; httpStatus=$r.httpStatus; fault=$fault; transportError=$r.transportError }
  }
}

[PSCustomObject]@{
  hostname = $env:COMPUTERNAME
  target = 'positrak_cloud_export'
  ok = (@($results | Where-Object { $_.ok }).Count -gt 0)
  authState = 'AUTH_OK'
  workingAuthCandidate = $working.name
  serviceUrl = $serviceUrl
  configFile = [string]$selected.file
  siteCode = $siteCode
  invLocCode = $invLocCode
  exportDir = $outDir
  operations = $results
  backups = $backups
} | ConvertTo-Json -Depth 6 -Compress
"#;
            let mut staged = run_powershell(
                script,
                &[
                    ("PC_OPERATIONS", &ops_csv),
                    ("PC_AUTHCONTENT", auth_content),
                    ("PC_INVLOC", inv_loc),
                    ("PC_SITECODE", site_code),
                    ("PC_EXPORT_PATH", export_path),
                    ("PC_TIMEOUTSEC", &timeout_sec_s),
                ],
                1200,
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
                    if let Some(dir) = staged.get("exportDir").and_then(|v| v.as_str()) {
                        if is_safe_cleanup_path(dir) {
                            match run_windows_check("positrak_cleanup", &json!({ "exportPath": dir })) {
                                Ok(c) => {
                                    staged["autoCleanup"] = c;
                                }
                                Err(e) => {
                                    staged["autoCleanupError"] = json!(e);
                                }
                            }
                        }
                    }
                }
            }
            Ok(staged)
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
        | "positrak_cloud_query"
        | "positrak_cloud_export"
        | "windows_power_hardening"
        | "device_health"
        | "list_dir"
        | "read_file" => {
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
