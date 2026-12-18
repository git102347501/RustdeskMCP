use crate::agent_bridge;
use crate::flutter_ffi::SessionID;
use hbb_common::{
    base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _},
    log,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fmt,
    fs::{self, File},
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, MutexGuard, Once, OnceLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const SSH_TARGETS_FILENAME: &str = "ssh_targets.toml";
const SSH_KNOWN_HOSTS_FILENAME: &str = "ssh_known_hosts.toml";
const SSH_TARGETS_PATH_ENV: &str = "RUSTDESK_MCP_SSH_TARGETS_PATH";
const DEFAULT_SSH_PORT: u16 = 22;
const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 20;
const DEFAULT_EXEC_TIMEOUT_SECS: u32 = 60;
const MAX_EXEC_TIMEOUT_SECS: u32 = 600;
const DEFAULT_MAX_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_OUTPUT_BYTES_LIMIT: usize = 2 * 1024 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const TUNNEL_IDLE_TTL: Duration = Duration::from_secs(300);
const TUNNEL_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const SFTP_LIST_MAX_ENTRIES: usize = 2000;

static PART_NONCE: AtomicU64 = AtomicU64::new(1);
static TUNNEL_GEN: AtomicU64 = AtomicU64::new(1);
static TUNNEL_POOL: OnceLock<Mutex<HashMap<TunnelKey, TunnelPoolEntry>>> = OnceLock::new();
static TUNNEL_CREATE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static TUNNEL_SWEEPER_START: Once = Once::new();
static KNOWN_HOSTS_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

// ============================================================================
// 1. Local SSH Target Configuration (Zero Secret Exposure)
// ============================================================================

#[derive(Debug, Default, Deserialize)]
struct SshTargetsFile {
    #[serde(default)]
    targets: Vec<SshTargetConfig>,
}

#[derive(Clone, Deserialize)]
pub struct SshTargetConfig {
    #[serde(default)]
    pub alias: String,
    pub peer_id: String,
    pub remote_host: String,
    #[serde(default = "default_ssh_port")]
    pub remote_port: u16,
    pub username: String,
    #[serde(default)]
    pub private_key_path: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub host_key_sha256: Option<String>,
    #[serde(default = "default_true")]
    pub tofu: bool,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    #[serde(default)]
    pub note: String,
}

impl fmt::Debug for SshTargetConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshTargetConfig")
            .field("alias", &self.alias)
            .field("peer_id", &self.peer_id)
            .field("remote_host", &self.remote_host)
            .field("remote_port", &self.remote_port)
            .field("username", &self.username)
            .field("private_key_path", &self.private_key_path)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("host_key_sha256", &self.host_key_sha256)
            .field("tofu", &self.tofu)
            .field("connect_timeout_secs", &self.connect_timeout_secs)
            .field("note", &self.note)
            .finish()
    }
}

impl SshTargetConfig {
    pub fn auth_type(&self) -> &'static str {
        let has_key = self
            .private_key_path
            .as_deref()
            .map(|p| !p.trim().is_empty())
            .unwrap_or(false);
        let has_pass = self
            .password
            .as_deref()
            .map(|p| !p.is_empty())
            .unwrap_or(false);
        match (has_key, has_pass) {
            (true, true) => "private_key+password",
            (true, false) => "private_key",
            (false, true) => "password",
            (false, false) => "none",
        }
    }

    fn effective_alias(&self) -> String {
        if self.alias.trim().is_empty() {
            format!("{}@{}:{}", self.peer_id, self.remote_host, self.remote_port)
        } else {
            self.alias.trim().to_string()
        }
    }

    fn known_host_key(&self) -> String {
        format!(
            "{}|{}:{}",
            self.peer_id.trim(),
            self.remote_host.trim(),
            self.remote_port
        )
    }

    fn to_safe_json(&self) -> Value {
        json!({
            "alias": self.effective_alias(),
            "peerId": self.peer_id,
            "remoteHost": self.remote_host,
            "remotePort": self.remote_port,
            "username": self.username,
            "authType": self.auth_type(),
            "hasHostKeyPin": self.host_key_sha256.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
            "tofu": self.tofu,
            "connectTimeoutSecs": self.connect_timeout_secs,
            "note": self.note
        })
    }
}

fn default_ssh_port() -> u16 {
    DEFAULT_SSH_PORT
}

fn default_true() -> bool {
    true
}

fn default_connect_timeout_secs() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_SECS
}

pub fn ssh_targets_config_path() -> PathBuf {
    if let Ok(override_path) = std::env::var(SSH_TARGETS_PATH_ENV) {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let config_dir = hbb_common::config::Config::file()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    config_dir.join(SSH_TARGETS_FILENAME)
}

fn ssh_known_hosts_path(targets_path: &Path) -> PathBuf {
    targets_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(SSH_KNOWN_HOSTS_FILENAME)
}

fn line_number_at_offset(content: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(content.len());
    content
        .as_bytes()
        .iter()
        .take(clamped)
        .filter(|b| **b == b'\n')
        .count()
        + 1
}

/// P1-4: Redact TOML parse errors so offending lines containing plaintext passwords
/// are NEVER echoed into MCP errors or AI context.
fn load_ssh_targets_from(path: &Path) -> Result<Vec<SshTargetConfig>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(path).map_err(|err| {
        format!(
            "failed to read SSH targets config '{}': {err}",
            path.display()
        )
    })?;
    let parsed: SshTargetsFile = toml::from_str(&content).map_err(|err| {
        let loc = match err.span() {
            Some(span) => format!(
                "near line {} (byte {})",
                line_number_at_offset(&content, span.start),
                span.start
            ),
            None => "at unknown location".to_string(),
        };
        format!(
            "failed to parse SSH targets config '{}' {loc}: invalid TOML syntax (source snippet redacted to prevent secret exposure)",
            path.display()
        )
    })?;
    Ok(parsed.targets)
}

fn resolve_target_from_list(
    targets: &[SshTargetConfig],
    alias: Option<&str>,
    peer_id: Option<&str>,
    remote_host: Option<&str>,
    remote_port: Option<u16>,
    config_path: &Path,
) -> Result<SshTargetConfig, String> {
    if let Some(alias) = alias.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(found) = targets
            .iter()
            .find(|t| t.alias.trim().eq_ignore_ascii_case(alias))
        {
            return Ok(found.clone());
        }
        return Err(format!(
            "SSH target alias '{alias}' not found in '{}'. Register it under [[targets]] or call list_ssh_targets to inspect available targets.",
            config_path.display()
        ));
    }

    let pid = peer_id.map(str::trim).filter(|s| !s.is_empty());
    let host = remote_host.map(str::trim).filter(|s| !s.is_empty());
    match (pid, host) {
        (Some(pid), Some(host)) => {
            let port = remote_port.unwrap_or(DEFAULT_SSH_PORT);
            if let Some(found) = targets.iter().find(|t| {
                t.peer_id.trim() == pid
                    && t.remote_host.trim().eq_ignore_ascii_case(host)
                    && t.remote_port == port
            }) {
                return Ok(found.clone());
            }
            Err(format!(
                "No SSH target registered for peerId='{pid}', remoteHost='{host}', remotePort={port} in '{}'. Add a [[targets]] entry (with private_key_path or password) locally without passing credentials through MCP.",
                config_path.display()
            ))
        }
        _ => Err(
            "Either 'target' (alias) or both 'peerId' and 'remoteHost' must be provided."
                .to_string(),
        ),
    }
}

// ============================================================================
// 2. Host Key Fingerprint Verification & Atomic TOFU Pinning (P1-5)
// ============================================================================

#[derive(Debug, Default, Serialize, Deserialize)]
struct KnownHostsFile {
    #[serde(default)]
    hosts: HashMap<String, KnownHostEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct KnownHostEntry {
    fingerprint: String,
    key_type: String,
    first_seen_epoch: u64,
}

pub fn compute_host_key_sha256(raw_key: &[u8]) -> String {
    let digest = Sha256::digest(raw_key);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

fn fingerprints_match(expected: &str, actual_raw: &[u8]) -> bool {
    let expected = expected.trim();
    if expected.is_empty() {
        return false;
    }
    let actual_b64 = compute_host_key_sha256(actual_raw);
    if expected == actual_b64 {
        return true;
    }
    let expected_no_prefix = expected
        .strip_prefix("SHA256:")
        .or_else(|| expected.strip_prefix("sha256:"))
        .unwrap_or(expected)
        .trim_end_matches('=');
    let actual_b64_body = actual_b64.strip_prefix("SHA256:").unwrap_or(&actual_b64);
    if expected_no_prefix == actual_b64_body {
        return true;
    }
    let actual_hex = hex::encode(Sha256::digest(actual_raw));
    expected_no_prefix.eq_ignore_ascii_case(&actual_hex)
}

fn write_known_hosts_atomic(path: &Path, store: &KnownHostsFile) -> Result<(), String> {
    let serialized = toml::to_string_pretty(store)
        .map_err(|err| format!("failed to serialize SSH known hosts: {err}"))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create directory for SSH known hosts '{}': {err}",
                parent.display()
            )
        })?;
    }
    let tmp_path = make_local_part_path(path);
    {
        let mut f = File::create(&tmp_path).map_err(|err| {
            format!(
                "failed to create temp known hosts file '{}': {err}",
                tmp_path.display()
            )
        })?;
        f.write_all(serialized.as_bytes()).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            format!("failed to write temp known hosts file: {err}")
        })?;
        f.sync_all().map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            format!("failed to sync temp known hosts file: {err}")
        })?;
    }
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to atomically replace SSH known hosts '{}': {err}",
            path.display()
        )
    })
}

fn verify_or_pin_host_key(
    target: &SshTargetConfig,
    raw_key: &[u8],
    key_type: &str,
    known_hosts_path: &Path,
) -> Result<String, String> {
    let actual_fp = compute_host_key_sha256(raw_key);
    if let Some(pinned) = target
        .host_key_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if fingerprints_match(pinned, raw_key) {
            return Ok(actual_fp);
        }
        return Err(format!(
            "SSH host key verification FAILED for {} ({}:{} via peer {}): configured pin '{}' does not match peer fingerprint '{}'. Aborting to prevent MITM.",
            target.effective_alias(),
            target.remote_host,
            target.remote_port,
            target.peer_id,
            pinned,
            actual_fp
        ));
    }

    let lock = KNOWN_HOSTS_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock_or_recover(lock);

    // P1-5: Parse failure on an existing known_hosts file MUST be fatal (never silent re-TOFU).
    let mut store: KnownHostsFile = if known_hosts_path.exists() {
        let text = fs::read_to_string(known_hosts_path).map_err(|err| {
            format!(
                "failed to read SSH known hosts '{}': {err}",
                known_hosts_path.display()
            )
        })?;
        toml::from_str(&text).map_err(|err| {
            format!(
                "SSH known hosts '{}' is corrupted ({}); refusing to auto-trust or overwrite existing pins. Repair the file manually.",
                known_hosts_path.display(),
                err.message()
            )
        })?
    } else {
        KnownHostsFile::default()
    };

    let host_id = target.known_host_key();
    if let Some(existing) = store.hosts.get(&host_id) {
        if fingerprints_match(&existing.fingerprint, raw_key) {
            return Ok(actual_fp);
        }
        return Err(format!(
            "SSH host key CHANGED for {} ({}:{} via peer {}): pinned '{}' in '{}', but received '{}'. Aborting to prevent MITM.",
            target.effective_alias(),
            target.remote_host,
            target.remote_port,
            target.peer_id,
            existing.fingerprint,
            known_hosts_path.display(),
            actual_fp
        ));
    }

    if !target.tofu {
        return Err(format!(
            "SSH host key for {} ({}:{}) is not pinned and tofu=false. Observed fingerprint '{}'; add host_key_sha256 to ssh_targets.toml to trust it.",
            target.effective_alias(),
            target.remote_host,
            target.remote_port,
            actual_fp
        ));
    }

    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    store.hosts.insert(
        host_id,
        KnownHostEntry {
            fingerprint: actual_fp.clone(),
            key_type: key_type.to_string(),
            first_seen_epoch: now_epoch,
        },
    );
    write_known_hosts_atomic(known_hosts_path, &store)?;
    Ok(actual_fp)
}

// ============================================================================
// 3. Medical Production Guardrails (P0-2, P1-6, P2-1)
// ============================================================================

/// Classify POSIX `st_mode` into protocol-level entry types.
pub fn classify_posix_mode(perm: Option<u32>) -> &'static str {
    let Some(mode) = perm else {
        return "unknown";
    };
    match mode & 0o170000 {
        0o100000 => "file",
        0o040000 => "dir",
        0o120000 => "symlink",
        0o010000 => "fifo",
        0o140000 => "socket",
        0o020000 | 0o060000 => "device",
        _ => "unknown",
    }
}

pub fn is_special_non_regular_type(entry_type: &str) -> bool {
    matches!(entry_type, "fifo" | "socket" | "device")
}

/// P1-6: Normalize a local path (resolving existing ancestors via canonicalize) and
/// deny access to RustDeskMCP config dir (`ssh_targets.toml`, `ssh_known_hosts.toml`),
/// `~/.ssh`, and Windows Startup folder to prevent credential exfiltration or pin tampering.
fn resolve_lexical_canonical(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut existing = abs.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !existing.pop() {
            break;
        }
    }
    let mut base = fs::canonicalize(&existing).unwrap_or(existing);
    for comp in tail.into_iter().rev() {
        if comp == ".." {
            base.pop();
        } else if comp != "." {
            base.push(comp);
        }
    }
    base
}

fn normalized_cmp_path(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    let stripped = s.strip_prefix("//?/").unwrap_or(&s);
    if cfg!(windows) {
        stripped.to_ascii_lowercase()
    } else {
        stripped.to_string()
    }
}

fn path_is_inside(candidate: &Path, forbidden_dir: &Path) -> bool {
    let cand = normalized_cmp_path(candidate);
    let forb = normalized_cmp_path(forbidden_dir);
    let forb_trim = forb.trim_end_matches('/');
    if forb_trim.is_empty() {
        return false;
    }
    cand == forb_trim || cand.starts_with(&format!("{forb_trim}/"))
}

pub fn validate_local_transfer_path(local_path: &Path, config_dir: &Path) -> Result<(), String> {
    if local_path.as_os_str().is_empty() {
        return Err("localPath must not be empty".to_string());
    }
    for comp in local_path.components() {
        if matches!(comp, Component::Normal(s) if s.to_string_lossy().contains('\0')) {
            return Err("localPath must not contain NUL bytes".to_string());
        }
    }
    let resolved = resolve_lexical_canonical(local_path);
    let resolved_config = resolve_lexical_canonical(config_dir);
    if path_is_inside(&resolved, &resolved_config) {
        return Err(format!(
            "Blocked by local security guardrail: '{}' is inside the protected RustDeskMCP config directory ('{}'). Refusing to read or overwrite SSH targets/known_hosts.",
            local_path.display(),
            config_dir.display()
        ));
    }

    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        let ssh_dir = resolve_lexical_canonical(&PathBuf::from(&home).join(".ssh"));
        if path_is_inside(&resolved, &ssh_dir) {
            return Err(format!(
                "Blocked by local security guardrail: '{}' is inside '~/.ssh'. Refusing to transfer SSH private keys or config.",
                local_path.display()
            ));
        }
    }

    let cmp = normalized_cmp_path(&resolved);
    if cmp.contains("/start menu/programs/startup/") || cmp.ends_with("/start menu/programs/startup") {
        return Err(
            "Blocked by local security guardrail: refusing to access Windows Startup directory."
                .to_string(),
        );
    }

    Ok(())
}

/// P2-1: Hospital production config overwrite guardrail.
/// Normalizes Windows trailing dots/ADS suffixes and protects `/etc/*`, `appsettings*.json`,
/// `*.config`, `*.conf`, `*.ini`, `*.cnf`, `*.xml`, `*.yml`, `*.yaml`, `*.properties`,
/// `*.service`, `.env*`, `*.env`, and `authorized_keys`.
pub fn is_protected_config_path(remote_path: &str) -> Option<&'static str> {
    let unified = remote_path.trim().replace('\\', "/");
    if unified == "/etc" || unified.starts_with("/etc/") {
        return Some("/etc/*");
    }
    let raw_name = unified.rsplit('/').next().unwrap_or("").trim();
    if raw_name.is_empty() {
        return None;
    }
    // Strip Windows Alternate Data Stream (`::$DATA`) and trailing dots/spaces
    let no_ads = raw_name.split(':').next().unwrap_or(raw_name);
    let cleaned = no_ads.trim_end_matches(['.', ' ']);
    if cleaned.is_empty() {
        return None;
    }
    let lower = cleaned.to_ascii_lowercase();

    if lower == "authorized_keys" {
        return Some("authorized_keys");
    }
    if lower == "appsettings.json"
        || (lower.starts_with("appsettings.") && lower.ends_with(".json"))
    {
        return Some("appsettings*.json");
    }
    if lower == "nlog.config" {
        return Some("NLog.config");
    }
    if lower == "web.config" {
        return Some("web.config");
    }
    if lower == "app.config" {
        return Some("app.config");
    }
    if lower == "log4net.config" {
        return Some("log4net.config");
    }
    if lower.ends_with(".config") {
        return Some("*.config");
    }
    if lower == "supervisord.conf" {
        return Some("supervisord.conf");
    }
    if lower.ends_with(".conf") {
        return Some("*.conf");
    }
    if lower.ends_with(".ini") || lower.ends_with(".cnf") {
        return Some("*.ini/*.cnf");
    }
    if lower.ends_with(".xml") {
        return Some("*.xml");
    }
    if lower.ends_with(".service") {
        return Some("*.service");
    }
    if lower == ".env" || lower.starts_with(".env.") || lower.ends_with(".env") {
        return Some(".env");
    }
    if lower.ends_with(".yml") || lower.ends_with(".yaml") || lower.ends_with(".properties") {
        return Some("*.yml/*.yaml/*.properties");
    }
    None
}

fn is_safe_stage_path(path: &str) -> bool {
    let trimmed = path.trim().trim_matches(['\'', '"']);
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.contains('>')
        || trimmed.contains('<')
        || trimmed.contains('|')
        || trimmed.contains('&')
        || trimmed.contains(';')
    {
        return false;
    }
    trimmed == "/dev/null"
        || trimmed.starts_with("/root/ops-stage-")
        || trimmed.starts_with("/tmp/ops-stage-")
}

/// P0-2: Strict allowlist + shell metacharacter rejection for `mode="readonly"`.
/// Rejects unquoted shell metacharacters (`$`, `` ` ``, `(`, `)`, `{`, `}`, `<`, `\`, `!`,
/// single `&`, `\n`, `\r`) and validates every command segment against an explicit
/// read-only command allowlist with per-command flag/subcommand restrictions.
fn split_allowlisted_segments(command: &str) -> Result<Vec<String>, String> {
    let chars: Vec<char> = command.chars().collect();
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            current.push(ch);
            i += 1;
            continue;
        }
        if in_double {
            // Inside double quotes, reject `$` and backtick expansion
            if ch == '$' || ch == '`' {
                return Err(format!(
                    "Blocked by readonly guardrail: variable/command expansion ('{ch}') is disallowed in readonly mode."
                ));
            }
            if ch == '\\' {
                if i + 1 < chars.len() {
                    current.push(ch);
                    current.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
            }
            if ch == '"' {
                in_double = false;
            }
            current.push(ch);
            i += 1;
            continue;
        }

        // Outside quotes
        match ch {
            '\'' => {
                in_single = true;
                current.push(ch);
                i += 1;
            }
            '"' => {
                in_double = true;
                current.push(ch);
                i += 1;
            }
            '$' | '`' | '(' | ')' | '{' | '}' | '<' | '\\' | '!' | '\n' | '\r' => {
                return Err(format!(
                    "Blocked by readonly guardrail: shell metacharacter '{ch}' is disallowed in readonly mode. Use mode='ops' only after explicit user approval."
                ));
            }
            ';' => {
                if !current.trim().is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                i += 1;
            }
            '&' => {
                if i + 1 < chars.len() && chars[i + 1] == '&' {
                    if !current.trim().is_empty() {
                        segments.push(std::mem::take(&mut current));
                    }
                    i += 2;
                } else {
                    // Allow ONLY `2>&1` (already checked by looking back at `>`)
                    if current.ends_with("2>") && i + 1 < chars.len() && chars[i + 1] == '1' {
                        current.push('&');
                        i += 1;
                    } else {
                        return Err(
                            "Blocked by readonly guardrail: single '&' backgrounding/fd-dup is disallowed in readonly mode."
                                .to_string(),
                        );
                    }
                }
            }
            '|' => {
                if i + 1 < chars.len() && chars[i + 1] == '|' {
                    if !current.trim().is_empty() {
                        segments.push(std::mem::take(&mut current));
                    }
                    i += 2;
                } else {
                    if !current.trim().is_empty() {
                        segments.push(std::mem::take(&mut current));
                    }
                    i += 1;
                }
            }
            _ => {
                current.push(ch);
                i += 1;
            }
        }
    }
    if in_single || in_double {
        return Err("Blocked by readonly guardrail: unterminated quote in command.".to_string());
    }
    if !current.trim().is_empty() {
        segments.push(current);
    }
    Ok(segments)
}

#[derive(Debug)]
struct ParsedToken {
    value: String,
    quoted: bool,
}

fn tokenize_strict(segment: &str) -> Vec<ParsedToken> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut was_quoted = false;
    let mut in_single = false;
    let mut in_double = false;
    let chars: Vec<char> = segment.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            i += 1;
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' && i + 1 < chars.len() {
                current.push(chars[i + 1]);
                i += 2;
                continue;
            } else {
                current.push(ch);
            }
            i += 1;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            was_quoted = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            was_quoted = true;
            i += 1;
            continue;
        }
        if ch.is_whitespace() {
            if !current.is_empty() || was_quoted {
                tokens.push(ParsedToken {
                    value: std::mem::take(&mut current),
                    quoted: was_quoted,
                });
                was_quoted = false;
            }
            i += 1;
            continue;
        }
        current.push(ch);
        i += 1;
    }
    if !current.is_empty() || was_quoted {
        tokens.push(ParsedToken {
            value: current,
            quoted: was_quoted,
        });
    }
    tokens
}

fn strip_and_validate_redirections(tokens: &[ParsedToken]) -> Result<Vec<String>, String> {
    let mut argv = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if !tok.quoted && tok.value.contains('>') {
            let v = tok.value.as_str();
            if v == "2>&1" {
                i += 1;
                continue;
            }
            // Only allow `>`, `>>`, `1>`, `1>>`, `2>`, `2>>`
            if matches!(v, ">" | ">>" | "1>" | "1>>" | "2>" | "2>>") {
                let next = tokens.get(i + 1).ok_or_else(|| {
                    "Blocked by readonly guardrail: missing redirection target.".to_string()
                })?;
                if !is_safe_stage_path(&next.value) {
                    return Err(format!(
                        "Blocked by readonly guardrail: output redirection to '{}' is disallowed (only /dev/null, /root/ops-stage-*, or /tmp/ops-stage-* are permitted).",
                        next.value
                    ));
                }
                i += 2;
                continue;
            }
            // Also allow compact `2>/dev/null` or `2>/root/ops-stage-...` with NO extra `>`
            let maybe_target = v
                .strip_prefix("2>>")
                .or_else(|| v.strip_prefix("1>>"))
                .or_else(|| v.strip_prefix(">>"))
                .or_else(|| v.strip_prefix("2>"))
                .or_else(|| v.strip_prefix("1>"))
                .or_else(|| v.strip_prefix('>'));
            if let Some(target) = maybe_target {
                if !target.contains('>') && is_safe_stage_path(target) {
                    i += 1;
                    continue;
                }
            }
            return Err(format!(
                "Blocked by readonly guardrail: disallowed redirection syntax '{v}'. Only 2>&1, 2>/dev/null, or redirection to /root/ops-stage-* / /tmp/ops-stage-* is permitted."
            ));
        }
        argv.push(tok.value.clone());
        i += 1;
    }
    Ok(argv)
}

fn validate_allowlisted_segment(segment: &str) -> Result<(), String> {
    let tokens = tokenize_strict(segment);
    let argv = strip_and_validate_redirections(&tokens)?;
    if argv.is_empty() {
        return Ok(());
    }

    let cmd_raw = argv[0].as_str();
    // Reject relative executable paths like `./script` or `../bin/foo`
    if cmd_raw.starts_with("./") || cmd_raw.starts_with("../") || cmd_raw.contains("..") {
        return Err(format!(
            "Blocked by readonly guardrail: relative executable '{cmd_raw}' is disallowed in readonly mode."
        ));
    }
    if cmd_raw.contains('=') {
        return Err(format!(
            "Blocked by readonly guardrail: inline environment assignment '{cmd_raw}' is disallowed in readonly mode."
        ));
    }
    // Only allow bare command names or standard system paths (`/bin/`, `/usr/bin/`, `/sbin/`, `/usr/sbin/`)
    let cmd = if cmd_raw.contains('/') {
        if !(cmd_raw.starts_with("/bin/")
            || cmd_raw.starts_with("/usr/bin/")
            || cmd_raw.starts_with("/sbin/")
            || cmd_raw.starts_with("/usr/sbin/"))
        {
            return Err(format!(
                "Blocked by readonly guardrail: executable path '{cmd_raw}' is outside standard read-only system directories."
            ));
        }
        cmd_raw.rsplit('/').next().unwrap_or("")
    } else {
        cmd_raw
    };
    let rest = &argv[1..];

    match cmd {
        // Pure read-only diagnostics
        "ls" | "stat" | "file" | "pwd" | "whoami" | "id" | "hostname" | "uname" | "uptime"
        | "df" | "du" | "free" | "ps" | "pgrep" | "ss" | "netstat" | "lsof" | "lsblk" | "lscpu"
        | "cat" | "head" | "grep" | "egrep" | "fgrep" | "zgrep" | "zcat" | "wc" | "uniq"
        | "cut" | "tr" | "nl" | "sha256sum" | "md5sum" | "readlink" | "realpath" | "which"
        | "true" | "false" | "echo" | "printf" | "lsattr" | "getenforce" => Ok(()),

        "tail" => {
            if rest.iter().any(|a| {
                a == "-f"
                    || a == "-F"
                    || a == "--follow"
                    || a.starts_with("--follow=")
                    || (a.starts_with('-') && !a.starts_with("--") && (a.contains('f') || a.contains('F')))
            }) {
                return Err(
                    "Blocked by readonly guardrail: 'tail -f/-F' streaming follow is disallowed (use 'tail -n <N>')."
                        .to_string(),
                );
            }
            Ok(())
        }

        "sort" => {
            if rest.iter().any(|a| {
                a == "-o"
                    || a.starts_with("-o")
                    || a == "--output"
                    || a.starts_with("--output=")
            }) {
                return Err(
                    "Blocked by readonly guardrail: 'sort -o/--output' file write is disallowed."
                        .to_string(),
                );
            }
            Ok(())
        }

        "find" => {
            for arg in rest {
                let lower = arg.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "-delete"
                        | "-exec"
                        | "-execdir"
                        | "-ok"
                        | "-okdir"
                        | "-fls"
                        | "-fprint"
                        | "-fprint0"
                        | "-fprintf"
                ) {
                    return Err(format!(
                        "Blocked by readonly guardrail: 'find {arg}' is disallowed in readonly mode."
                    ));
                }
            }
            Ok(())
        }

        "journalctl" => {
            for arg in rest {
                let lower = arg.to_ascii_lowercase();
                if lower == "-f"
                    || lower == "--follow"
                    || lower.starts_with("--vacuum")
                    || lower == "--rotate"
                    || lower == "--flush"
                    || lower == "--relinquish-var"
                    || lower == "--sync"
                    || lower == "--update-catalog"
                {
                    return Err(format!(
                        "Blocked by readonly guardrail: 'journalctl {arg}' is disallowed in readonly mode."
                    ));
                }
            }
            Ok(())
        }

        "systemctl" => {
            let allowed_sub = [
                "status",
                "is-active",
                "is-enabled",
                "is-failed",
                "show",
                "cat",
                "list-units",
                "list-unit-files",
                "list-timers",
                "list-sockets",
                "list-dependencies",
            ];
            let sub = rest
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(|s| s.as_str())
                .unwrap_or("");
            if !allowed_sub.contains(&sub) {
                return Err(format!(
                    "Blocked by readonly guardrail: 'systemctl {sub}' is not in the readonly allowlist (allowed: status, is-active, show, cat, list-*). Use mode='ops' only after explicit user approval."
                ));
            }
            Ok(())
        }

        "supervisorctl" => {
            let allowed_sub = ["status", "pid", "tail", "avail", "version"];
            let sub = rest
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(|s| s.as_str())
                .unwrap_or("");
            if !allowed_sub.contains(&sub) {
                return Err(format!(
                    "Blocked by readonly guardrail: 'supervisorctl {sub}' is not in the readonly allowlist (allowed: status, pid, tail, avail, version). Use mode='ops' only after explicit user approval."
                ));
            }
            if sub == "tail" && rest.iter().any(|a| a == "-f") {
                return Err(
                    "Blocked by readonly guardrail: 'supervisorctl tail -f' streaming follow is disallowed."
                        .to_string(),
                );
            }
            Ok(())
        }

        "service" => {
            if rest.iter().any(|a| a == "--status-all")
                || (rest.len() == 2 && rest[1] == "status")
            {
                Ok(())
            } else {
                Err(
                    "Blocked by readonly guardrail: only 'service <name> status' or 'service --status-all' is allowed in readonly mode."
                        .to_string(),
                )
            }
        }

        "timedatectl" => {
            if rest.is_empty() || (rest.len() == 1 && rest[0] == "status") {
                Ok(())
            } else {
                Err(
                    "Blocked by readonly guardrail: only 'timedatectl' or 'timedatectl status' is allowed in readonly mode."
                        .to_string(),
                )
            }
        }

        "mkdir" => {
            let dirs: Vec<&str> = rest
                .iter()
                .filter(|a| !a.starts_with('-'))
                .map(|s| s.as_str())
                .collect();
            if dirs.is_empty() || dirs.iter().any(|d| !is_safe_stage_path(d)) {
                return Err(
                    "Blocked by readonly guardrail: 'mkdir' is only permitted under /root/ops-stage-* or /tmp/ops-stage-* in readonly mode."
                        .to_string(),
                );
            }
            Ok(())
        }

        "tee" => {
            let targets: Vec<&str> = rest
                .iter()
                .filter(|a| !a.starts_with('-'))
                .map(|s| s.as_str())
                .collect();
            if targets.is_empty() || targets.iter().any(|t| !is_safe_stage_path(t)) {
                return Err(
                    "Blocked by readonly guardrail: 'tee' may only write to /dev/null or /root/ops-stage-* / /tmp/ops-stage-* in readonly mode."
                        .to_string(),
                );
            }
            Ok(())
        }

        "tar" => validate_readonly_tar(rest),

        other => Err(format!(
            "Blocked by readonly guardrail: command '{other}' is not in the readonly allowlist. Use mode='ops' only after explicit user approval."
        )),
    }
}

fn validate_readonly_tar(rest: &[String]) -> Result<(), String> {
    // Reject all dangerous/mutating/code-exec tar flags
    for arg in rest {
        let lower = arg.to_ascii_lowercase();
        if lower == "--extract"
            || lower == "--get"
            || lower == "--delete"
            || lower == "--append"
            || lower == "--update"
            || lower == "--remove-files"
            || lower.starts_with("--checkpoint-action")
            || lower.starts_with("--to-command")
            || lower.starts_with("--use-compress-program")
            || lower.starts_with("--rsh-command")
            || lower == "-i"
            || lower == "-x"
            || lower == "-r"
            || lower == "-u"
            || (arg.starts_with('-')
                && !arg.starts_with("--")
                && (arg.contains('x')
                    || arg.contains('I')
                    || arg.contains('r')
                    || arg.contains('u')))
        {
            return Err(format!(
                "Blocked by readonly guardrail: 'tar {arg}' is disallowed in readonly mode."
            ));
        }
    }

    // Must be either listing (`-t`/`--list`) or creating (`-c`/`--create`) into a stage dir
    let is_list = rest.iter().any(|a| {
        a == "--list" || (a.starts_with('-') && !a.starts_with("--") && a.contains('t'))
    });
    let is_create = rest.iter().any(|a| {
        a == "--create" || (a.starts_with('-') && !a.starts_with("--") && a.contains('c'))
    });
    if !is_list && !is_create {
        return Err(
            "Blocked by readonly guardrail: 'tar' must use -c/--create (into stage dir) or -t/--list in readonly mode."
                .to_string(),
        );
    }

    if is_create {
        let mut archive_path: Option<&str> = None;
        for (i, arg) in rest.iter().enumerate() {
            if let Some(p) = arg.strip_prefix("--file=") {
                archive_path = Some(p);
                break;
            }
            if arg == "--file" || arg == "-f" {
                archive_path = rest.get(i + 1).map(|s| s.as_str());
                break;
            }
            if arg.starts_with('-') && !arg.starts_with("--") {
                if let Some(f_pos) = arg.find('f') {
                    let after_f = &arg[f_pos + 1..];
                    if !after_f.is_empty() {
                        archive_path = Some(after_f);
                    } else {
                        archive_path = rest.get(i + 1).map(|s| s.as_str());
                    }
                    break;
                }
            }
        }
        match archive_path {
            Some("-") => {}
            Some(path) if is_safe_stage_path(path) => {}
            Some(path) => {
                return Err(format!(
                    "Blocked by readonly guardrail: 'tar' archive output '{path}' must be under /root/ops-stage-* or /tmp/ops-stage-* in readonly mode."
                ));
            }
            None => {
                return Err(
                    "Blocked by readonly guardrail: 'tar -c' must specify an explicit archive path under /root/ops-stage-* or /tmp/ops-stage-*."
                        .to_string(),
                );
            }
        }
    }
    Ok(())
}

pub fn validate_readonly_command(command: &str) -> Result<(), String> {
    if command.trim().is_empty() {
        return Err("command must not be empty".to_string());
    }
    if command.contains('\0') {
        return Err("command must not contain NUL bytes".to_string());
    }
    let segments = split_allowlisted_segments(command)?;
    if segments.is_empty() {
        return Err("command must not be empty".to_string());
    }
    for seg in &segments {
        validate_allowlisted_segment(seg)?;
    }
    Ok(())
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn parse_sha256sum_output(stdout: &str) -> Option<String> {
    let first = stdout.split_whitespace().next()?.trim();
    let trimmed = first.strip_prefix('\\').unwrap_or(first);
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn make_remote_part_path(remote_path: &str) -> String {
    let nonce = PART_NONCE.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let suffix = format!("{:x}{:x}", ts & 0xFFFF_FFFF_FFFF, nonce);
    match remote_path.rsplit_once('/') {
        Some(("", name)) => format!("/.{name}.part.{suffix}"),
        Some((dir, name)) => format!("{dir}/.{name}.part.{suffix}"),
        None => format!(".{remote_path}.part.{suffix}"),
    }
}

fn make_local_part_path(local_path: &Path) -> PathBuf {
    let nonce = PART_NONCE.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let file_name = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download");
    let part_name = format!(".{file_name}.part.{:x}{:x}", ts & 0xFFFF_FFFF_FFFF, nonce);
    local_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(part_name)
}

// ============================================================================
// 4. RustDesk Port-Forward Tunnel Pool (P0-1 Deadlock-Free + P1-7 Race-Free)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TunnelKey {
    peer_id: String,
    remote_host: String,
    remote_port: u16,
}

#[derive(Debug, Clone)]
struct TunnelPoolEntry {
    session_id: SessionID,
    local_port: u16,
    generation: u64,
    active_refs: usize,
    last_used: Instant,
    tainted: bool,
}

struct TunnelGuard {
    key: TunnelKey,
    local_port: u16,
    generation: u64,
    tainted: bool,
}

impl TunnelGuard {
    fn mark_tainted(&mut self) {
        self.tainted = true;
    }
}

fn sweep_idle_tunnels_once() {
    let mut to_remove: Vec<(SessionID, u16)> = Vec::new();
    if let Some(pool) = TUNNEL_POOL.get() {
        let mut pool = lock_or_recover(pool);
        let now = Instant::now();
        let expired_keys: Vec<TunnelKey> = pool
            .iter()
            .filter(|(_, entry)| {
                entry.active_refs == 0
                    && (entry.tainted || now.duration_since(entry.last_used) >= TUNNEL_IDLE_TTL)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired_keys {
            if let Some(entry) = pool.remove(&k) {
                to_remove.push((entry.session_id, entry.local_port));
            }
        }
    }
    // P0-1: Always call outside TUNNEL_POOL lock!
    for (session_id, local_port) in to_remove {
        agent_bridge::remove_port_forward_for_tunnel(session_id, local_port);
    }
}

fn ensure_tunnel_sweeper_started() {
    TUNNEL_SWEEPER_START.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("rustdesk-mcp-tunnel-sweeper".to_string())
            .spawn(|| loop {
                std::thread::sleep(TUNNEL_SWEEP_INTERVAL);
                sweep_idle_tunnels_once();
            });
    });
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        let mut to_remove: Vec<(SessionID, u16)> = Vec::new();
        if let Some(pool) = TUNNEL_POOL.get() {
            let mut pool = lock_or_recover(pool);
            if let Some(entry) = pool.get_mut(&self.key) {
                // P1-7: Only touch the exact (local_port, generation) we leased
                if entry.local_port == self.local_port && entry.generation == self.generation {
                    entry.active_refs = entry.active_refs.saturating_sub(1);
                    entry.last_used = Instant::now();
                    if self.tainted {
                        entry.tainted = true;
                    }
                    if entry.tainted && entry.active_refs == 0 {
                        to_remove.push((entry.session_id, entry.local_port));
                        pool.remove(&self.key);
                    }
                }
            }
        }
        // P0-1: Call into agent_bridge strictly AFTER releasing TUNNEL_POOL lock
        for (session_id, local_port) in to_remove {
            agent_bridge::remove_port_forward_for_tunnel(session_id, local_port);
        }
    }
}

/// P1-7: Session-scoped purge — only remove entries belonging to the closed session_id.
pub fn purge_session_tunnels(session_id: SessionID) {
    if let Some(pool) = TUNNEL_POOL.get() {
        lock_or_recover(pool).retain(|_, entry| entry.session_id != session_id);
    }
}

pub fn purge_peer_tunnels(peer_id: &str) {
    if let Some(pool) = TUNNEL_POOL.get() {
        lock_or_recover(pool).retain(|k, _| k.peer_id != peer_id);
    }
}

fn pick_ephemeral_local_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|err| format!("failed to allocate ephemeral local loopback port: {err}"))?;
    let port = listener
        .local_addr()
        .map_err(|err| format!("failed to query ephemeral loopback port: {err}"))?
        .port();
    drop(listener);
    Ok(port)
}

fn acquire_tunnel(
    peer_id: &str,
    remote_host: &str,
    remote_port: u16,
) -> Result<TunnelGuard, String> {
    ensure_tunnel_sweeper_started();
    let key = TunnelKey {
        peer_id: peer_id.to_string(),
        remote_host: remote_host.to_string(),
        remote_port,
    };

    // P1-7: Single-flight creation lock prevents concurrent first-use races & listener leaks.
    let create_lock = TUNNEL_CREATE_LOCK.get_or_init(|| Mutex::new(()));
    let _create_guard = lock_or_recover(create_lock);

    // 1. Inspect existing entry under TUNNEL_POOL, then DROP lock before calling agent_bridge (P0-1)
    let candidate = {
        let pool = TUNNEL_POOL.get_or_init(|| Mutex::new(HashMap::new()));
        lock_or_recover(pool).get(&key).cloned()
    };

    if let Some(entry) = candidate {
        let healthy = !entry.tainted
            && agent_bridge::is_port_forward_listening_for_tunnel(
                peer_id,
                entry.session_id,
                entry.local_port as i32,
            );
        if healthy {
            let pool = TUNNEL_POOL.get_or_init(|| Mutex::new(HashMap::new()));
            let mut pool = lock_or_recover(pool);
            if let Some(cur) = pool.get_mut(&key) {
                if cur.local_port == entry.local_port
                    && cur.generation == entry.generation
                    && !cur.tainted
                {
                    cur.active_refs += 1;
                    cur.last_used = Instant::now();
                    return Ok(TunnelGuard {
                        key,
                        local_port: cur.local_port,
                        generation: cur.generation,
                        tainted: false,
                    });
                }
            }
        } else {
            // Stale or tainted: detach under lock, then clean up OUTSIDE lock (P0-1)
            let removed = {
                let pool = TUNNEL_POOL.get_or_init(|| Mutex::new(HashMap::new()));
                let mut pool = lock_or_recover(pool);
                let should_remove = pool
                    .get(&key)
                    .map(|cur| {
                        cur.local_port == entry.local_port
                            && cur.generation == entry.generation
                            && cur.active_refs == 0
                    })
                    .unwrap_or(false);
                if should_remove {
                    pool.remove(&key)
                } else {
                    if let Some(cur) = pool.get_mut(&key) {
                        if cur.local_port == entry.local_port && cur.generation == entry.generation {
                            cur.tainted = true;
                        }
                    }
                    None
                }
            };
            if let Some(stale) = removed {
                agent_bridge::remove_port_forward_for_tunnel(stale.session_id, stale.local_port);
            }
        }
    }

    // 2. Ensure headless port-forward session and bind a fresh ephemeral loopback port
    let session_id = agent_bridge::ensure_headless_port_forward_session_for_tunnel(peer_id)?;
    let mut last_err = String::new();
    for _attempt in 0..3 {
        let local_port = pick_ephemeral_local_port()?;
        match agent_bridge::add_port_forward_for_tunnel(
            session_id,
            peer_id,
            local_port as i32,
            remote_host,
            remote_port as i32,
        ) {
            Ok(()) => {
                let generation = TUNNEL_GEN.fetch_add(1, Ordering::Relaxed);
                let pool = TUNNEL_POOL.get_or_init(|| Mutex::new(HashMap::new()));
                lock_or_recover(pool).insert(
                    key.clone(),
                    TunnelPoolEntry {
                        session_id,
                        local_port,
                        generation,
                        active_refs: 1,
                        last_used: Instant::now(),
                        tainted: false,
                    },
                );
                return Ok(TunnelGuard {
                    key,
                    local_port,
                    generation,
                    tainted: false,
                });
            }
            Err(err) => {
                last_err = err;
            }
        }
    }
    Err(format!(
        "failed to establish RustDesk TCP tunnel via peer '{peer_id}' to '{remote_host}:{remote_port}': {last_err}"
    ))
}

// ============================================================================
// 5. SshBackend Trait + Production LibSsh2Backend (P1-1, P1-2, P2-2, P2-3, P2-4, P2-5)
// ============================================================================

#[derive(Debug, Clone)]
pub struct RemoteStat {
    pub entry_type: String,
    pub size: u64,
    pub permissions: Option<u32>,
    pub mtime: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct RemoteDirEntry {
    pub name: String,
    pub path: String,
    pub stat: RemoteStat,
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub exit_signal: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub timed_out: bool,
}

pub trait SshBackend {
    fn host_key_fingerprint(&self) -> &str;
    fn list_dir(&mut self, remote_path: &str) -> Result<Vec<RemoteDirEntry>, String>;
    fn lstat(&mut self, remote_path: &str) -> Result<RemoteStat, String>;
    fn stat(&mut self, remote_path: &str) -> Result<RemoteStat, String>;
    fn download_stream(
        &mut self,
        remote_path: &str,
        writer: &mut dyn Write,
    ) -> Result<(u64, String), String>;
    fn upload_stream(
        &mut self,
        remote_path: &str,
        reader: &mut dyn Read,
    ) -> Result<(u64, String), String>;
    fn preserve_mode(&mut self, remote_path: &str, mode: u32) -> Result<(), String>;
    fn rename_atomic(&mut self, src: &str, dst: &str) -> Result<&'static str, String>;
    fn unlink(&mut self, remote_path: &str) -> Result<(), String>;
    fn exec_command(
        &mut self,
        command: &str,
        timeout_secs: u32,
        max_output_bytes: usize,
    ) -> Result<ExecOutput, String>;
}

struct LibSsh2Backend {
    session: ssh2::Session,
    host_key_fp: String,
}

fn file_stat_to_remote_stat(stat: &ssh2::FileStat) -> RemoteStat {
    RemoteStat {
        entry_type: classify_posix_mode(stat.perm).to_string(),
        size: stat.size.unwrap_or(0),
        permissions: stat.perm,
        mtime: stat.mtime,
        uid: stat.uid,
        gid: stat.gid,
    }
}

fn host_key_type_name(kind: ssh2::HostKeyType) -> &'static str {
    match kind {
        ssh2::HostKeyType::Rsa => "ssh-rsa",
        ssh2::HostKeyType::Dss => "ssh-dss",
        ssh2::HostKeyType::Ecdsa256 => "ecdsa-sha2-nistp256",
        ssh2::HostKeyType::Ecdsa384 => "ecdsa-sha2-nistp384",
        ssh2::HostKeyType::Ecdsa521 => "ecdsa-sha2-nistp521",
        ssh2::HostKeyType::Ed25519 => "ssh-ed25519",
        _ => "unknown",
    }
}

struct BlockingRestoreGuard<'a> {
    session: &'a ssh2::Session,
}

impl Drop for BlockingRestoreGuard<'_> {
    fn drop(&mut self) {
        self.session.set_blocking(true);
    }
}

impl LibSsh2Backend {
    fn connect(
        local_port: u16,
        target: &SshTargetConfig,
        known_hosts_path: &Path,
    ) -> Result<Self, String> {
        let timeout = Duration::from_secs(target.connect_timeout_secs.clamp(5, 120));
        let addr: SocketAddr = ([127, 0, 0, 1], local_port).into();
        let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|err| {
            format!("failed to connect to local RustDesk tunnel 127.0.0.1:{local_port}: {err}")
        })?;
        // P1-2: Do NOT set SO_RCVTIMEO/SO_SNDTIMEO on the socket after connect — on Windows
        // WSAETIMEDOUT maps to EIO in libssh2 and permanently kills the SSH session during
        // silent commands or large sha256sum runs. Rely on Session::set_timeout + wall-clock deadline.
        let _ = tcp.set_read_timeout(None);
        let _ = tcp.set_write_timeout(None);
        let _ = tcp.set_nodelay(true);

        let mut sess = ssh2::Session::new()
            .map_err(|err| format!("failed to allocate SSH session: {err}"))?;
        sess.set_tcp_stream(tcp);
        sess.set_timeout((timeout.as_millis() as u32).max(5_000));
        sess.handshake().map_err(|err| {
            let extra = agent_bridge::take_port_forward_conn_error_for_tunnel(
                &target.peer_id,
                local_port as i32,
            );
            match extra {
                Some(pf_err) => format!(
                    "SSH handshake failed via tunnel 127.0.0.1:{local_port} -> {}:{} (peer {}): {err} (RustDesk tunnel note: {pf_err})",
                    target.remote_host, target.remote_port, target.peer_id
                ),
                None => format!(
                    "SSH handshake failed via tunnel 127.0.0.1:{local_port} -> {}:{} (peer {}): {err}",
                    target.remote_host, target.remote_port, target.peer_id
                ),
            }
        })?;
        // Clear any stale conn error after successful handshake
        let _ = agent_bridge::take_port_forward_conn_error_for_tunnel(
            &target.peer_id,
            local_port as i32,
        );

        let (raw_key, key_type) = sess
            .host_key()
            .ok_or_else(|| "SSH server did not present a host key".to_string())?;
        let host_key_fp = verify_or_pin_host_key(
            target,
            raw_key,
            host_key_type_name(key_type),
            known_hosts_path,
        )?;

        // Authenticate: private key preferred, password fallback
        let mut auth_errors = Vec::new();
        if let Some(key_path) = target
            .private_key_path
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            let pass = target.passphrase.as_deref().filter(|s| !s.is_empty());
            match sess.userauth_pubkey_file(&target.username, None, Path::new(key_path), pass) {
                Ok(()) => {}
                Err(err) => auth_errors.push(format!("pubkey auth failed: {err}")),
            }
        }
        if !sess.authenticated() {
            if let Some(password) = target.password.as_deref().filter(|p| !p.is_empty()) {
                match sess.userauth_password(&target.username, password) {
                    Ok(()) => {}
                    Err(err) => auth_errors.push(format!("password auth failed: {err}")),
                }
            }
        }
        if !sess.authenticated() {
            let reason = if auth_errors.is_empty() {
                "no private_key_path or password configured for this target in ssh_targets.toml"
                    .to_string()
            } else {
                auth_errors.join("; ")
            };
            return Err(format!(
                "SSH authentication failed for {}@{}:{} (via peer {}): {reason}",
                target.username, target.remote_host, target.remote_port, target.peer_id
            ));
        }

        Ok(Self {
            session: sess,
            host_key_fp,
        })
    }
}

impl SshBackend for LibSsh2Backend {
    fn host_key_fingerprint(&self) -> &str {
        &self.host_key_fp
    }

    fn list_dir(&mut self, remote_path: &str) -> Result<Vec<RemoteDirEntry>, String> {
        let sftp = self
            .session
            .sftp()
            .map_err(|err| format!("failed to open SFTP subsystem: {err}"))?;
        let raw_entries = sftp
            .readdir(Path::new(remote_path))
            .map_err(|err| format!("SFTP readdir '{remote_path}' failed: {err}"))?;
        let mut entries = Vec::with_capacity(raw_entries.len().min(SFTP_LIST_MAX_ENTRIES));
        for (path_buf, stat) in raw_entries.into_iter().take(SFTP_LIST_MAX_ENTRIES) {
            let name = path_buf
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| path_buf.to_string_lossy().to_string());
            let full_path = path_buf.to_string_lossy().replace('\\', "/");
            entries.push(RemoteDirEntry {
                name,
                path: full_path,
                stat: file_stat_to_remote_stat(&stat),
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn lstat(&mut self, remote_path: &str) -> Result<RemoteStat, String> {
        let sftp = self
            .session
            .sftp()
            .map_err(|err| format!("failed to open SFTP subsystem: {err}"))?;
        let stat = sftp
            .lstat(Path::new(remote_path))
            .map_err(|err| format!("SFTP lstat '{remote_path}' failed: {err}"))?;
        Ok(file_stat_to_remote_stat(&stat))
    }

    fn stat(&mut self, remote_path: &str) -> Result<RemoteStat, String> {
        let sftp = self
            .session
            .sftp()
            .map_err(|err| format!("failed to open SFTP subsystem: {err}"))?;
        let stat = sftp
            .stat(Path::new(remote_path))
            .map_err(|err| format!("SFTP stat '{remote_path}' failed: {err}"))?;
        Ok(file_stat_to_remote_stat(&stat))
    }

    fn download_stream(
        &mut self,
        remote_path: &str,
        writer: &mut dyn Write,
    ) -> Result<(u64, String), String> {
        let sftp = self
            .session
            .sftp()
            .map_err(|err| format!("failed to open SFTP subsystem: {err}"))?;
        let mut remote_file = sftp
            .open(Path::new(remote_path))
            .map_err(|err| format!("SFTP open '{remote_path}' failed: {err}"))?;
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        loop {
            let n = remote_file
                .read(&mut buf)
                .map_err(|err| format!("SFTP read '{remote_path}' failed: {err}"))?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n]).map_err(|err| {
                format!("local write failed while downloading '{remote_path}': {err}")
            })?;
            hasher.update(&buf[..n]);
            total = total.saturating_add(n as u64);
        }
        writer
            .flush()
            .map_err(|err| format!("local flush failed while downloading '{remote_path}': {err}"))?;
        Ok((total, hex::encode(hasher.finalize())))
    }

    fn upload_stream(
        &mut self,
        remote_path: &str,
        reader: &mut dyn Read,
    ) -> Result<(u64, String), String> {
        let sftp = self
            .session
            .sftp()
            .map_err(|err| format!("failed to open SFTP subsystem: {err}"))?;
        // P3: Create temp .part file with O_EXCL and restrictive 0o600 permissions
        let mut remote_file = sftp
            .open_mode(
                Path::new(remote_path),
                ssh2::OpenFlags::WRITE | ssh2::OpenFlags::CREATE | ssh2::OpenFlags::EXCLUSIVE,
                0o600,
                ssh2::OpenType::File,
            )
            .map_err(|err| format!("SFTP exclusive create '{remote_path}' failed: {err}"))?;
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|err| format!("local read failed while uploading: {err}"))?;
            if n == 0 {
                break;
            }
            remote_file
                .write_all(&buf[..n])
                .map_err(|err| format!("SFTP write to '{remote_path}' failed: {err}"))?;
            hasher.update(&buf[..n]);
            total = total.saturating_add(n as u64);
        }
        remote_file
            .flush()
            .map_err(|err| format!("SFTP flush to '{remote_path}' failed: {err}"))?;
        Ok((total, hex::encode(hasher.finalize())))
    }

    fn preserve_mode(&mut self, remote_path: &str, mode: u32) -> Result<(), String> {
        let sftp = self
            .session
            .sftp()
            .map_err(|err| format!("failed to open SFTP subsystem: {err}"))?;
        let stat = ssh2::FileStat {
            size: None,
            uid: None,
            gid: None,
            perm: Some(mode & 0o7777),
            atime: None,
            mtime: None,
        };
        sftp.setstat(Path::new(remote_path), stat)
            .map_err(|err| format!("SFTP setstat mode on '{remote_path}' failed: {err}"))
    }

    fn rename_atomic(&mut self, src: &str, dst: &str) -> Result<&'static str, String> {
        let sftp = self
            .session
            .sftp()
            .map_err(|err| format!("failed to open SFTP subsystem: {err}"))?;
        let flags = Some(ssh2::RenameFlags::OVERWRITE | ssh2::RenameFlags::ATOMIC);
        if sftp.rename(Path::new(src), Path::new(dst), flags).is_ok() {
            return Ok("sftp_atomic_rename");
        }
        // P2-3: Fallback for OpenSSH SFTP v3 (`mv -fT` refuses moving into a directory).
        let mv_cmd = format!(
            "mv -fT -- {} {}",
            shell_single_quote(src),
            shell_single_quote(dst)
        );
        let out = self.exec_command(&mv_cmd, 15, 4096)?;
        if out.exit_code == 0 && out.exit_signal.is_none() && !out.timed_out {
            Ok("posix_mv_atomic")
        } else {
            Err(format!(
                "atomic rename '{}' -> '{}' failed (exit {}): {}",
                src,
                dst,
                out.exit_code,
                out.stderr.trim()
            ))
        }
    }

    fn unlink(&mut self, remote_path: &str) -> Result<(), String> {
        let sftp = self
            .session
            .sftp()
            .map_err(|err| format!("failed to open SFTP subsystem: {err}"))?;
        sftp.unlink(Path::new(remote_path))
            .map_err(|err| format!("SFTP unlink '{remote_path}' failed: {err}"))
    }

    /// P1-1 + P2-4 + P2-5: Non-blocking interleaved stdout/stderr drain with strict wall-clock
    /// deadline, immediate `send_eof()`, output cap, and `exit_signal()` inspection.
    fn exec_command(
        &mut self,
        command: &str,
        timeout_secs: u32,
        max_output_bytes: usize,
    ) -> Result<ExecOutput, String> {
        let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1) as u64);
        let timeout_ms = timeout_secs.saturating_mul(1000).max(1_000);
        self.session.set_timeout(timeout_ms);

        let mut channel = self
            .session
            .channel_session()
            .map_err(|err| format!("failed to open SSH exec channel: {err}"))?;
        channel
            .exec(command)
            .map_err(|err| format!("failed to execute SSH command: {err}"))?;
        // P1-1: Immediately close remote stdin so commands reading stdin do not hang.
        let _ = channel.send_eof();

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let mut truncated = false;
        let mut timed_out = false;
        let mut discarded_bytes: usize = 0;
        let max_discard = max_output_bytes.saturating_mul(4).max(1024 * 1024);
        let mut chunk = [0u8; 8192];

        self.session.set_blocking(false);
        let _restore = BlockingRestoreGuard {
            session: &self.session,
        };

        let mut stdout_eof = false;
        let mut stderr_eof = false;

        loop {
            if Instant::now() >= deadline {
                timed_out = true;
                let _ = channel.close();
                break;
            }
            if discarded_bytes >= max_discard {
                truncated = true;
                let _ = channel.close();
                break;
            }

            let mut progressed = false;

            if !stdout_eof {
                match channel.read(&mut chunk) {
                    Ok(0) => {
                        stdout_eof = true;
                    }
                    Ok(n) => {
                        progressed = true;
                        if stdout_buf.len() < max_output_bytes {
                            let take = (max_output_bytes - stdout_buf.len()).min(n);
                            stdout_buf.extend_from_slice(&chunk[..take]);
                            if take < n {
                                truncated = true;
                                discarded_bytes = discarded_bytes.saturating_add(n - take);
                            }
                        } else {
                            truncated = true;
                            discarded_bytes = discarded_bytes.saturating_add(n);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                        progressed = true;
                    }
                    Err(err) => {
                        return Err(format!("error reading SSH stdout: {err}"));
                    }
                }
            }

            if !stderr_eof {
                let mut stderr_stream = channel.stderr();
                match stderr_stream.read(&mut chunk) {
                    Ok(0) => {
                        stderr_eof = true;
                    }
                    Ok(n) => {
                        progressed = true;
                        if stderr_buf.len() < max_output_bytes {
                            let take = (max_output_bytes - stderr_buf.len()).min(n);
                            stderr_buf.extend_from_slice(&chunk[..take]);
                            if take < n {
                                truncated = true;
                                discarded_bytes = discarded_bytes.saturating_add(n - take);
                            }
                        } else {
                            truncated = true;
                            discarded_bytes = discarded_bytes.saturating_add(n);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                        progressed = true;
                    }
                    Err(err) => {
                        return Err(format!("error reading SSH stderr: {err}"));
                    }
                }
            }

            if (stdout_eof && stderr_eof) || channel.eof() {
                break;
            }
            if !progressed {
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        drop(_restore);
        self.session.set_timeout(5_000);
        let _ = channel.wait_close();

        // P2-5: Detect signal-killed processes so they never falsely report exitCode 0
        let exit_signal = channel
            .exit_signal()
            .ok()
            .and_then(|sig| sig.exit_signal);
        let exit_code = if timed_out || exit_signal.is_some() {
            -1
        } else {
            channel.exit_status().unwrap_or(-1)
        };

        Ok(ExecOutput {
            exit_code,
            exit_signal,
            stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
            truncated,
            timed_out,
        })
    }
}

// ============================================================================
// 6. Core Business Operations (Backend-Agnostic for Full Integration Testing)
// ============================================================================

/// P1-3: Hash exact prefix `byte_limit` bytes when downloading actively growing log files,
/// or full file when `byte_limit` is None (uploads).
fn remote_sha256_via_exec(
    backend: &mut dyn SshBackend,
    remote_path: &str,
    byte_limit: Option<u64>,
) -> Option<String> {
    let quoted = shell_single_quote(remote_path);
    let cmd = match byte_limit {
        Some(n) => format!("head -c {n} -- {quoted} | sha256sum"),
        None => format!("sha256sum < {quoted}"),
    };
    let out = backend.exec_command(&cmd, 120, 4096).ok()?;
    if out.exit_code != 0 || out.timed_out || out.exit_signal.is_some() {
        return None;
    }
    parse_sha256sum_output(&out.stdout)
}

fn execute_sftp_list(
    backend: &mut dyn SshBackend,
    target: &SshTargetConfig,
    remote_path: &str,
    include_hidden: bool,
    tunnel_local_port: u16,
) -> Result<Value, String> {
    let entries = backend.list_dir(remote_path)?;
    let mapped: Vec<Value> = entries
        .into_iter()
        .filter(|e| include_hidden || !e.name.starts_with('.'))
        .map(|e| {
            json!({
                "name": e.name,
                "path": e.path,
                "type": e.stat.entry_type,
                "size": e.stat.size,
                "permissions": e.stat.permissions.map(|p| format!("{:06o}", p)),
                "mtime": e.stat.mtime,
                "uid": e.stat.uid,
                "gid": e.stat.gid
            })
        })
        .collect();
    Ok(json!({
        "success": true,
        "target": target.effective_alias(),
        "peerId": target.peer_id,
        "remoteHost": target.remote_host,
        "remotePort": target.remote_port,
        "path": remote_path,
        "count": mapped.len(),
        "entries": mapped,
        "hostKeySha256": backend.host_key_fingerprint(),
        "tunnelLocalPort": tunnel_local_port
    }))
}

fn execute_sftp_download(
    backend: &mut dyn SshBackend,
    target: &SshTargetConfig,
    remote_path: &str,
    local_path: &str,
    tunnel_local_port: u16,
) -> Result<Value, String> {
    let started = Instant::now();
    // 1. Protocol-level lstat before opening (prevents hanging on FIFOs like /tmp/clr-debug-pipe-*)
    let lstat = backend.lstat(remote_path)?;
    if is_special_non_regular_type(&lstat.entry_type) {
        return Err(format!(
            "Refusing to download special file '{remote_path}' (type: '{}', e.g. named pipe/socket/device) to prevent blocking or hanging.",
            lstat.entry_type
        ));
    }
    if lstat.entry_type == "dir" {
        return Err(format!(
            "Remote path '{remote_path}' is a directory. Use peer_sftp_list to inspect it or archive to /root/ops-stage-* before downloading."
        ));
    }
    if lstat.entry_type == "symlink" {
        let target_stat = backend.stat(remote_path)?;
        if is_special_non_regular_type(&target_stat.entry_type) {
            return Err(format!(
                "Refusing to download symlink '{remote_path}' pointing to special file (type: '{}').",
                target_stat.entry_type
            ));
        }
        if target_stat.entry_type == "dir" {
            return Err(format!(
                "Refusing to download symlink '{remote_path}' pointing to a directory."
            ));
        }
    }

    let local = Path::new(local_path);
    if let Some(parent) = local.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "failed to create local parent directory '{}': {err}",
                    parent.display()
                )
            })?;
        }
    }

    let local_part = make_local_part_path(local);
    let download_res = (|| -> Result<(u64, String), String> {
        let mut out_file = File::create(&local_part).map_err(|err| {
            format!(
                "failed to create local temp file '{}': {err}",
                local_part.display()
            )
        })?;
        backend.download_stream(remote_path, &mut out_file)
    })();

    let (bytes_written, local_sha256) = match download_res {
        Ok(res) => res,
        Err(err) => {
            let _ = fs::remove_file(&local_part);
            return Err(err);
        }
    };

    // P1-3: Hash exact `bytes_written` prefix so actively growing log files verify cleanly.
    let remote_sha256 = remote_sha256_via_exec(backend, remote_path, Some(bytes_written));
    let sha256_verified = match &remote_sha256 {
        Some(remote_hash) => {
            if remote_hash.eq_ignore_ascii_case(&local_sha256) {
                true
            } else {
                let _ = fs::remove_file(&local_part);
                return Err(format!(
                    "SHA-256 mismatch after downloading '{remote_path}' (first {bytes_written} bytes): local='{local_sha256}', remote='{remote_hash}'. Temp file removed."
                ));
            }
        }
        None => false,
    };

    // P2-6: Direct atomic rename (do NOT delete destination before rename)
    if let Err(err) = fs::rename(&local_part, local) {
        let _ = fs::remove_file(&local_part);
        return Err(format!(
            "failed to finalize local download '{}': {err}",
            local.display()
        ));
    }

    Ok(json!({
        "success": true,
        "target": target.effective_alias(),
        "peerId": target.peer_id,
        "remoteHost": target.remote_host,
        "remotePort": target.remote_port,
        "remotePath": remote_path,
        "localPath": local_path,
        "bytes": bytes_written,
        "remoteSizeAtStart": lstat.size,
        "localSha256": local_sha256,
        "remoteSha256": remote_sha256,
        "sha256Verified": sha256_verified,
        "jumpHostDiskWrites": 0,
        "hostKeySha256": backend.host_key_fingerprint(),
        "tunnelLocalPort": tunnel_local_port,
        "durationMs": started.elapsed().as_millis() as u64
    }))
}

fn execute_sftp_upload(
    backend: &mut dyn SshBackend,
    target: &SshTargetConfig,
    local_path: &str,
    remote_path: &str,
    allow_config_overwrite: bool,
    tunnel_local_port: u16,
) -> Result<Value, String> {
    let started = Instant::now();

    // 1. Hospital config overwrite guardrail (checked BEFORE any remote write)
    if !allow_config_overwrite {
        if let Some(rule) = is_protected_config_path(remote_path) {
            return Err(format!(
                "Blocked by hospital config overwrite guardrail: '{remote_path}' matches protected config pattern '{rule}'. Pass allowConfigOverwrite=true only after explicit user confirmation."
            ));
        }
    }

    // 2. P2-1 + P2-2 + P2-3: Inspect destination before uploading.
    // Refuse directories & symlinks, and capture existing mode to preserve permissions.
    let existing_mode = match backend.lstat(remote_path) {
        Ok(existing) => {
            if existing.entry_type == "dir" {
                return Err(format!(
                    "Refusing to upload onto remote directory '{remote_path}'. Specify the full target file path."
                ));
            }
            if existing.entry_type == "symlink" {
                return Err(format!(
                    "Refusing to upload onto remote symlink '{remote_path}' (atomic rename would replace the symlink itself). Specify the real target path."
                ));
            }
            if is_special_non_regular_type(&existing.entry_type) {
                return Err(format!(
                    "Refusing to upload onto special file '{remote_path}' (type: '{}').",
                    existing.entry_type
                ));
            }
            existing.permissions
        }
        Err(_) => None,
    };

    let local = Path::new(local_path);
    let meta = fs::metadata(local)
        .map_err(|err| format!("cannot access local file '{local_path}': {err}"))?;
    if !meta.is_file() {
        return Err(format!("localPath '{local_path}' is not a regular file"));
    }
    let expected_bytes = meta.len();

    let remote_part = make_remote_part_path(remote_path);
    let upload_res = (|| -> Result<(u64, String), String> {
        let mut local_file = File::open(local)
            .map_err(|err| format!("failed to open local file '{local_path}': {err}"))?;
        backend.upload_stream(&remote_part, &mut local_file)
    })();

    let (bytes_sent, local_sha256) = match upload_res {
        Ok(res) => res,
        Err(err) => {
            let _ = backend.unlink(&remote_part);
            return Err(err);
        }
    };

    // 3. Verify remote .part byte count
    let part_stat = match backend.stat(&remote_part) {
        Ok(stat) => stat,
        Err(err) => {
            let _ = backend.unlink(&remote_part);
            return Err(format!(
                "failed to verify uploaded temp file '{remote_part}': {err}"
            ));
        }
    };
    if part_stat.size != expected_bytes || bytes_sent != expected_bytes {
        let _ = backend.unlink(&remote_part);
        return Err(format!(
            "byte count mismatch after uploading '{local_path}' to '{remote_part}': expected {expected_bytes}, sent {bytes_sent}, remote stat {}. Cleaned up temp file.",
            part_stat.size
        ));
    }

    // 4. Verify remote .part SHA-256 before atomic rename
    let remote_sha256 = remote_sha256_via_exec(backend, &remote_part, None);
    let sha256_verified = match &remote_sha256 {
        Some(remote_hash) => {
            if remote_hash.eq_ignore_ascii_case(&local_sha256) {
                true
            } else {
                let _ = backend.unlink(&remote_part);
                return Err(format!(
                    "SHA-256 mismatch on remote temp file '{remote_part}': local='{local_sha256}', remote='{remote_hash}'. Cleaned up temp file."
                ));
            }
        }
        None => false,
    };

    // 5. P2-2: Preserve existing file permissions (e.g. 0600 or +x) before atomic rename
    if let Some(mode) = existing_mode {
        let _ = backend.preserve_mode(&remote_part, mode);
    }

    // 6. Atomic rename into final remote path
    let rename_method = match backend.rename_atomic(&remote_part, remote_path) {
        Ok(method) => method,
        Err(err) => {
            let _ = backend.unlink(&remote_part);
            return Err(err);
        }
    };

    Ok(json!({
        "success": true,
        "target": target.effective_alias(),
        "peerId": target.peer_id,
        "remoteHost": target.remote_host,
        "remotePort": target.remote_port,
        "localPath": local_path,
        "remotePath": remote_path,
        "bytes": bytes_sent,
        "localSha256": local_sha256,
        "remoteSha256": remote_sha256,
        "sha256Verified": sha256_verified,
        "preservedMode": existing_mode.map(|m| format!("{:04o}", m & 0o7777)),
        "atomicRenameMethod": rename_method,
        "jumpHostDiskWrites": 0,
        "hostKeySha256": backend.host_key_fingerprint(),
        "tunnelLocalPort": tunnel_local_port,
        "durationMs": started.elapsed().as_millis() as u64
    }))
}

fn execute_ssh_exec(
    backend: &mut dyn SshBackend,
    target: &SshTargetConfig,
    command: &str,
    mode: &str,
    timeout_secs: u32,
    max_output_bytes: usize,
    tunnel_local_port: u16,
) -> Result<Value, String> {
    let mode_norm = mode.trim().to_ascii_lowercase();
    match mode_norm.as_str() {
        "" | "readonly" => {
            validate_readonly_command(command)?;
        }
        "ops" => {
            if command.trim().is_empty() {
                return Err("command must not be empty".to_string());
            }
            if command.contains('\0') {
                return Err("command must not contain NUL bytes".to_string());
            }
        }
        other => {
            return Err(format!(
                "unsupported mode '{other}', expected 'readonly' or 'ops'"
            ));
        }
    }

    let started = Instant::now();
    let out = backend.exec_command(command, timeout_secs, max_output_bytes)?;
    let ok = !out.timed_out && out.exit_signal.is_none() && out.exit_code == 0;
    Ok(json!({
        "success": ok,
        "target": target.effective_alias(),
        "peerId": target.peer_id,
        "remoteHost": target.remote_host,
        "remotePort": target.remote_port,
        "mode": if mode_norm.is_empty() { "readonly" } else { mode_norm.as_str() },
        "exitCode": out.exit_code,
        "exitSignal": out.exit_signal,
        "timedOut": out.timed_out,
        "stdout": out.stdout,
        "stderr": out.stderr,
        "truncated": out.truncated,
        "durationMs": started.elapsed().as_millis() as u64,
        "hostKeySha256": backend.host_key_fingerprint(),
        "tunnelLocalPort": tunnel_local_port
    }))
}

// ============================================================================
// 7. Public MCP Tool Entrypoints (Called by agent_bridge.rs)
// ============================================================================

fn with_tunneled_ssh<F>(
    alias: Option<&str>,
    peer_id: Option<&str>,
    remote_host: Option<&str>,
    remote_port: Option<u16>,
    op: F,
) -> Result<Value, String>
where
    F: FnOnce(&mut LibSsh2Backend, &SshTargetConfig, u16) -> Result<Value, String>,
{
    let config_path = ssh_targets_config_path();
    let targets = load_ssh_targets_from(&config_path)?;
    let target = resolve_target_from_list(
        &targets,
        alias,
        peer_id,
        remote_host,
        remote_port,
        &config_path,
    )?;
    let known_hosts = ssh_known_hosts_path(&config_path);

    let mut tunnel = acquire_tunnel(&target.peer_id, &target.remote_host, target.remote_port)?;
    let local_port = tunnel.local_port;
    let mut backend = match LibSsh2Backend::connect(local_port, &target, &known_hosts) {
        Ok(b) => b,
        Err(err) => {
            log::warn!(
                "SSH connect over tunnel 127.0.0.1:{local_port} failed, evicting tunnel: {err}"
            );
            tunnel.mark_tainted();
            return Err(err);
        }
    };
    op(&mut backend, &target, local_port)
}

pub fn mcp_list_ssh_targets() -> Result<Value, String> {
    let config_path = ssh_targets_config_path();
    let targets = load_ssh_targets_from(&config_path)?;
    let items: Vec<Value> = targets.iter().map(SshTargetConfig::to_safe_json).collect();
    Ok(json!({
        "success": true,
        "configPath": config_path.display().to_string(),
        "configExists": config_path.exists(),
        "count": items.len(),
        "targets": items
    }))
}

pub fn mcp_peer_sftp_list(
    alias: Option<&str>,
    peer_id: Option<&str>,
    remote_host: Option<&str>,
    remote_port: Option<u16>,
    remote_path: &str,
    include_hidden: bool,
) -> Result<Value, String> {
    if remote_path.trim().is_empty() {
        return Err("remotePath must not be empty".to_string());
    }
    with_tunneled_ssh(alias, peer_id, remote_host, remote_port, |backend, target, port| {
        execute_sftp_list(backend, target, remote_path, include_hidden, port)
    })
}

pub fn mcp_peer_sftp_download(
    alias: Option<&str>,
    peer_id: Option<&str>,
    remote_host: Option<&str>,
    remote_port: Option<u16>,
    remote_path: &str,
    local_path: &str,
) -> Result<Value, String> {
    if remote_path.trim().is_empty() || local_path.trim().is_empty() {
        return Err("remotePath and localPath must not be empty".to_string());
    }
    let config_path = ssh_targets_config_path();
    let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    validate_local_transfer_path(Path::new(local_path), config_dir)?;

    with_tunneled_ssh(alias, peer_id, remote_host, remote_port, |backend, target, port| {
        execute_sftp_download(backend, target, remote_path, local_path, port)
    })
}

pub fn mcp_peer_sftp_upload(
    alias: Option<&str>,
    peer_id: Option<&str>,
    remote_host: Option<&str>,
    remote_port: Option<u16>,
    local_path: &str,
    remote_path: &str,
    allow_config_overwrite: bool,
) -> Result<Value, String> {
    if local_path.trim().is_empty() || remote_path.trim().is_empty() {
        return Err("localPath and remotePath must not be empty".to_string());
    }
    // Check local path security & hospital config guardrails BEFORE acquiring any tunnel
    let config_path = ssh_targets_config_path();
    let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    validate_local_transfer_path(Path::new(local_path), config_dir)?;

    if !allow_config_overwrite {
        if let Some(rule) = is_protected_config_path(remote_path) {
            return Err(format!(
                "Blocked by hospital config overwrite guardrail: '{remote_path}' matches protected config pattern '{rule}'. Pass allowConfigOverwrite=true only after explicit user confirmation."
            ));
        }
    }
    with_tunneled_ssh(alias, peer_id, remote_host, remote_port, |backend, target, port| {
        execute_sftp_upload(
            backend,
            target,
            local_path,
            remote_path,
            allow_config_overwrite,
            port,
        )
    })
}

pub fn mcp_peer_ssh_exec(
    alias: Option<&str>,
    peer_id: Option<&str>,
    remote_host: Option<&str>,
    remote_port: Option<u16>,
    command: &str,
    mode: &str,
    timeout_seconds: Option<u32>,
    max_output_bytes: Option<usize>,
) -> Result<Value, String> {
    let mode_norm = mode.trim().to_ascii_lowercase();
    if mode_norm.is_empty() || mode_norm == "readonly" {
        validate_readonly_command(command)?;
    } else if mode_norm != "ops" {
        return Err(format!(
            "unsupported mode '{mode}', expected 'readonly' or 'ops'"
        ));
    }
    let timeout_secs = timeout_seconds
        .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS)
        .clamp(1, MAX_EXEC_TIMEOUT_SECS);
    let max_bytes = max_output_bytes
        .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES)
        .clamp(1024, MAX_OUTPUT_BYTES_LIMIT);
    with_tunneled_ssh(alias, peer_id, remote_host, remote_port, |backend, target, port| {
        execute_ssh_exec(backend, target, command, mode, timeout_secs, max_bytes, port)
    })
}

// ============================================================================
// 8. Unit & Loopback Integration Tests (Covering All P0/P1/P2 Review Findings)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sample_target() -> SshTargetConfig {
        SshTargetConfig {
            alias: "wanzai-pay".to_string(),
            peer_id: "10654864".to_string(),
            remote_host: "192.168.1.39".to_string(),
            remote_port: 22,
            username: "root".to_string(),
            private_key_path: Some("C:\\Users\\test\\.ssh\\id_ed25519".to_string()),
            passphrase: Some("super-secret-passphrase".to_string()),
            password: Some("super-secret-password".to_string()),
            host_key_sha256: None,
            tofu: true,
            connect_timeout_secs: 20,
            note: "万载诚济医院内网支付服".to_string(),
        }
    }

    #[derive(Clone)]
    struct MockEntry {
        entry_type: String,
        content: Vec<u8>,
        perm: u32,
    }

    struct LoopbackMockBackend {
        host_fp: String,
        files: BTreeMap<String, MockEntry>,
        corrupt_sha256: bool,
        fail_upload_midstream: bool,
        grow_file_after_download: Option<(String, Vec<u8>)>,
        loopback_addr: SocketAddr,
    }

    impl LoopbackMockBackend {
        fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let _ = stream.peer_addr();
                }
            });
            let mut files = BTreeMap::new();
            files.insert(
                "/tmp/clr-debug-pipe-12345".to_string(),
                MockEntry {
                    entry_type: "fifo".to_string(),
                    content: Vec::new(),
                    perm: 0o010600,
                },
            );
            files.insert(
                "/run/docker.sock".to_string(),
                MockEntry {
                    entry_type: "socket".to_string(),
                    content: Vec::new(),
                    perm: 0o140660,
                },
            );
            files.insert(
                "/home/pay/api2".to_string(),
                MockEntry {
                    entry_type: "dir".to_string(),
                    content: Vec::new(),
                    perm: 0o040755,
                },
            );
            files.insert(
                "/home/pay/api2/current.link".to_string(),
                MockEntry {
                    entry_type: "symlink".to_string(),
                    content: Vec::new(),
                    perm: 0o120777,
                },
            );
            files.insert(
                "/home/pay/api2/logs/2026-12-18.log".to_string(),
                MockEntry {
                    entry_type: "file".to_string(),
                    content: b"2026-12-18 09:00:00 INFO PayPlatform ready\n".to_vec(),
                    perm: 0o100644,
                },
            );
            files.insert(
                "/home/pay/api2/run.sh".to_string(),
                MockEntry {
                    entry_type: "file".to_string(),
                    content: b"#!/bin/sh\necho old\n".to_vec(),
                    perm: 0o100755,
                },
            );
            Self {
                host_fp: compute_host_key_sha256(b"test-loopback-host-key"),
                files,
                corrupt_sha256: false,
                fail_upload_midstream: false,
                grow_file_after_download: None,
                loopback_addr: addr,
            }
        }

        fn verify_loopback_tcp(&self) -> Result<(), String> {
            TcpStream::connect_timeout(&self.loopback_addr, Duration::from_secs(2))
                .map(|_| ())
                .map_err(|e| format!("loopback tcp failed: {e}"))
        }
    }

    impl SshBackend for LoopbackMockBackend {
        fn host_key_fingerprint(&self) -> &str {
            &self.host_fp
        }

        fn list_dir(&mut self, remote_path: &str) -> Result<Vec<RemoteDirEntry>, String> {
            self.verify_loopback_tcp()?;
            let prefix = if remote_path.ends_with('/') {
                remote_path.to_string()
            } else {
                format!("{remote_path}/")
            };
            let mut out = Vec::new();
            for (path, entry) in &self.files {
                if let Some(rest) = path.strip_prefix(&prefix) {
                    if !rest.contains('/') {
                        out.push(RemoteDirEntry {
                            name: rest.to_string(),
                            path: path.clone(),
                            stat: RemoteStat {
                                entry_type: classify_posix_mode(Some(entry.perm)).to_string(),
                                size: entry.content.len() as u64,
                                permissions: Some(entry.perm),
                                mtime: Some(1_700_000_000),
                                uid: Some(0),
                                gid: Some(0),
                            },
                        });
                    }
                }
            }
            Ok(out)
        }

        fn lstat(&mut self, remote_path: &str) -> Result<RemoteStat, String> {
            self.verify_loopback_tcp()?;
            let entry = self
                .files
                .get(remote_path)
                .ok_or_else(|| format!("No such file: {remote_path}"))?;
            Ok(RemoteStat {
                entry_type: entry.entry_type.clone(),
                size: entry.content.len() as u64,
                permissions: Some(entry.perm),
                mtime: Some(1_700_000_000),
                uid: Some(0),
                gid: Some(0),
            })
        }

        fn stat(&mut self, remote_path: &str) -> Result<RemoteStat, String> {
            self.lstat(remote_path)
        }

        fn download_stream(
            &mut self,
            remote_path: &str,
            writer: &mut dyn Write,
        ) -> Result<(u64, String), String> {
            self.verify_loopback_tcp()?;
            let data = self
                .files
                .get(remote_path)
                .ok_or_else(|| format!("No such file: {remote_path}"))?
                .content
                .clone();
            writer
                .write_all(&data)
                .map_err(|e| format!("write error: {e}"))?;
            // Simulate actively growing log file right after stream read finishes
            if let Some((grow_path, extra)) = self.grow_file_after_download.take() {
                if let Some(entry) = self.files.get_mut(&grow_path) {
                    entry.content.extend_from_slice(&extra);
                }
            }
            let hash = hex::encode(Sha256::digest(&data));
            Ok((data.len() as u64, hash))
        }

        fn upload_stream(
            &mut self,
            remote_path: &str,
            reader: &mut dyn Read,
        ) -> Result<(u64, String), String> {
            self.verify_loopback_tcp()?;
            let mut data = Vec::new();
            reader
                .read_to_end(&mut data)
                .map_err(|e| format!("read error: {e}"))?;
            self.files.insert(
                remote_path.to_string(),
                MockEntry {
                    entry_type: "file".to_string(),
                    content: data.clone(),
                    perm: 0o100600,
                },
            );
            if self.fail_upload_midstream {
                return Err("simulated mid-stream tunnel disconnect".to_string());
            }
            let hash = hex::encode(Sha256::digest(&data));
            Ok((data.len() as u64, hash))
        }

        fn preserve_mode(&mut self, remote_path: &str, mode: u32) -> Result<(), String> {
            if let Some(entry) = self.files.get_mut(remote_path) {
                entry.perm = 0o100000 | (mode & 0o7777);
            }
            Ok(())
        }

        fn rename_atomic(&mut self, src: &str, dst: &str) -> Result<&'static str, String> {
            self.verify_loopback_tcp()?;
            let entry = self
                .files
                .remove(src)
                .ok_or_else(|| format!("source missing: {src}"))?;
            self.files.insert(dst.to_string(), entry);
            Ok("sftp_atomic_rename")
        }

        fn unlink(&mut self, remote_path: &str) -> Result<(), String> {
            self.files.remove(remote_path);
            Ok(())
        }

        fn exec_command(
            &mut self,
            command: &str,
            _timeout_secs: u32,
            _max_output_bytes: usize,
        ) -> Result<ExecOutput, String> {
            self.verify_loopback_tcp()?;
            if let Some(rest) = command.strip_prefix("head -c ") {
                // `head -c <N> -- '<path>' | sha256sum`
                let mut parts = rest.splitn(2, " -- ");
                let n: usize = parts.next().unwrap().trim().parse().unwrap();
                let path = parts
                    .next()
                    .unwrap()
                    .split(" | ")
                    .next()
                    .unwrap()
                    .trim()
                    .trim_matches('\'');
                if self.corrupt_sha256 {
                    return Ok(ExecOutput {
                        exit_code: 0,
                        exit_signal: None,
                        stdout: format!("{}  -\n", "0".repeat(64)),
                        stderr: String::new(),
                        truncated: false,
                        timed_out: false,
                    });
                }
                if let Some(entry) = self.files.get(path) {
                    let slice = &entry.content[..n.min(entry.content.len())];
                    let hash = hex::encode(Sha256::digest(slice));
                    return Ok(ExecOutput {
                        exit_code: 0,
                        exit_signal: None,
                        stdout: format!("{hash}  -\n"),
                        stderr: String::new(),
                        truncated: false,
                        timed_out: false,
                    });
                }
                return Ok(ExecOutput {
                    exit_code: 1,
                    exit_signal: None,
                    stdout: String::new(),
                    stderr: "not found".to_string(),
                    truncated: false,
                    timed_out: false,
                });
            }
            if let Some(rest) = command.strip_prefix("sha256sum < ") {
                let path = rest.trim().trim_matches('\'');
                if self.corrupt_sha256 {
                    return Ok(ExecOutput {
                        exit_code: 0,
                        exit_signal: None,
                        stdout: format!("{}  -\n", "0".repeat(64)),
                        stderr: String::new(),
                        truncated: false,
                        timed_out: false,
                    });
                }
                if let Some(entry) = self.files.get(path) {
                    let hash = hex::encode(Sha256::digest(&entry.content));
                    return Ok(ExecOutput {
                        exit_code: 0,
                        exit_signal: None,
                        stdout: format!("{hash}  -\n"),
                        stderr: String::new(),
                        truncated: false,
                        timed_out: false,
                    });
                }
                return Ok(ExecOutput {
                    exit_code: 1,
                    exit_signal: None,
                    stdout: String::new(),
                    stderr: "not found".to_string(),
                    truncated: false,
                    timed_out: false,
                });
            }
            Ok(ExecOutput {
                exit_code: 0,
                exit_signal: None,
                stdout: format!("executed: {command}\n"),
                stderr: String::new(),
                truncated: false,
                timed_out: false,
            })
        }
    }

    #[test]
    fn secrets_never_appear_in_debug_json_or_toml_parse_errors() {
        let target = sample_target();
        let debug_str = format!("{target:?}");
        assert!(!debug_str.contains("super-secret-password"));
        assert!(!debug_str.contains("super-secret-passphrase"));
        assert!(debug_str.contains("[REDACTED]"));

        let json_str = target.to_safe_json().to_string();
        assert!(!json_str.contains("super-secret-password"));
        assert!(!json_str.contains("super-secret-passphrase"));

        // P1-4: Corrupt TOML line with plaintext password must NEVER echo password
        let dir = std::env::temp_dir().join(format!(
            "rdmcp_toml_redact_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let bad_toml = dir.join("ssh_targets.toml");
        fs::write(
            &bad_toml,
            "[[targets]]\npeer_id = \"10654864\"\npassword = \"MyUltraSecret999\n",
        )
        .unwrap();
        let err = load_ssh_targets_from(&bad_toml).unwrap_err();
        assert!(
            !err.contains("MyUltraSecret999"),
            "TOML parse error leaked secret: {err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn protected_config_guardrail_covers_p2_1_bypass_cases() {
        for blocked in [
            "/home/pay/api2/appsettings.json",
            "/home/pay/api2/appsettings.Production.json",
            "/home/pay/api2/appsettings.json.",
            "/home/pay/api2/appsettings.json::$DATA",
            "/home/pay/api2/NLog.config",
            "/home/pay/api2/PayPlatform.dll.config",
            "/home/pay/api2/web.config",
            "/etc/supervisor/supervisord.conf",
            "/etc/hosts",
            "/etc/passwd",
            "/opt/app/.env",
            "/opt/app/prod.env",
            "/opt/app/bootstrap.yml",
            "/opt/app/application-prod.yml",
            "/opt/app/docker-compose.yaml",
            "/opt/app/logback.xml",
            "/opt/app/my.cnf",
            "/opt/app/app.ini",
            "/opt/app/pay.service",
            "/root/.ssh/authorized_keys",
        ] {
            assert!(
                is_protected_config_path(blocked).is_some(),
                "expected '{blocked}' to be protected"
            );
        }
        for allowed in [
            "/home/pay/api2/PayPlatform.dll",
            "/root/ops-stage-20261218/release.tgz",
            "/tmp/test.txt",
        ] {
            assert!(
                is_protected_config_path(allowed).is_none(),
                "expected '{allowed}' to be allowed"
            );
        }
    }

    #[test]
    fn readonly_allowlist_blocks_all_p0_2_bypass_payloads() {
        for bypass in [
            // All P0-2 adversarial bypasses from Opus review
            "systemctl reboot",
            "systemctl poweroff",
            "systemctl isolate rescue.target",
            "systemctl edit nginx",
            "nginx -s stop",
            "invoke-rc.d nginx stop",
            "cd /etc/init.d && ./nginx stop",
            "docker stop pay",
            "pm2 restart all",
            "fuser -k 80/tcp",
            "supervisorctl stop payapi2",
            "supervisorctl remove payapi2",
            "true & rm -rf /data",
            "echo x | bash",
            "bash script.sh",
            "sh -xc 'rm -rf /'",
            "sudo su -c 'rm -rf /'",
            "python3 -c 'import os; os.remove(\"/a\")'",
            "perl -e 'unlink(\"/a\")'",
            "awk 'BEGIN{system(\"rm -rf /\")}'",
            "find / -delete",
            "find / -exec rm {} \\;",
            "xargs rm",
            "busybox rm /a",
            "\\rm -rf /",
            "r\\m /a",
            "$'rm' /a",
            "X=rm; $X -rf /",
            "{ rm -rf /; }",
            "(rm -rf /)",
            "! rm /a",
            "nice -n 10 rm -rf /",
            "sudo -g root rm /a",
            "timeout -s KILL 5 rm /a",
            "echo>/etc/passwd",
            "ls 3>/etc/x",
            "ls 1<>/etc/x",
            "echo x >&/etc/passwd",
            "ls 2>/tmp/ops-stage-a>/etc/passwd",
            "ls $(echo ')' ; rm -rf /)",
            "tar -czf /root/ops-stage-1/l.tgz --remove-files /home/pay/api2/logs",
            "tar -czf /root/ops-stage-1/l.tgz --checkpoint-action=exec=sh /tmp",
            "tar -c /tmp -f/etc/x",
            "tar -c --file /etc/x /tmp",
            "cp -t /home/pay/api2 /tmp/ops-stage-1/appsettings.json",
            "cp -l /etc/shadow /root/ops-stage-x",
            "sort -o /etc/x /tmp/a",
            "tail -f /var/log/syslog",
            "journalctl -f",
            "journalctl --vacuum-size=1",
            "mysql -e 'DROP TABLE x'",
            "redis-cli FLUSHALL",
            "crontab /tmp/evil",
            "sed -i 's/a/b/' /etc/nginx/nginx.conf",
        ] {
            assert!(
                validate_readonly_command(bypass).is_err(),
                "expected P0-2 bypass to be blocked: {bypass}"
            );
        }

        for safe in [
            "ps aux | grep dotnet",
            "ss -tlnp",
            "systemctl status nginx",
            "supervisorctl status",
            "journalctl -u nginx -n 100 --no-pager",
            "mkdir -p /root/ops-stage-20261218 && tar -czf /root/ops-stage-20261218/logs.tgz /home/pay/api2/logs 2>/dev/null",
            "cat /etc/nginx/conf.d/peis.conf > /root/ops-stage-20261218/nginx.txt",
            "grep -i error /home/pay/api2/logs/2026-12-18.log | tail -n 50",
            "find /home/pay/api2/logs -maxdepth 2 -type f 2>&1",
        ] {
            assert!(
                validate_readonly_command(safe).is_ok(),
                "expected safe diagnostic command to pass: {safe}"
            );
        }
    }

    #[test]
    fn local_path_guardrail_blocks_config_dir_and_ssh_dir() {
        let dir = std::env::temp_dir().join(format!(
            "rdmcp_local_guard_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let cfg_dir = dir.join("config");
        let ok_dir = dir.join("work");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&ok_dir).unwrap();

        assert!(validate_local_transfer_path(&cfg_dir.join("ssh_targets.toml"), &cfg_dir).is_err());
        assert!(validate_local_transfer_path(&cfg_dir.join("ssh_known_hosts.toml"), &cfg_dir).is_err());
        assert!(validate_local_transfer_path(&ok_dir.join("report.tgz"), &cfg_dir).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn known_hosts_corrupt_file_is_fatal_never_silent_tofu() {
        let dir = std::env::temp_dir().join(format!(
            "rdmcp_kh_corrupt_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let kh = dir.join("ssh_known_hosts.toml");
        fs::write(&kh, "[hosts\nbroken = !!!").unwrap();

        let target = sample_target();
        let err = verify_or_pin_host_key(&target, b"attacker-key", "ssh-ed25519", &kh).unwrap_err();
        assert!(err.contains("corrupted"));
        // File must NOT have been wiped
        assert_eq!(fs::read_to_string(&kh).unwrap(), "[hosts\nbroken = !!!");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loopback_growing_log_download_and_mode_preserving_upload_work() {
        let mut backend = LoopbackMockBackend::new();
        let target = sample_target();
        let dir = std::env::temp_dir().join(format!(
            "rdmcp_grow_test_{}",
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        // P1-3: Actively growing log verifies cleanly using prefix hash
        backend.grow_file_after_download = Some((
            "/home/pay/api2/logs/2026-12-18.log".to_string(),
            b"2026-12-18 09:00:01 INFO New request arrived\n".to_vec(),
        ));
        let dl_path = dir.join("growing.log");
        let dl = execute_sftp_download(
            &mut backend,
            &target,
            "/home/pay/api2/logs/2026-12-18.log",
            dl_path.to_str().unwrap(),
            49999,
        )
        .unwrap();
        assert_eq!(dl["sha256Verified"], true);

        // P2-2: Uploading over 0755 script preserves 0755 mode
        let script_local = dir.join("run.sh");
        fs::write(&script_local, b"#!/bin/sh\necho new\n").unwrap();
        let up = execute_sftp_upload(
            &mut backend,
            &target,
            script_local.to_str().unwrap(),
            "/home/pay/api2/run.sh",
            false,
            49999,
        )
        .unwrap();
        assert_eq!(up["preservedMode"], "0755");
        assert_eq!(backend.files["/home/pay/api2/run.sh"].perm & 0o7777, 0o755);

        // P2-1/P2-3: Uploading onto a directory or symlink is refused
        assert!(execute_sftp_upload(
            &mut backend,
            &target,
            script_local.to_str().unwrap(),
            "/home/pay/api2",
            false,
            49999,
        )
        .is_err());
        assert!(execute_sftp_upload(
            &mut backend,
            &target,
            script_local.to_str().unwrap(),
            "/home/pay/api2/current.link",
            false,
            49999,
        )
        .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tunnel_pool_generation_and_session_purge_do_not_corrupt_refcounts() {
        let key = TunnelKey {
            peer_id: "test-peer-gen".to_string(),
            remote_host: "192.168.1.88".to_string(),
            remote_port: 22,
        };
        let sid1 = SessionID::new_v4();
        let sid2 = SessionID::new_v4();
        {
            let pool = TUNNEL_POOL.get_or_init(|| Mutex::new(HashMap::new()));
            lock_or_recover(pool).insert(
                key.clone(),
                TunnelPoolEntry {
                    session_id: sid2,
                    local_port: 55002,
                    generation: 2,
                    active_refs: 1,
                    last_used: Instant::now(),
                    tainted: false,
                },
            );
        }
        // Dropping an old guard with (55001, gen=1) must NOT touch (55002, gen=2)
        {
            let _old_guard = TunnelGuard {
                key: key.clone(),
                local_port: 55001,
                generation: 1,
                tainted: true,
            };
        }
        {
            let pool = TUNNEL_POOL.get_or_init(|| Mutex::new(HashMap::new()));
            let entry = lock_or_recover(pool).get(&key).cloned().unwrap();
            assert_eq!(entry.active_refs, 1);
            assert!(!entry.tainted);
        }
        // Purging an unrelated session sid1 must NOT remove sid2's tunnel
        purge_session_tunnels(sid1);
        {
            let pool = TUNNEL_POOL.get_or_init(|| Mutex::new(HashMap::new()));
            assert!(lock_or_recover(pool).contains_key(&key));
        }
        // Purging sid2 removes it cleanly
        purge_session_tunnels(sid2);
        {
            let pool = TUNNEL_POOL.get_or_init(|| Mutex::new(HashMap::new()));
            assert!(!lock_or_recover(pool).contains_key(&key));
        }
    }
}
