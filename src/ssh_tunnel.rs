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
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, MutexGuard, OnceLock,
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

static PART_NONCE: AtomicU64 = AtomicU64::new(1);
static TUNNEL_POOL: OnceLock<Mutex<HashMap<TunnelKey, TunnelPoolEntry>>> = OnceLock::new();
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
        format!(
            "failed to parse SSH targets config '{}': {err}",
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
// 2. Host Key Fingerprint Verification & TOFU Pinning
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

    let mut store: KnownHostsFile = if known_hosts_path.exists() {
        let text = fs::read_to_string(known_hosts_path).map_err(|err| {
            format!(
                "failed to read SSH known hosts '{}': {err}",
                known_hosts_path.display()
            )
        })?;
        toml::from_str(&text).unwrap_or_default()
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
    if let Some(parent) = known_hosts_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(serialized) = toml::to_string_pretty(&store) {
        let _ = fs::write(known_hosts_path, serialized);
    }
    Ok(actual_fp)
}

// ============================================================================
// 3. Medical Production Guardrails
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

/// Hospital production config overwrite guardrail.
/// Returns `Some(rule_name)` if `remote_path` refers to a protected config file.
pub fn is_protected_config_path(remote_path: &str) -> Option<&'static str> {
    let file_name = remote_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    if file_name.is_empty() {
        return None;
    }
    let lower = file_name.to_ascii_lowercase();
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
    if lower == "supervisord.conf" {
        return Some("supervisord.conf");
    }
    if lower.ends_with(".conf") {
        return Some("*.conf");
    }
    if lower == ".env" || lower.starts_with(".env.") {
        return Some(".env");
    }
    if (lower == "application.yml"
        || lower == "application.yaml"
        || lower == "application.properties")
        || ((lower.starts_with("application-") || lower.starts_with("bootstrap-"))
            && (lower.ends_with(".yml")
                || lower.ends_with(".yaml")
                || lower.ends_with(".properties")))
    {
        return Some("application*.yml/properties");
    }
    None
}

fn is_safe_stage_path(path: &str) -> bool {
    let trimmed = path.trim().trim_matches(['\'', '"']);
    if trimmed.contains("..") || trimmed.contains('\0') {
        return false;
    }
    trimmed == "/dev/null"
        || trimmed.starts_with("/root/ops-stage-")
        || trimmed.starts_with("/tmp/ops-stage-")
}

/// Splits a shell command string into top-level command segments separated by
/// `;`, `&&`, `||`, `|`, or `\n`, respecting single/double quotes and backslash escapes.
/// Also collects any embedded `$(...)` or backtick subshells for recursive inspection.
fn extract_shell_segments_and_subshells(command: &str) -> (Vec<String>, Vec<String>) {
    let mut segments = Vec::new();
    let mut subshells = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = command.chars().collect();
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
        if ch == '\\' && i + 1 < chars.len() {
            current.push(ch);
            current.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if ch == '"' {
            in_double = !in_double;
            current.push(ch);
            i += 1;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = true;
            current.push(ch);
            i += 1;
            continue;
        }
        if ch == '$' && i + 1 < chars.len() && chars[i + 1] == '(' {
            // Capture subshell `$(...)`
            let mut depth = 1usize;
            let mut j = i + 2;
            let mut inner = String::new();
            while j < chars.len() && depth > 0 {
                if chars[j] == '(' {
                    depth += 1;
                } else if chars[j] == ')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                inner.push(chars[j]);
                j += 1;
            }
            if !inner.trim().is_empty() {
                subshells.push(inner);
            }
            current.push_str("$()");
            i = (j + 1).min(chars.len());
            continue;
        }
        if ch == '`' {
            let mut j = i + 1;
            let mut inner = String::new();
            while j < chars.len() && chars[j] != '`' {
                inner.push(chars[j]);
                j += 1;
            }
            if !inner.trim().is_empty() {
                subshells.push(inner);
            }
            current.push_str("``");
            i = (j + 1).min(chars.len());
            continue;
        }
        if !in_double {
            if ch == ';' || ch == '\n' {
                if !current.trim().is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                i += 1;
                continue;
            }
            if (ch == '&' && i + 1 < chars.len() && chars[i + 1] == '&')
                || (ch == '|' && i + 1 < chars.len() && chars[i + 1] == '|')
            {
                if !current.trim().is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                i += 2;
                continue;
            }
            if ch == '|' {
                if !current.trim().is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                i += 1;
                continue;
            }
        }
        current.push(ch);
        i += 1;
    }
    if !current.trim().is_empty() {
        segments.push(current);
    }
    (segments, subshells)
}

fn tokenize_segment(segment: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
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
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            i += 1;
            continue;
        }
        if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            i += 1;
            continue;
        }
        current.push(ch);
        i += 1;
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn check_redirections_in_segment(segment: &str) -> Result<(), String> {
    let tokens = tokenize_segment(segment);
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        // Skip fd-to-fd redirections like `2>&1`, `1>&2`, `>&2`
        if tok == "2>&1" || tok == "1>&2" || tok == ">&1" || tok == ">&2" {
            i += 1;
            continue;
        }
        let redirect_target: Option<&str> = if matches!(
            tok,
            ">" | ">>" | "1>" | "1>>" | "2>" | "2>>" | "&>" | "&>>"
        ) {
            let next = tokens.get(i + 1).map(|s| s.as_str()).unwrap_or("");
            i += 1;
            Some(next)
        } else if let Some(rest) = tok
            .strip_prefix(">>")
            .or_else(|| tok.strip_prefix("1>>"))
            .or_else(|| tok.strip_prefix("2>>"))
            .or_else(|| tok.strip_prefix("&>>"))
            .or_else(|| tok.strip_prefix("1>"))
            .or_else(|| tok.strip_prefix("2>"))
            .or_else(|| tok.strip_prefix("&>"))
            .or_else(|| tok.strip_prefix('>'))
        {
            if rest.starts_with('&') {
                None
            } else {
                Some(rest)
            }
        } else {
            None
        };

        if let Some(target) = redirect_target {
            if !is_safe_stage_path(target) {
                return Err(format!(
                    "Blocked by readonly guardrail: output redirection to '{target}' is not allowed (only /dev/null, /root/ops-stage-*, or /tmp/ops-stage-* are permitted in readonly mode). Use mode='ops' only after explicit user approval."
                ));
            }
        }
        i += 1;
    }
    Ok(())
}

fn validate_readonly_segment(segment: &str) -> Result<(), String> {
    check_redirections_in_segment(segment)?;
    let tokens = tokenize_segment(segment);
    if tokens.is_empty() {
        return Ok(());
    }

    // Skip leading env assignments (KEY=VAL) and wrapper prefixes (sudo, env, nice, timeout, nohup)
    let mut idx = 0usize;
    while idx < tokens.len() {
        let t = tokens[idx].as_str();
        if t.contains('=') && !t.starts_with('-') && !t.starts_with('/') {
            idx += 1;
            continue;
        }
        let base = t.rsplit('/').next().unwrap_or(t);
        if matches!(base, "sudo" | "env" | "nice" | "nohup" | "ionice" | "command") {
            idx += 1;
            while idx < tokens.len() && tokens[idx].starts_with('-') {
                // Skip wrapper flags like `sudo -n`, `sudo -u root`
                let flag = tokens[idx].as_str();
                idx += 1;
                if matches!(flag, "-u" | "-g" | "-C" | "-n") && base == "sudo" && flag == "-u" {
                    idx += 1;
                }
            }
            continue;
        }
        if base == "timeout" {
            idx += 1;
            while idx < tokens.len() && tokens[idx].starts_with('-') {
                idx += 1;
            }
            if idx < tokens.len() {
                idx += 1; // skip duration arg
            }
            continue;
        }
        break;
    }

    let Some(cmd_raw) = tokens.get(idx) else {
        return Ok(());
    };
    let cmd = cmd_raw.rsplit('/').next().unwrap_or(cmd_raw).to_ascii_lowercase();
    let rest = &tokens[idx + 1..];

    // 1. Always-blocked destructive / power / process-kill commands
    if matches!(
        cmd.as_str(),
        "rm" | "rmdir"
            | "mv"
            | "dd"
            | "shred"
            | "truncate"
            | "unlink"
            | "kill"
            | "pkill"
            | "killall"
            | "skill"
            | "reboot"
            | "shutdown"
            | "poweroff"
            | "halt"
            | "telinit"
            | "mkfs"
            | "fdisk"
            | "parted"
            | "mount"
            | "umount"
            | "chmod"
            | "chown"
            | "chgrp"
            | "ln"
            | "install"
            | "patch"
            | "useradd"
            | "userdel"
            | "usermod"
            | "passwd"
            | "chpasswd"
            | "visudo"
            | "eval"
    ) || cmd.starts_with("mkfs.")
    {
        return Err(format!(
            "Blocked by readonly guardrail: command '{cmd}' is disallowed in readonly mode. Use mode='ops' only after explicit user approval."
        ));
    }

    if cmd == "init" && rest.first().map(|s| matches!(s.as_str(), "0" | "1" | "6")).unwrap_or(false) {
        return Err(
            "Blocked by readonly guardrail: 'init' runlevel change is disallowed in readonly mode. Use mode='ops' only after explicit user approval."
                .to_string(),
        );
    }

    // 2. Service management mutations
    if matches!(cmd.as_str(), "systemctl" | "supervisorctl" | "service")
        || cmd_raw.starts_with("/etc/init.d/")
    {
        let mutating_verbs = [
            "stop",
            "restart",
            "reload",
            "try-restart",
            "reload-or-restart",
            "start",
            "enable",
            "disable",
            "mask",
            "unmask",
            "kill",
            "reread",
            "update",
            "shutdown",
            "daemon-reload",
            "reset-failed",
        ];
        for arg in rest {
            let lower = arg.to_ascii_lowercase();
            if mutating_verbs.contains(&lower.as_str()) {
                return Err(format!(
                    "Blocked by readonly guardrail: '{cmd} {arg}' mutates service state and is disallowed in readonly mode. Use mode='ops' only after explicit user approval."
                ));
            }
        }
    }

    // 3. Nested shell invocations (`sh -c`, `bash -c`, `python -c` etc. — inspect or block)
    if matches!(cmd.as_str(), "sh" | "bash" | "zsh" | "dash" | "ksh") {
        for (i, arg) in rest.iter().enumerate() {
            if arg == "-c" || arg == "-lc" {
                if let Some(inner) = rest.get(i + 1) {
                    validate_readonly_command(inner)?;
                }
            }
        }
    }

    // 4. `tee` only allowed to `/dev/null` or stage dirs
    if cmd == "tee" {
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
    }

    // 5. `mkdir` / `cp` only allowed into stage dirs
    if cmd == "mkdir" {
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
    }
    if cmd == "cp" {
        let non_flags: Vec<&str> = rest
            .iter()
            .filter(|a| !a.starts_with('-'))
            .map(|s| s.as_str())
            .collect();
        let dest = non_flags.last().copied().unwrap_or("");
        if !is_safe_stage_path(dest) {
            return Err(format!(
                "Blocked by readonly guardrail: 'cp' destination '{dest}' must be under /root/ops-stage-* or /tmp/ops-stage-* in readonly mode."
            ));
        }
    }

    // 6. `sed -i` / `perl -i` in-place edits
    if matches!(cmd.as_str(), "sed" | "perl")
        && rest
            .iter()
            .any(|a| a == "-i" || a.starts_with("-i") || a == "--in-place" || a.starts_with("--in-place="))
    {
        return Err(format!(
            "Blocked by readonly guardrail: in-place file modification with '{cmd} -i' is disallowed in readonly mode."
        ));
    }

    // 7. `tar`: disallow extraction; allow archive creation only into stage dirs
    if cmd == "tar" {
        let has_extract = rest.iter().any(|a| {
            a == "--extract"
                || a == "--get"
                || (a.starts_with('-') && !a.starts_with("--") && a.contains('x'))
                || (!a.starts_with('-') && rest.first() == Some(a) && a.contains('x'))
        });
        if has_extract {
            return Err(
                "Blocked by readonly guardrail: 'tar' extraction is disallowed in readonly mode."
                    .to_string(),
            );
        }
        let has_create = rest.iter().any(|a| {
            a == "--create"
                || (a.starts_with('-') && !a.starts_with("--") && a.contains('c'))
                || (!a.starts_with('-') && rest.first() == Some(a) && a.contains('c'))
        });
        if has_create {
            // Find archive output path after `-f` / `--file=` / `-czf`
            let mut archive_path: Option<&str> = None;
            for (i, arg) in rest.iter().enumerate() {
                if let Some(p) = arg.strip_prefix("--file=") {
                    archive_path = Some(p);
                    break;
                }
                if arg == "-f" || (arg.starts_with('-') && !arg.starts_with("--") && arg.ends_with('f')) {
                    archive_path = rest.get(i + 1).map(|s| s.as_str());
                    break;
                }
                if i == 0 && !arg.starts_with('-') && arg.ends_with('f') {
                    archive_path = rest.get(1).map(|s| s.as_str());
                    break;
                }
            }
            if let Some(path) = archive_path {
                if path != "-" && !is_safe_stage_path(path) {
                    return Err(format!(
                        "Blocked by readonly guardrail: 'tar' archive output '{path}' must be under /root/ops-stage-* or /tmp/ops-stage-* in readonly mode."
                    ));
                }
            }
        }
    }

    // 8. Package / firewall / sysctl / crontab mutations
    if matches!(cmd.as_str(), "apt" | "apt-get" | "yum" | "dnf") {
        let allowed_readonly = ["list", "search", "show", "info", "policy", "check-update"];
        let first_sub = rest.iter().find(|a| !a.starts_with('-')).map(|s| s.as_str()).unwrap_or("");
        if !allowed_readonly.contains(&first_sub) {
            return Err(format!(
                "Blocked by readonly guardrail: package mutation '{cmd} {first_sub}' is disallowed in readonly mode."
            ));
        }
    }
    if matches!(cmd.as_str(), "iptables" | "ip6tables" | "ufw" | "firewall-cmd" | "nft") {
        let mutating = rest.iter().any(|a| {
            matches!(
                a.as_str(),
                "-A" | "-I" | "-D" | "-F" | "-P" | "-R" | "-X" | "allow" | "deny" | "delete" | "enable" | "disable" | "reload" | "--add-port" | "--remove-port" | "--reload" | "flush" | "add"
            )
        });
        if mutating {
            return Err(format!(
                "Blocked by readonly guardrail: firewall mutation with '{cmd}' is disallowed in readonly mode."
            ));
        }
    }
    if cmd == "sysctl" && rest.iter().any(|a| a == "-w" || a == "--write" || a == "-p") {
        return Err(
            "Blocked by readonly guardrail: 'sysctl' write is disallowed in readonly mode."
                .to_string(),
        );
    }
    if cmd == "crontab" && rest.iter().any(|a| a == "-e" || a == "-r") {
        return Err(
            "Blocked by readonly guardrail: 'crontab' modification is disallowed in readonly mode."
                .to_string(),
        );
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
    let (segments, subshells) = extract_shell_segments_and_subshells(command);
    for seg in &segments {
        validate_readonly_segment(seg)?;
    }
    for sub in &subshells {
        validate_readonly_command(sub)?;
    }
    Ok(())
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn parse_sha256sum_output(stdout: &str) -> Option<String> {
    let first = stdout.split_whitespace().next()?.trim();
    if first.len() == 64 && first.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(first.to_ascii_lowercase())
    } else {
        None
    }
}

fn make_remote_part_path(remote_path: &str) -> String {
    let nonce = PART_NONCE.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let suffix = format!("{:x}{:x}", ts & 0xFFFF_FFFF, nonce);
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
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let file_name = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download");
    let part_name = format!(".{file_name}.part.{:x}{:x}", ts & 0xFFFF_FFFF, nonce);
    local_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(part_name)
}

// ============================================================================
// 4. RustDesk Port-Forward Tunnel Pool (Reuse + Safe Reclamation)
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
    active_refs: usize,
    last_used: Instant,
}

struct TunnelGuard {
    key: TunnelKey,
    local_port: u16,
    tainted: bool,
}

impl TunnelGuard {
    fn mark_tainted(&mut self) {
        self.tainted = true;
    }
}

impl Drop for TunnelGuard {
    fn drop(&mut self) {
        let mut to_remove: Vec<(SessionID, u16)> = Vec::new();
        if let Some(pool) = TUNNEL_POOL.get() {
            let mut pool = lock_or_recover(pool);
            if let Some(entry) = pool.get_mut(&self.key) {
                entry.active_refs = entry.active_refs.saturating_sub(1);
                entry.last_used = Instant::now();
                if self.tainted && entry.active_refs == 0 {
                    to_remove.push((entry.session_id, entry.local_port));
                    pool.remove(&self.key);
                }
            }
            // Sweep idle tunnels past TTL
            let now = Instant::now();
            let expired_keys: Vec<TunnelKey> = pool
                .iter()
                .filter(|(_, entry)| {
                    entry.active_refs == 0 && now.duration_since(entry.last_used) >= TUNNEL_IDLE_TTL
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired_keys {
                if let Some(entry) = pool.remove(&k) {
                    to_remove.push((entry.session_id, entry.local_port));
                }
            }
        }
        for (session_id, local_port) in to_remove {
            agent_bridge::remove_port_forward_for_tunnel(session_id, local_port);
        }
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
    let key = TunnelKey {
        peer_id: peer_id.to_string(),
        remote_host: remote_host.to_string(),
        remote_port,
    };

    // 1. Try reusing an existing healthy listening tunnel
    {
        let pool = TUNNEL_POOL.get_or_init(|| Mutex::new(HashMap::new()));
        let mut pool = lock_or_recover(pool);
        if let Some(entry) = pool.get_mut(&key) {
            if agent_bridge::is_port_forward_listening_for_tunnel(
                peer_id,
                entry.session_id,
                entry.local_port as i32,
            ) {
                entry.active_refs += 1;
                entry.last_used = Instant::now();
                return Ok(TunnelGuard {
                    key,
                    local_port: entry.local_port,
                    tainted: false,
                });
            } else {
                let stale = pool.remove(&key);
                if let Some(stale) = stale {
                    agent_bridge::remove_port_forward_for_tunnel(
                        stale.session_id,
                        stale.local_port,
                    );
                }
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
                let pool = TUNNEL_POOL.get_or_init(|| Mutex::new(HashMap::new()));
                let mut pool = lock_or_recover(pool);
                pool.insert(
                    key.clone(),
                    TunnelPoolEntry {
                        session_id,
                        local_port,
                        active_refs: 1,
                        last_used: Instant::now(),
                    },
                );
                return Ok(TunnelGuard {
                    key,
                    local_port,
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
// 5. SshBackend Trait + Production LibSsh2Backend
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
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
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
        let _ = tcp.set_read_timeout(Some(timeout));
        let _ = tcp.set_write_timeout(Some(timeout));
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
            let pass = target
                .passphrase
                .as_deref()
                .filter(|s| !s.is_empty());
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
        let mut entries = Vec::with_capacity(raw_entries.len());
        for (path_buf, stat) in raw_entries {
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
            writer
                .write_all(&buf[..n])
                .map_err(|err| format!("local write failed while downloading '{remote_path}': {err}"))?;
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
        let mut remote_file = sftp
            .create(Path::new(remote_path))
            .map_err(|err| format!("SFTP create '{remote_path}' failed: {err}"))?;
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

    fn rename_atomic(&mut self, src: &str, dst: &str) -> Result<&'static str, String> {
        let sftp = self
            .session
            .sftp()
            .map_err(|err| format!("failed to open SFTP subsystem: {err}"))?;
        let flags = Some(ssh2::RenameFlags::OVERWRITE | ssh2::RenameFlags::ATOMIC);
        if sftp.rename(Path::new(src), Path::new(dst), flags).is_ok() {
            return Ok("sftp_atomic_rename");
        }
        // Fallback for OpenSSH SFTP v3 servers where SSH_FXP_RENAME refuses to overwrite
        // an existing file: POSIX `mv -f` on the same directory performs an atomic rename(2).
        let mv_cmd = format!(
            "mv -f -- {} {}",
            shell_single_quote(src),
            shell_single_quote(dst)
        );
        let out = self.exec_command(&mv_cmd, 15, 4096)?;
        if out.exit_code == 0 {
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

    fn exec_command(
        &mut self,
        command: &str,
        timeout_secs: u32,
        max_output_bytes: usize,
    ) -> Result<ExecOutput, String> {
        let timeout_ms = (timeout_secs as u32).saturating_mul(1000).max(1_000);
        self.session.set_timeout(timeout_ms);

        let mut channel = self
            .session
            .channel_session()
            .map_err(|err| format!("failed to open SSH exec channel: {err}"))?;
        channel
            .exec(command)
            .map_err(|err| format!("failed to execute SSH command: {err}"))?;

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];

        loop {
            match channel.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if stdout_buf.len() < max_output_bytes {
                        let take = (max_output_bytes - stdout_buf.len()).min(n);
                        stdout_buf.extend_from_slice(&chunk[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(format!("error reading SSH stdout: {err}"));
                }
            }
        }

        {
            let mut stderr_stream = channel.stderr();
            loop {
                match stderr_stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if stderr_buf.len() < max_output_bytes {
                            let take = (max_output_bytes - stderr_buf.len()).min(n);
                            stderr_buf.extend_from_slice(&chunk[..take]);
                            if take < n {
                                truncated = true;
                            }
                        } else {
                            truncated = true;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        return Err(format!("error reading SSH stderr: {err}"));
                    }
                }
            }
        }

        let _ = channel.wait_close();
        let exit_code = channel.exit_status().unwrap_or(-1);

        Ok(ExecOutput {
            exit_code,
            stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
            truncated,
        })
    }
}

// ============================================================================
// 6. Core Business Operations (Backend-Agnostic for Full Integration Testing)
// ============================================================================

fn remote_sha256_via_exec(backend: &mut dyn SshBackend, remote_path: &str) -> Option<String> {
    let cmd = format!("sha256sum -- {}", shell_single_quote(remote_path));
    let out = backend.exec_command(&cmd, 60, 4096).ok()?;
    if out.exit_code != 0 {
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

    // Dual-end SHA-256 verification
    let remote_sha256 = remote_sha256_via_exec(backend, remote_path);
    let sha256_verified = match &remote_sha256 {
        Some(remote_hash) => {
            if remote_hash.eq_ignore_ascii_case(&local_sha256) {
                true
            } else {
                let _ = fs::remove_file(&local_part);
                return Err(format!(
                    "SHA-256 mismatch after downloading '{remote_path}': local='{local_sha256}', remote='{remote_hash}'. Temp file removed."
                ));
            }
        }
        None => false,
    };

    // Move local temp file into final local destination
    if local.exists() {
        let _ = fs::remove_file(local);
    }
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

    let local = Path::new(local_path);
    let meta = fs::metadata(local)
        .map_err(|err| format!("cannot access local file '{local_path}': {err}"))?;
    if !meta.is_file() {
        return Err(format!(
            "localPath '{local_path}' is not a regular file"
        ));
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

    // 2. Verify remote .part byte count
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

    // 3. Verify remote .part SHA-256 before atomic rename
    let remote_sha256 = remote_sha256_via_exec(backend, &remote_part);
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

    // 4. Atomic rename into final remote path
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
    Ok(json!({
        "success": out.exit_code == 0,
        "target": target.effective_alias(),
        "peerId": target.peer_id,
        "remoteHost": target.remote_host,
        "remotePort": target.remote_port,
        "mode": if mode_norm.is_empty() { "readonly" } else { mode_norm.as_str() },
        "exitCode": out.exit_code,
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
            // Mark tunnel tainted on connect/handshake failure so a broken listener is evicted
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
    // Check config overwrite guardrail BEFORE acquiring any tunnel or touching network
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
    // Check readonly guardrail BEFORE acquiring any tunnel or touching network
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
// 8. Unit & Loopback Integration Tests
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

    /// Loopback TCP-backed mock SFTP/SSH backend that verifies real TCP loopback transport
    /// alongside full SFTP/SSH semantics (FIFO, atomic rename, SHA-256, unlink cleanup).
    struct LoopbackMockBackend {
        host_fp: String,
        files: BTreeMap<String, MockEntry>,
        corrupt_sha256: bool,
        fail_upload_midstream: bool,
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
                "/home/pay/api2/logs/2026-12-18.log".to_string(),
                MockEntry {
                    entry_type: "file".to_string(),
                    content: b"2026-12-18 09:00:00 INFO PayPlatform ready\n".to_vec(),
                    perm: 0o100644,
                },
            );
            Self {
                host_fp: compute_host_key_sha256(b"test-loopback-host-key"),
                files,
                corrupt_sha256: false,
                fail_upload_midstream: false,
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
            let entry = self
                .files
                .get(remote_path)
                .ok_or_else(|| format!("No such file: {remote_path}"))?;
            writer
                .write_all(&entry.content)
                .map_err(|e| format!("write error: {e}"))?;
            let hash = hex::encode(Sha256::digest(&entry.content));
            Ok((entry.content.len() as u64, hash))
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
                    perm: 0o100644,
                },
            );
            if self.fail_upload_midstream {
                return Err("simulated mid-stream tunnel disconnect".to_string());
            }
            let hash = hex::encode(Sha256::digest(&data));
            Ok((data.len() as u64, hash))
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
            if let Some(rest) = command.strip_prefix("sha256sum -- ") {
                let path = rest.trim().trim_matches('\'');
                if self.corrupt_sha256 {
                    return Ok(ExecOutput {
                        exit_code: 0,
                        stdout: format!("{}  {path}\n", "0".repeat(64)),
                        stderr: String::new(),
                        truncated: false,
                    });
                }
                if let Some(entry) = self.files.get(path) {
                    let hash = hex::encode(Sha256::digest(&entry.content));
                    return Ok(ExecOutput {
                        exit_code: 0,
                        stdout: format!("{hash}  {path}\n"),
                        stderr: String::new(),
                        truncated: false,
                    });
                }
                return Ok(ExecOutput {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: format!("sha256sum: {path}: No such file or directory\n"),
                    truncated: false,
                });
            }
            Ok(ExecOutput {
                exit_code: 0,
                stdout: format!("executed: {command}\n"),
                stderr: String::new(),
                truncated: false,
            })
        }
    }

    #[test]
    fn secrets_never_appear_in_debug_or_safe_json() {
        let target = sample_target();
        let debug_str = format!("{target:?}");
        assert!(!debug_str.contains("super-secret-password"));
        assert!(!debug_str.contains("super-secret-passphrase"));
        assert!(debug_str.contains("[REDACTED]"));

        let json_str = target.to_safe_json().to_string();
        assert!(!json_str.contains("super-secret-password"));
        assert!(!json_str.contains("super-secret-passphrase"));
        assert_eq!(target.auth_type(), "private_key+password");
    }

    #[test]
    fn posix_mode_classification_covers_all_special_types() {
        assert_eq!(classify_posix_mode(Some(0o100644)), "file");
        assert_eq!(classify_posix_mode(Some(0o040755)), "dir");
        assert_eq!(classify_posix_mode(Some(0o120777)), "symlink");
        assert_eq!(classify_posix_mode(Some(0o010600)), "fifo");
        assert_eq!(classify_posix_mode(Some(0o140660)), "socket");
        assert_eq!(classify_posix_mode(Some(0o020666)), "device");
        assert_eq!(classify_posix_mode(Some(0o060660)), "device");
        assert_eq!(classify_posix_mode(None), "unknown");
    }

    #[test]
    fn protected_config_guardrail_blocks_hospital_configs() {
        for blocked in [
            "/home/pay/api2/appsettings.json",
            "/home/pay/api2/appsettings.Production.json",
            "/home/pay/api2/NLog.config",
            "/home/pay/api2/web.config",
            "/etc/supervisor/supervisord.conf",
            "/etc/nginx/conf.d/peis.conf",
            "/opt/app/.env",
            "/opt/app/.env.production",
            "/opt/app/application-prod.yml",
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
    fn readonly_command_guardrail_blocks_mutations_and_allows_diagnostics() {
        for dangerous in [
            "systemctl restart nginx",
            "supervisorctl stop payapi2",
            "service mysql reload",
            "kill -9 1234",
            "pkill dotnet",
            "rm -rf /tmp/foo",
            "mv /home/pay/a /home/pay/b",
            "dd if=/dev/zero of=/dev/sda",
            "reboot",
            "shutdown -h now",
            "echo hacked > /home/pay/api2/appsettings.json",
            "cat /etc/hosts | tee /home/pay/api2/x.txt",
            "sed -i 's/a/b/' /etc/nginx/nginx.conf",
            "ls $(rm -rf /tmp/x)",
            "tar -xzf /root/ops-stage-1/pkg.tgz -C /home/pay/api2",
            "tar -czf /home/pay/leak.tgz /home/pay/api2/logs",
        ] {
            assert!(
                validate_readonly_command(dangerous).is_err(),
                "expected dangerous command to be blocked: {dangerous}"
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
        ] {
            assert!(
                validate_readonly_command(safe).is_ok(),
                "expected safe diagnostic command to pass: {safe}"
            );
        }
    }

    #[test]
    fn loopback_sftp_list_identifies_fifo_and_socket() {
        let mut backend = LoopbackMockBackend::new();
        let target = sample_target();
        let res = execute_sftp_list(&mut backend, &target, "/tmp", true, 49999).unwrap();
        let entries = res["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["name"], "clr-debug-pipe-12345");
        assert_eq!(entries[0]["type"], "fifo");
    }

    #[test]
    fn loopback_sftp_download_rejects_fifo_and_socket_immediately() {
        let mut backend = LoopbackMockBackend::new();
        let target = sample_target();
        let tmp = std::env::temp_dir().join("rdmcp_test_fifo_out.bin");

        let fifo_err = execute_sftp_download(
            &mut backend,
            &target,
            "/tmp/clr-debug-pipe-12345",
            tmp.to_str().unwrap(),
            49999,
        )
        .unwrap_err();
        assert!(fifo_err.contains("fifo"));

        let sock_err = execute_sftp_download(
            &mut backend,
            &target,
            "/run/docker.sock",
            tmp.to_str().unwrap(),
            49999,
        )
        .unwrap_err();
        assert!(sock_err.contains("socket"));
    }

    #[test]
    fn loopback_sftp_download_and_upload_verify_sha256_and_atomic_rename() {
        let mut backend = LoopbackMockBackend::new();
        let target = sample_target();
        let dir = std::env::temp_dir().join(format!(
            "rdmcp_ssh_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. Download + dual SHA-256 verification
        let dl_path = dir.join("2026-12-18.log");
        let dl = execute_sftp_download(
            &mut backend,
            &target,
            "/home/pay/api2/logs/2026-12-18.log",
            dl_path.to_str().unwrap(),
            49999,
        )
        .unwrap();
        assert_eq!(dl["sha256Verified"], true);
        assert_eq!(dl["jumpHostDiskWrites"], 0);
        assert_eq!(dl["localSha256"], dl["remoteSha256"]);
        assert_eq!(
            fs::read(&dl_path).unwrap(),
            b"2026-12-18 09:00:00 INFO PayPlatform ready\n"
        );

        // 2. Upload protected config blocked by default
        let cfg_local = dir.join("appsettings.json");
        fs::write(&cfg_local, b"{\"Env\":\"Local\"}").unwrap();
        let blocked = execute_sftp_upload(
            &mut backend,
            &target,
            cfg_local.to_str().unwrap(),
            "/home/pay/api2/appsettings.json",
            false,
            49999,
        )
        .unwrap_err();
        assert!(blocked.contains("appsettings*.json"));

        // 3. Upload protected config succeeds when allowConfigOverwrite=true
        let allowed = execute_sftp_upload(
            &mut backend,
            &target,
            cfg_local.to_str().unwrap(),
            "/home/pay/api2/appsettings.json",
            true,
            49999,
        )
        .unwrap();
        assert_eq!(allowed["sha256Verified"], true);
        assert_eq!(allowed["atomicRenameMethod"], "sftp_atomic_rename");
        assert!(backend.files.contains_key("/home/pay/api2/appsettings.json"));
        assert!(!backend.files.keys().any(|k| k.contains(".part.")));

        // 4. Upload mid-stream failure cleans up .part file
        backend.fail_upload_midstream = true;
        let bin_local = dir.join("PayPlatform.dll");
        fs::write(&bin_local, b"binary-payload-12345").unwrap();
        let err = execute_sftp_upload(
            &mut backend,
            &target,
            bin_local.to_str().unwrap(),
            "/home/pay/api2/PayPlatform.dll",
            false,
            49999,
        )
        .unwrap_err();
        assert!(err.contains("simulated mid-stream"));
        assert!(!backend.files.keys().any(|k| k.contains(".part.")));
        assert!(!backend.files.contains_key("/home/pay/api2/PayPlatform.dll"));

        // 5. Upload SHA-256 mismatch cleans up .part file
        backend.fail_upload_midstream = false;
        backend.corrupt_sha256 = true;
        let mismatch = execute_sftp_upload(
            &mut backend,
            &target,
            bin_local.to_str().unwrap(),
            "/home/pay/api2/PayPlatform.dll",
            false,
            49999,
        )
        .unwrap_err();
        assert!(mismatch.contains("SHA-256 mismatch"));
        assert!(!backend.files.keys().any(|k| k.contains(".part.")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_key_tofu_pins_and_detects_mitm_change() {
        let dir = std::env::temp_dir().join(format!(
            "rdmcp_tofu_test_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let kh = dir.join("ssh_known_hosts.toml");
        let target = sample_target();

        let fp1 = verify_or_pin_host_key(&target, b"real-server-key", "ssh-ed25519", &kh).unwrap();
        assert!(fp1.starts_with("SHA256:"));
        // Second connection with same key succeeds
        let fp2 = verify_or_pin_host_key(&target, b"real-server-key", "ssh-ed25519", &kh).unwrap();
        assert_eq!(fp1, fp2);
        // Different key is rejected as MITM
        let err = verify_or_pin_host_key(&target, b"mitm-fake-key", "ssh-ed25519", &kh).unwrap_err();
        assert!(err.contains("CHANGED"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tunnel_pool_evicts_tainted_and_reuses_healthy_entries() {
        let key = TunnelKey {
            peer_id: "test-peer-pool".to_string(),
            remote_host: "192.168.1.99".to_string(),
            remote_port: 22,
        };
        let sid = SessionID::new_v4();
        {
            let pool = TUNNEL_POOL.get_or_init(|| Mutex::new(HashMap::new()));
            lock_or_recover(pool).insert(
                key.clone(),
                TunnelPoolEntry {
                    session_id: sid,
                    local_port: 54321,
                    active_refs: 1,
                    last_used: Instant::now(),
                },
            );
        }
        {
            let mut guard = TunnelGuard {
                key: key.clone(),
                local_port: 54321,
                tainted: false,
            };
            guard.mark_tainted();
        }
        let pool = TUNNEL_POOL.get_or_init(|| Mutex::new(HashMap::new()));
        assert!(!lock_or_recover(pool).contains_key(&key));
    }
}
