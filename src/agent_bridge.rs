use crate::{
    client::{Data, Interface},
    flutter::{
        self, AgentBridgeDisplaySnapshot, AgentBridgeFrameSnapshot, AgentBridgeSessionSnapshot,
        FlutterSession,
    },
    flutter_ffi::{self, SessionID},
    input::{
        MOUSE_BUTTON_LEFT, MOUSE_BUTTON_RIGHT, MOUSE_BUTTON_WHEEL, MOUSE_TYPE_DOWN,
        MOUSE_TYPE_MOVE, MOUSE_TYPE_UP, MOUSE_TYPE_WHEEL,
    },
};
use encoding_rs::GBK;
use hbb_common::{
    base64::{engine::general_purpose::STANDARD, Engine as _},
    config::{LocalConfig, PeerConfig},
    log,
    message_proto::{
        terminal_response, Clipboard, ClipboardFormat, ControlKey, FileEntry, FileType, KeyEvent,
        KeyboardMode, Message, ReadEmptyDirsResponse, TerminalResponse,
    },
    rendezvous_proto::ConnType,
};
use serde_json::{json, Map, Value};
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard, Once, OnceLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MCP_ENABLE_OPTION: &str = "enable-mcp-server";
const MCP_ENABLE_OPTION_LEGACY: &str = "enable-mcp-agent";
const MCP_LISTEN_ADDR: &str = "127.0.0.1:59940";
const MCP_HTTP_PATH: &str = "/mcp";
const MCP_SERVER_NAME: &str = "rustdesk";
const MCP_SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MCP_PROTOCOL_VERSION: &str = "2025-11-25";
const SESSION_OPEN_TIMEOUT: Duration = Duration::from_secs(12);
const SESSION_READY_TIMEOUT: Duration = Duration::from_secs(12);
const FRAME_WAIT_TIMEOUT: Duration = Duration::from_secs(3);
const FILE_DIR_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const FILE_EMPTY_DIRS_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const FILE_CREATE_DIR_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const FILE_TRANSFER_DEFAULT_TIMEOUT_SECS: u32 = 300;
const FILE_TRANSFER_MAX_TIMEOUT_SECS: u32 = 3600;
const MCP_TOKEN_ENV: &str = "RUSTDESK_MCP_TOKEN";
const MCP_HTTP_MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MCP_HTTP_MAX_HEADER_LINE_BYTES: u64 = 16 * 1024;
const MCP_HTTP_MAX_HEADERS: usize = 100;
const MCP_HTTP_MAX_CLIENTS: usize = 32;
const MCP_HTTP_IO_TIMEOUT: Duration = Duration::from_secs(30);
const TERMINAL_CACHE_MAX_BYTES: usize = 262_144;
const TERMINAL_EXEC_START_TIMEOUT: Duration = Duration::from_secs(15);
const TERMINAL_EXEC_MAX_COLLECT_BYTES: usize = 4 * 1024 * 1024;
const FILE_JOB_ID_MIN: i32 = 100_000_000;
const FILE_TRANSFER_JOBS_MAX: usize = 256;
const CLIPBOARD_MAX_BYTES: usize = 4 * 1024 * 1024;
const MOUSE_SCROLL_MAX_NOTCHES: i32 = 100;

static START_MCP_SERVER: Once = Once::new();
static MCP_HEADLESS_FORCE_ENABLED: AtomicBool = AtomicBool::new(false);
static DESKTOP_SESSION_REGISTRY: OnceLock<Mutex<HashMap<String, DesktopSessionHandle>>> =
    OnceLock::new();
static FRAME_CACHE: OnceLock<Mutex<HashMap<(SessionID, usize), CachedFrame>>> = OnceLock::new();
static LOCKED_REMOTE_INPUT_PEERS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static TERMINAL_CACHE: OnceLock<Mutex<HashMap<(SessionID, i32), TerminalBuffer>>> =
    OnceLock::new();
static TERMINAL_EXEC_BUSY: OnceLock<Mutex<HashSet<(SessionID, i32)>>> = OnceLock::new();
static PENDING_TERMINAL_OPENS: OnceLock<Mutex<HashMap<SessionID, (i32, u32, u32)>>> =
    OnceLock::new();
static FILE_DIR_QUERY_LOCKS: OnceLock<Mutex<HashMap<SessionID, Arc<Mutex<()>>>>> =
    OnceLock::new();
static ACTIVE_HTTP_CLIENTS: AtomicUsize = AtomicUsize::new(0);
static FILE_JOB_ID_COUNTER: AtomicI32 = AtomicI32::new(FILE_JOB_ID_MIN);
static FILE_EVENT_SEQ: AtomicU64 = AtomicU64::new(1);
static FILE_DIR_CACHE: OnceLock<Mutex<HashMap<SessionID, CachedRemoteDir>>> = OnceLock::new();
static FILE_EMPTY_DIRS_CACHE: OnceLock<Mutex<HashMap<SessionID, CachedEmptyDirs>>> =
    OnceLock::new();
static FILE_TRANSFER_JOBS: OnceLock<Mutex<HashMap<(SessionID, i32), FileTransferJobState>>> =
    OnceLock::new();
static PORT_FORWARD_EVENT_SEQ: AtomicU64 = AtomicU64::new(1);
static PORT_FORWARD_STATES: OnceLock<Mutex<HashMap<(String, i32), PortForwardRuntimeEntry>>> =
    OnceLock::new();
static PORT_FORWARD_CONN_ERRORS: OnceLock<Mutex<HashMap<(String, i32), String>>> =
    OnceLock::new();
static TUNNEL_OWNED_PF_SESSIONS: OnceLock<Mutex<HashSet<SessionID>>> = OnceLock::new();
static SESSION_ERROR_SEQ: AtomicU64 = AtomicU64::new(1);
static SESSION_LAST_ERROR: OnceLock<Mutex<HashMap<SessionID, SessionErrorEvent>>> =
    OnceLock::new();
static REMOTE_CLIPBOARD_CACHE: OnceLock<Mutex<HashMap<String, CachedClipboard>>> = OnceLock::new();
static TERMINAL_EXEC_NONCE: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static AGENT_INPUT_BYPASS: Cell<u32> = const { Cell::new(0) };
}

pub fn start_server_once() {
    START_MCP_SERVER.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("rustdesk-mcp-http".to_string())
            .spawn(|| {
                if let Err(error) = serve_http() {
                    log::error!("RustDesk MCP HTTP server stopped: {error}");
                }
            });
    });
}

pub fn run_headless_server_blocking() {
    MCP_HEADLESS_FORCE_ENABLED.store(true, Ordering::Relaxed);
    if let Err(error) = serve_http() {
        log::error!("RustDesk MCP headless HTTP server stopped: {error}");
    }
}

fn serve_http() -> io::Result<()> {
    let listener = TcpListener::bind(MCP_LISTEN_ADDR)?;
    log::info!("RustDesk MCP HTTP listening on http://{MCP_LISTEN_ADDR}{MCP_HTTP_PATH}");
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(MCP_HTTP_IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(MCP_HTTP_IO_TIMEOUT));
                let Some(slot) = HttpClientSlot::acquire() else {
                    let _ = write_http_response(
                        &mut stream,
                        HttpResponse::text(
                            503,
                            "Service Unavailable",
                            "Too many concurrent RustDesk MCP requests",
                        ),
                    );
                    continue;
                };
                let spawned = std::thread::Builder::new()
                    .name("rustdesk-mcp-http-client".to_string())
                    .spawn(move || {
                        let _slot = slot;
                        if let Err(error) = handle_http_client(stream) {
                            log::warn!("RustDesk MCP HTTP client ended with error: {error}");
                        }
                    });
                if let Err(error) = spawned {
                    log::warn!("RustDesk MCP failed to spawn HTTP client thread: {error}");
                }
            }
            Err(error) => log::warn!("RustDesk MCP accept failed: {error}"),
        }
    }
    Ok(())
}

/// Bounds the number of concurrently served MCP HTTP connections.
struct HttpClientSlot;

impl HttpClientSlot {
    fn acquire() -> Option<Self> {
        let previous = ACTIVE_HTTP_CLIENTS.fetch_add(1, Ordering::SeqCst);
        if previous >= MCP_HTTP_MAX_CLIENTS {
            ACTIVE_HTTP_CLIENTS.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self)
    }
}

impl Drop for HttpClientSlot {
    fn drop(&mut self) {
        ACTIVE_HTTP_CLIENTS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn handle_http_client(mut stream: TcpStream) -> io::Result<()> {
    let request = match read_http_request(&stream) {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            return write_http_response(
                &mut stream,
                HttpResponse::text(400, "Bad Request", error.to_string()),
            );
        }
        Err(error) => return Err(error),
    };
    let response = route_http_request(request);
    write_http_response(&mut stream, response)
}

fn header_value<'a>(request: &'a HttpRequest, name: &str) -> Option<&'a str> {
    request.headers.get(name).map(|value| value.as_str())
}

/// Accepts only loopback `Host` headers (with an optional port) so that DNS-rebinding
/// pages cannot reach the local MCP endpoint through an attacker-controlled hostname.
fn is_loopback_host(host: &str) -> bool {
    let host = host.trim();
    let name = if let Some(rest) = host.strip_prefix('[') {
        let Some((inner, tail)) = rest.split_once(']') else {
            return false;
        };
        if !tail.is_empty() {
            let Some(port) = tail.strip_prefix(':') else {
                return false;
            };
            if port.is_empty() || !port.chars().all(|ch| ch.is_ascii_digit()) {
                return false;
            }
        }
        inner
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) => {
                if port.is_empty() || !port.chars().all(|ch| ch.is_ascii_digit()) {
                    return false;
                }
                name
            }
            None => host,
        }
    };
    name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1" || name == "::1"
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// Optional shared-secret check. Only enforced when `RUSTDESK_MCP_TOKEN` is set and non-empty,
/// so local MCP clients that do not send an Authorization header keep working by default.
fn is_authorized_request(request: &HttpRequest) -> bool {
    let expected = std::env::var(MCP_TOKEN_ENV).unwrap_or_default();
    let expected = expected.trim();
    if expected.is_empty() {
        return true;
    }
    let Some(value) = header_value(request, "authorization") else {
        return false;
    };
    let value = value.trim();
    let token = match (value.get(..7), value.get(7..)) {
        (Some(prefix), Some(rest)) if prefix.eq_ignore_ascii_case("bearer ") => rest.trim(),
        _ => return false,
    };
    constant_time_eq(token.as_bytes(), expected.as_bytes())
}

fn route_http_request(request: HttpRequest) -> HttpResponse {
    // Browsers always attach `Origin` to cross-origin requests (including no-cors POSTs
    // and CORS preflights). Native MCP clients never do, so reject any request carrying it.
    if request.headers.contains_key("origin") {
        return HttpResponse::text(
            403,
            "Forbidden",
            "Cross-origin requests to the RustDesk MCP endpoint are not allowed",
        );
    }
    if let Some(host) = header_value(&request, "host") {
        if !is_loopback_host(host) {
            return HttpResponse::text(
                403,
                "Forbidden",
                "The RustDesk MCP endpoint only accepts loopback Host headers",
            );
        }
    }
    if request.body_too_large {
        return HttpResponse::text(
            413,
            "Payload Too Large",
            format!("Request body exceeds {MCP_HTTP_MAX_BODY_BYTES} bytes"),
        );
    }
    if !is_authorized_request(&request) {
        let mut response = HttpResponse::text(401, "Unauthorized", "Missing or invalid bearer token");
        response
            .headers
            .push(("WWW-Authenticate".to_string(), "Bearer".to_string()));
        return response;
    }
    let path = request.path.split('?').next().unwrap_or_default();
    if request.method == "OPTIONS" {
        return HttpResponse::empty(204, "No Content");
    }
    if path != "/" && path != MCP_HTTP_PATH {
        return HttpResponse::text(404, "Not Found", "RustDesk MCP endpoint not found");
    }
    match request.method.as_str() {
        "GET" => HttpResponse::text(
            405,
            "Method Not Allowed",
            "Use POST on /mcp to access the RustDesk MCP server",
        ),
        "POST" => handle_mcp_http_post(request),
        _ => HttpResponse::text(405, "Method Not Allowed", "Unsupported HTTP method"),
    }
}

fn handle_mcp_http_post(request: HttpRequest) -> HttpResponse {
    let message = match serde_json::from_slice::<Value>(&request.body) {
        Ok(message) => message,
        Err(error) => {
            return HttpResponse::json(
                400,
                "Bad Request",
                jsonrpc_error(Value::Null, -32700, format!("parse error: {error}")),
            );
        }
    };
    if !mcp_enabled() {
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        return HttpResponse::json(
            503,
            "Service Unavailable",
            jsonrpc_error(
                id,
                -32000,
                "MCP server is disabled. Enable it in Settings -> Security -> Enable MCP server.",
            ),
        );
    }
    match handle_message(message) {
        Some(response) => HttpResponse::json(200, "OK", response),
        None => HttpResponse::empty(202, "Accepted"),
    }
}

fn handle_message(message: Value) -> Option<Value> {
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_error(id, -32600, "missing method"));
    };

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": MCP_SERVER_NAME, "version": MCP_SERVER_VERSION }
        })),
        "initialized" | "notifications/initialized" => return None,
        "ping" => Ok(json!({})),
        "resources/list" => Ok(json!({ "resources": [] })),
        "prompts/list" => Ok(json!({ "prompts": [] })),
        "tools/list" => Ok(tools_list()),
        "tools/call" => handle_tool_call(message.get("params")),
        "shutdown" => Ok(json!({})),
        _ => Err(ProtocolError::new(
            -32601,
            format!("unsupported method '{method}'"),
        )),
    };

    Some(match result {
        Ok(value) => json!({ "jsonrpc": "2.0", "id": id, "result": value }),
        Err(error) => jsonrpc_error(id, error.code, error.message),
    })
}

fn tools_list() -> Value {
    json!({
        "tools": [
            tool_def(
                "open_desktop_session",
                "Open a RustDesk desktop session. Runs silently in the background without opening a GUI window by default (headless=true); pass headless=false to open a visible RustDesk window.",
                json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "headless": { "type": "boolean" }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "open_terminal_session",
                "Open a RustDesk terminal session and create terminal id 1. Runs silently in the background without opening a GUI window by default (headless=true).",
                json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "rows": { "type": "integer", "minimum": 1 },
                        "cols": { "type": "integer", "minimum": 1 },
                        "headless": { "type": "boolean" }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "terminal_input",
                "Send text to an open RustDesk terminal session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "terminalId": { "type": "integer" },
                        "data": { "type": "string" }
                    },
                    "required": ["session", "terminalId", "data"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "terminal_output",
                "Read cached output from an open RustDesk terminal session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "terminalId": { "type": "integer" },
                        "limit": { "type": "integer", "minimum": 1 }
                    },
                    "required": ["session", "terminalId"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "lock_remote_user_input",
                "Block the remote user's local keyboard and mouse input for the current desktop session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" }
                    },
                    "required": ["session"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "unlock_remote_user_input",
                "Restore the remote user's local keyboard and mouse input for the current desktop session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" }
                    },
                    "required": ["session"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "select_desktop_display",
                "Switch the current desktop session to a specific remote display index.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "display": { "type": "integer", "minimum": 0 }
                    },
                    "required": ["session", "display"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "input_password",
                "Provide the RustDesk connection password for a pending desktop, terminal, file transfer, or port forward session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "password": { "type": "string" }
                    },
                    "required": ["session", "password"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "get_desktop_frame",
                "Return one desktop frame as a PNG image for the selected display of a RustDesk desktop session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "display": { "type": "integer", "minimum": 0 }
                    },
                    "required": ["session"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "mouse_move",
                "Move the remote mouse for a desktop session while temporarily blocking user input.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "x": { "type": "integer", "minimum": 0 },
                        "y": { "type": "integer", "minimum": 0 }
                    },
                    "required": ["session", "x", "y"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "mouse_click",
                "Click the remote mouse for a desktop session while temporarily blocking user input.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "x": { "type": "integer", "minimum": 0 },
                        "y": { "type": "integer", "minimum": 0 },
                        "button": { "type": "string" },
                        "clicks": { "type": "integer", "minimum": 1 }
                    },
                    "required": ["session", "x", "y"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "keyboard_input",
                "Send text to the remote keyboard for a desktop session while temporarily blocking user input.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "text": { "type": "string" }
                    },
                    "required": ["session", "text"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "keyboard_hotkey",
                "Send a key chord such as Ctrl+V or Enter to the remote desktop session while temporarily blocking user input.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "keys": {
                            "type": "array",
                            "items": { "type": "string" },
                            "minItems": 1
                        }
                    },
                    "required": ["session", "keys"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "open_file_transfer_session",
                "Open a RustDesk file transfer session for a remote peer. Runs silently in the background without opening a GUI window by default (headless=true).",
                json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "headless": { "type": "boolean" }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "list_remote_dir",
                "List entries in a remote directory on an open RustDesk file transfer session. Omit path or pass an empty string to list the remote home directory.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "path": { "type": "string" },
                        "includeHidden": { "type": "boolean" }
                    },
                    "required": ["session"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "create_remote_dir",
                "Create a directory on the remote peer using an open RustDesk file transfer session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "path": { "type": "string" }
                    },
                    "required": ["session", "path"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "upload_path",
                "Upload a local file or directory (recursively, including empty subdirectories) to the remote peer over an open RustDesk file transfer session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "localPath": { "type": "string" },
                        "remotePath": { "type": "string" },
                        "includeHidden": { "type": "boolean" },
                        "overwrite": { "type": "string", "enum": ["overwrite", "skip"] },
                        "wait": { "type": "boolean" },
                        "timeoutSeconds": { "type": "integer", "minimum": 1, "maximum": 3600 }
                    },
                    "required": ["session", "localPath", "remotePath"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "download_path",
                "Download a remote file or directory (recursively, including empty subdirectories) to the local machine over an open RustDesk file transfer session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "remotePath": { "type": "string" },
                        "localPath": { "type": "string" },
                        "includeHidden": { "type": "boolean" },
                        "overwrite": { "type": "string", "enum": ["overwrite", "skip"] },
                        "wait": { "type": "boolean" },
                        "timeoutSeconds": { "type": "integer", "minimum": 1, "maximum": 3600 }
                    },
                    "required": ["session", "remotePath", "localPath"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "get_file_transfer_status",
                "Query the status and progress of an MCP-initiated file or folder transfer job.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "jobId": { "type": "integer" }
                    },
                    "required": ["session", "jobId"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "cancel_file_transfer",
                "Cancel an in-progress MCP-initiated file or folder transfer job.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "jobId": { "type": "integer" }
                    },
                    "required": ["session", "jobId"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "open_port_forward_session",
                "Open or reuse a RustDesk TCP tunnel (port forwarding) session for a remote peer. Runs silently in the background without opening a GUI window by default (headless=true).",
                json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "headless": { "type": "boolean" }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "list_port_forwards",
                "List configured TCP tunnel (port forwarding) rules on an open RustDesk port forward session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" }
                    },
                    "required": ["session"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "add_port_forward",
                "Create a local-to-remote TCP tunnel (port forward) mapping 127.0.0.1:localPort to remoteHost:remotePort via the remote peer.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "localPort": { "type": "integer", "minimum": 1, "maximum": 65535 },
                        "remoteHost": { "type": "string" },
                        "remotePort": { "type": "integer", "minimum": 1, "maximum": 65535 }
                    },
                    "required": ["session", "localPort", "remotePort"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "remove_port_forward",
                "Remove a TCP tunnel (port forward) rule by its localPort on an open RustDesk port forward session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "localPort": { "type": "integer", "minimum": 1, "maximum": 65535 }
                    },
                    "required": ["session", "localPort"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "list_peers",
                "List locally saved/recent, favorite, and discovered LAN RustDesk peers (ID, alias, hostname, username, platform; never exposes passwords).",
                json!({
                    "type": "object",
                    "properties": {
                        "includeLan": { "type": "boolean" }
                    },
                    "additionalProperties": false
                })
            ),
            tool_def(
                "list_sessions",
                "List all currently active RustDesk sessions (desktop, terminal, file transfer, port forward).",
                json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                })
            ),
            tool_def(
                "close_session",
                "Close an open RustDesk session by its MCP session handle or actual session UUID.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" }
                    },
                    "required": ["session"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "terminal_exec",
                "Execute a non-interactive command in an open RustDesk terminal session and wait for completion, returning the captured output and (for cmd.exe / POSIX shells) the exit code. Commands that read from stdin or prompt for input will time out. Only one terminal_exec may run per terminal at a time.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "terminalId": { "type": "integer" },
                        "command": { "type": "string" },
                        "timeoutSeconds": { "type": "integer", "minimum": 1, "maximum": 600 },
                        "limit": { "type": "integer", "minimum": 1 }
                    },
                    "required": ["session", "command"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "mouse_scroll",
                "Scroll the remote mouse wheel on a desktop session. deltaY/deltaX are wheel notches (one notch = one wheel click, clamped to -100..100); positive deltaY scrolls up, negative deltaY scrolls down. Provide both x and y to move the pointer first.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "deltaY": { "type": "integer", "minimum": -100, "maximum": 100 },
                        "deltaX": { "type": "integer", "minimum": -100, "maximum": 100 },
                        "x": { "type": "integer", "minimum": 0 },
                        "y": { "type": "integer", "minimum": 0 }
                    },
                    "required": ["session", "deltaY"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "mouse_drag",
                "Drag the remote mouse from (fromX, fromY) to (toX, toY) while holding a mouse button.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "fromX": { "type": "integer", "minimum": 0 },
                        "fromY": { "type": "integer", "minimum": 0 },
                        "toX": { "type": "integer", "minimum": 0 },
                        "toY": { "type": "integer", "minimum": 0 },
                        "button": { "type": "string" },
                        "steps": { "type": "integer", "minimum": 1, "maximum": 50 }
                    },
                    "required": ["session", "fromX", "fromY", "toX", "toY"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "delete_remote_path",
                "Delete a remote file or directory on an open RustDesk file transfer session. recursive=false deletes a file or an empty directory; recursive=true deletes a directory and everything below it.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "path": { "type": "string" },
                        "recursive": { "type": "boolean" }
                    },
                    "required": ["session", "path"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "rename_remote_path",
                "Rename a remote file or directory on an open RustDesk file transfer session. newName is the new entry name inside the same parent directory.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "path": { "type": "string" },
                        "newName": { "type": "string" }
                    },
                    "required": ["session", "path", "newName"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "send_ctrl_alt_del",
                "Send Ctrl+Alt+Del to a remote desktop session (useful for Windows lock/login screens).",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" }
                    },
                    "required": ["session"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "lock_remote_screen",
                "Lock the remote desktop screen.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" }
                    },
                    "required": ["session"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "toggle_privacy_mode",
                "Enable or disable privacy mode (black out the remote physical display) on a desktop session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "enabled": { "type": "boolean" },
                        "implKey": { "type": "string" }
                    },
                    "required": ["session", "enabled"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "elevate_session",
                "Request elevation (UAC / administrator privileges) on a remote desktop session. Provide both username and password for logon elevation, or omit both for direct elevation.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "username": { "type": "string" },
                        "password": { "type": "string" }
                    },
                    "required": ["session"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "change_resolution",
                "Change the resolution of a remote display on a desktop session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "display": { "type": "integer", "minimum": 0 },
                        "width": { "type": "integer", "minimum": 320 },
                        "height": { "type": "integer", "minimum": 240 }
                    },
                    "required": ["session", "display", "width", "height"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "toggle_virtual_display",
                "Enable or disable a virtual display on a remote desktop session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "index": { "type": "integer", "minimum": 0 },
                        "enabled": { "type": "boolean" }
                    },
                    "required": ["session", "index", "enabled"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "write_remote_clipboard",
                "Write plain UTF-8 text directly to the remote peer's clipboard over a desktop session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "text": { "type": "string" }
                    },
                    "required": ["session", "text"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "read_remote_clipboard",
                "Read the most recent text synced from the remote peer's clipboard on a desktop session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" }
                    },
                    "required": ["session"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "set_recording",
                "Start or stop local screen recording for a RustDesk desktop session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "enabled": { "type": "boolean" }
                    },
                    "required": ["session", "enabled"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "input_2fa",
                "Submit a 2FA verification code for a pending RustDesk session.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "code": { "type": "string" },
                        "trustThisDevice": { "type": "boolean" }
                    },
                    "required": ["session", "code"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "list_ssh_targets",
                "Read-only list of locally registered cross-tunnel SSH/SFTP targets from ssh_targets.toml (peerId, alias, remoteHost, remotePort, username, authType). Never exposes passwords or private keys.",
                json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                })
            ),
            tool_def(
                "peer_sftp_list",
                "List directory entries on an intranet Linux host reached directly over a RustDesk TCP tunnel (zero GUI, zero jump-host disk writes). Identifies file, dir, symlink, fifo, socket, and device types at protocol level.",
                json!({
                    "type": "object",
                    "properties": {
                        "target": { "type": "string" },
                        "peerId": { "type": "string" },
                        "remoteHost": { "type": "string" },
                        "remotePort": { "type": "integer", "minimum": 1, "maximum": 65535 },
                        "remotePath": { "type": "string" },
                        "includeHidden": { "type": "boolean" }
                    },
                    "required": ["remotePath"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "peer_sftp_download",
                "Stream a file directly from an intranet Linux host to the local machine over a RustDesk TCP tunnel (zero jump-host disk writes). Rejects fifo/socket/device special files immediately and verifies byte count and dual-end SHA-256.",
                json!({
                    "type": "object",
                    "properties": {
                        "target": { "type": "string" },
                        "peerId": { "type": "string" },
                        "remoteHost": { "type": "string" },
                        "remotePort": { "type": "integer", "minimum": 1, "maximum": 65535 },
                        "remotePath": { "type": "string" },
                        "localPath": { "type": "string" }
                    },
                    "required": ["remotePath", "localPath"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "peer_sftp_upload",
                "Atomically transfer a local file directly to an intranet Linux host over a RustDesk TCP tunnel via same-directory .part temp file, dual-end SHA-256 verification, and atomic rename. Refuses to overwrite hospital production config files (appsettings*.json, NLog.config, web.config, *.conf, .env, etc.) unless allowConfigOverwrite=true.",
                json!({
                    "type": "object",
                    "properties": {
                        "target": { "type": "string" },
                        "peerId": { "type": "string" },
                        "remoteHost": { "type": "string" },
                        "remotePort": { "type": "integer", "minimum": 1, "maximum": 65535 },
                        "localPath": { "type": "string" },
                        "remotePath": { "type": "string" },
                        "allowConfigOverwrite": { "type": "boolean" }
                    },
                    "required": ["localPath", "remotePath"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "peer_ssh_exec",
                "Execute a non-interactive command on an intranet Linux host over a RustDesk TCP tunnel. Defaults to mode='readonly' which blocks destructive/service-restart/mutating commands and restricts output redirections to /root/ops-stage-* or /tmp/ops-stage-*. Pass mode='ops' only after explicit user approval.",
                json!({
                    "type": "object",
                    "properties": {
                        "target": { "type": "string" },
                        "peerId": { "type": "string" },
                        "remoteHost": { "type": "string" },
                        "remotePort": { "type": "integer", "minimum": 1, "maximum": 65535 },
                        "command": { "type": "string" },
                        "mode": { "type": "string", "enum": ["readonly", "ops"] },
                        "timeoutSeconds": { "type": "integer", "minimum": 1, "maximum": 600 },
                        "maxOutputBytes": { "type": "integer", "minimum": 1024, "maximum": 2097152 }
                    },
                    "required": ["command"],
                    "additionalProperties": false
                })
            )
        ]
    })
}

fn tool_def(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema
    })
}

fn handle_tool_call(params: Option<&Value>) -> Result<Value, ProtocolError> {
    let params = params
        .and_then(Value::as_object)
        .ok_or_else(|| ProtocolError::new(-32602, "tools/call params must be an object"))?;
    let name = required_str(params, "name")?;
    let empty = Map::new();
    let args = params
        .get("arguments")
        .and_then(Value::as_object)
        .unwrap_or(&empty);

    Ok(match name {
        "open_desktop_session" => tool_payload_result(open_desktop_session(
            required_str(args, "id")?,
            optional_bool(args, "headless")?.unwrap_or(true),
        )),
        "open_terminal_session" => tool_payload_result(open_terminal_session(
            required_str(args, "id")?,
            optional_u32(args, "rows")?.unwrap_or(30),
            optional_u32(args, "cols")?.unwrap_or(120),
            optional_bool(args, "headless")?.unwrap_or(true),
        )),
        "terminal_input" => tool_payload_result(terminal_input(
            required_str(args, "session")?,
            required_i32(args, "terminalId")?,
            required_str(args, "data")?,
        )),
        "terminal_output" => tool_payload_result(terminal_output(
            required_str(args, "session")?,
            required_i32(args, "terminalId")?,
            optional_u32(args, "limit")?.unwrap_or(8192) as usize,
        )),
        "lock_remote_user_input" => tool_payload_result(lock_remote_user_input(required_str(args, "session")?)),
        "unlock_remote_user_input" => tool_payload_result(unlock_remote_user_input(required_str(args, "session")?)),
        "select_desktop_display" => tool_payload_result(select_desktop_display(
            required_str(args, "session")?,
            required_u32(args, "display")? as usize,
        )),
        "input_password" => tool_payload_result(input_password(
            required_str(args, "session")?,
            required_str(args, "password")?,
        )),
        "get_desktop_frame" => get_desktop_frame_response(
            required_str(args, "session")?,
            optional_u32(args, "display")?.map(|value| value as usize),
        ),
        "mouse_move" => tool_payload_result(mouse_move(
            required_str(args, "session")?,
            coordinate(required_u32(args, "x")?, "x")?,
            coordinate(required_u32(args, "y")?, "y")?,
        )),
        "mouse_click" => tool_payload_result(mouse_click(
            required_str(args, "session")?,
            coordinate(required_u32(args, "x")?, "x")?,
            coordinate(required_u32(args, "y")?, "y")?,
            args.get("button")
                .and_then(Value::as_str)
                .unwrap_or("left"),
            args.get("clicks")
                .and_then(Value::as_u64)
                .unwrap_or(1)
                .max(1) as u32,
        )),
        "keyboard_input" => tool_payload_result(keyboard_input(
            required_str(args, "session")?,
            required_str(args, "text")?,
        )),
        "keyboard_hotkey" => {
            let keys = required_string_array(args, "keys")?;
            tool_payload_result(keyboard_hotkey(
                required_str(args, "session")?,
                &keys,
            ))
        }
        "open_file_transfer_session" => tool_payload_result(open_file_transfer_session(
            required_str(args, "id")?,
            optional_bool(args, "headless")?.unwrap_or(true),
        )),
        "list_remote_dir" => tool_payload_result(list_remote_dir(
            required_str(args, "session")?,
            optional_str(args, "path")?.unwrap_or(""),
            optional_bool(args, "includeHidden")?.unwrap_or(true),
        )),
        "create_remote_dir" => tool_payload_result(create_remote_dir(
            required_str(args, "session")?,
            required_str(args, "path")?,
        )),
        "upload_path" => tool_payload_result(upload_path(
            required_str(args, "session")?,
            required_str(args, "localPath")?,
            required_str(args, "remotePath")?,
            optional_bool(args, "includeHidden")?.unwrap_or(true),
            parse_overwrite_policy(optional_str(args, "overwrite")?)?,
            optional_bool(args, "wait")?.unwrap_or(true),
            optional_u32(args, "timeoutSeconds")?
                .unwrap_or(FILE_TRANSFER_DEFAULT_TIMEOUT_SECS)
                .clamp(1, FILE_TRANSFER_MAX_TIMEOUT_SECS),
        )),
        "download_path" => tool_payload_result(download_path(
            required_str(args, "session")?,
            required_str(args, "remotePath")?,
            required_str(args, "localPath")?,
            optional_bool(args, "includeHidden")?.unwrap_or(true),
            parse_overwrite_policy(optional_str(args, "overwrite")?)?,
            optional_bool(args, "wait")?.unwrap_or(true),
            optional_u32(args, "timeoutSeconds")?
                .unwrap_or(FILE_TRANSFER_DEFAULT_TIMEOUT_SECS)
                .clamp(1, FILE_TRANSFER_MAX_TIMEOUT_SECS),
        )),
        "get_file_transfer_status" => tool_payload_result(get_file_transfer_status(
            required_str(args, "session")?,
            required_i32(args, "jobId")?,
        )),
        "cancel_file_transfer" => tool_payload_result(cancel_file_transfer(
            required_str(args, "session")?,
            required_i32(args, "jobId")?,
        )),
        "open_port_forward_session" => tool_payload_result(open_port_forward_session(
            required_str(args, "id")?,
            optional_bool(args, "headless")?.unwrap_or(true),
        )),
        "list_port_forwards" => {
            tool_payload_result(list_port_forwards(required_str(args, "session")?))
        }
        "add_port_forward" => tool_payload_result(add_port_forward(
            required_str(args, "session")?,
            required_port(args, "localPort")?,
            optional_str(args, "remoteHost")?.unwrap_or("localhost"),
            required_port(args, "remotePort")?,
        )),
        "remove_port_forward" => tool_payload_result(remove_port_forward(
            required_str(args, "session")?,
            required_port(args, "localPort")?,
        )),
        "list_peers" => tool_payload_result(list_peers(
            optional_bool(args, "includeLan")?.unwrap_or(false),
        )),
        "list_sessions" => tool_payload_result(list_sessions()),
        "close_session" => tool_payload_result(close_session(required_str(args, "session")?)),
        "terminal_exec" => tool_payload_result(terminal_exec(
            required_str(args, "session")?,
            optional_i32(args, "terminalId")?.unwrap_or(1),
            required_str(args, "command")?,
            optional_u32(args, "timeoutSeconds")?
                .unwrap_or(30)
                .clamp(1, 600),
            optional_u32(args, "limit")?.unwrap_or(32768) as usize,
        )),
        "mouse_scroll" => tool_payload_result(mouse_scroll(
            required_str(args, "session")?,
            required_i32(args, "deltaY")?,
            optional_i32(args, "deltaX")?.unwrap_or(0),
            optional_u32(args, "x")?
                .map(|value| coordinate(value, "x"))
                .transpose()?,
            optional_u32(args, "y")?
                .map(|value| coordinate(value, "y"))
                .transpose()?,
        )),
        "mouse_drag" => tool_payload_result(mouse_drag(
            required_str(args, "session")?,
            coordinate(required_u32(args, "fromX")?, "fromX")?,
            coordinate(required_u32(args, "fromY")?, "fromY")?,
            coordinate(required_u32(args, "toX")?, "toX")?,
            coordinate(required_u32(args, "toY")?, "toY")?,
            optional_str(args, "button")?.unwrap_or("left"),
            optional_u32(args, "steps")?.unwrap_or(8).clamp(1, 50),
        )),
        "delete_remote_path" => tool_payload_result(delete_remote_path(
            required_str(args, "session")?,
            required_str(args, "path")?,
            optional_bool(args, "recursive")?.unwrap_or(false),
        )),
        "rename_remote_path" => tool_payload_result(rename_remote_path(
            required_str(args, "session")?,
            required_str(args, "path")?,
            required_str(args, "newName")?,
        )),
        "send_ctrl_alt_del" => {
            tool_payload_result(send_ctrl_alt_del(required_str(args, "session")?))
        }
        "lock_remote_screen" => {
            tool_payload_result(lock_remote_screen(required_str(args, "session")?))
        }
        "toggle_privacy_mode" => tool_payload_result(toggle_privacy_mode(
            required_str(args, "session")?,
            required_bool(args, "enabled")?,
            optional_str(args, "implKey")?.unwrap_or(""),
        )),
        "elevate_session" => tool_payload_result(elevate_session(
            required_str(args, "session")?,
            optional_str(args, "username")?,
            optional_str(args, "password")?,
        )),
        "change_resolution" => tool_payload_result(change_resolution(
            required_str(args, "session")?,
            required_i32(args, "display")?,
            required_i32(args, "width")?,
            required_i32(args, "height")?,
        )),
        "toggle_virtual_display" => tool_payload_result(toggle_virtual_display(
            required_str(args, "session")?,
            required_i32(args, "index")?,
            required_bool(args, "enabled")?,
        )),
        "write_remote_clipboard" => tool_payload_result(write_remote_clipboard(
            required_str(args, "session")?,
            required_str(args, "text")?,
        )),
        "read_remote_clipboard" => {
            tool_payload_result(read_remote_clipboard(required_str(args, "session")?))
        }
        "set_recording" => tool_payload_result(set_recording(
            required_str(args, "session")?,
            required_bool(args, "enabled")?,
        )),
        "input_2fa" => tool_payload_result(input_2fa(
            required_str(args, "session")?,
            required_str(args, "code")?,
            optional_bool(args, "trustThisDevice")?.unwrap_or(false),
        )),
        "list_ssh_targets" => tool_payload_result(
            ensure_mcp_enabled().and_then(|()| crate::ssh_tunnel::mcp_list_ssh_targets()),
        ),
        "peer_sftp_list" => {
            let target = optional_str(args, "target")?;
            let peer_id = optional_str(args, "peerId")?;
            let remote_host = optional_str(args, "remoteHost")?;
            let remote_port = optional_port_u16(args, "remotePort")?;
            let remote_path = required_str(args, "remotePath")?;
            let include_hidden = optional_bool(args, "includeHidden")?.unwrap_or(true);
            tool_payload_result(ensure_mcp_enabled().and_then(|()| {
                crate::ssh_tunnel::mcp_peer_sftp_list(
                    target,
                    peer_id,
                    remote_host,
                    remote_port,
                    remote_path,
                    include_hidden,
                )
            }))
        }
        "peer_sftp_download" => {
            let target = optional_str(args, "target")?;
            let peer_id = optional_str(args, "peerId")?;
            let remote_host = optional_str(args, "remoteHost")?;
            let remote_port = optional_port_u16(args, "remotePort")?;
            let remote_path = required_str(args, "remotePath")?;
            let local_path = required_str(args, "localPath")?;
            tool_payload_result(ensure_mcp_enabled().and_then(|()| {
                crate::ssh_tunnel::mcp_peer_sftp_download(
                    target,
                    peer_id,
                    remote_host,
                    remote_port,
                    remote_path,
                    local_path,
                )
            }))
        }
        "peer_sftp_upload" => {
            let target = optional_str(args, "target")?;
            let peer_id = optional_str(args, "peerId")?;
            let remote_host = optional_str(args, "remoteHost")?;
            let remote_port = optional_port_u16(args, "remotePort")?;
            let local_path = required_str(args, "localPath")?;
            let remote_path = required_str(args, "remotePath")?;
            let allow_config_overwrite =
                optional_bool(args, "allowConfigOverwrite")?.unwrap_or(false);
            tool_payload_result(ensure_mcp_enabled().and_then(|()| {
                crate::ssh_tunnel::mcp_peer_sftp_upload(
                    target,
                    peer_id,
                    remote_host,
                    remote_port,
                    local_path,
                    remote_path,
                    allow_config_overwrite,
                )
            }))
        }
        "peer_ssh_exec" => {
            let target = optional_str(args, "target")?;
            let peer_id = optional_str(args, "peerId")?;
            let remote_host = optional_str(args, "remoteHost")?;
            let remote_port = optional_port_u16(args, "remotePort")?;
            let command = required_str(args, "command")?;
            let mode = optional_str(args, "mode")?.unwrap_or("readonly");
            let timeout_seconds = optional_u32(args, "timeoutSeconds")?;
            let max_output_bytes = optional_u32(args, "maxOutputBytes")?.map(|v| v as usize);
            tool_payload_result(ensure_mcp_enabled().and_then(|()| {
                crate::ssh_tunnel::mcp_peer_ssh_exec(
                    target,
                    peer_id,
                    remote_host,
                    remote_port,
                    command,
                    mode,
                    timeout_seconds,
                    max_output_bytes,
                )
            }))
        }
        _ => {
            return Err(ProtocolError::new(
                -32601,
                format!("unknown tool '{name}'"),
            ))
        }
    })
}

fn tool_payload_result(result: Result<Value, String>) -> Value {
    match result {
        Ok(value) => tool_success(value),
        Err(error) => tool_error(error),
    }
}

fn tool_success(value: Value) -> Value {
    let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": value
    })
}

fn tool_success_with_image(
    value: Value,
    summary: impl Into<String>,
    mime_type: &str,
    bytes: &[u8],
) -> Value {
    json!({
        "content": [
            { "type": "text", "text": summary.into() },
            {
                "type": "image",
                "mimeType": mime_type,
                "data": STANDARD.encode(bytes)
            }
        ],
        "structuredContent": value
    })
}

fn tool_error(message: impl Into<String>) -> Value {
    let message = message.into();
    json!({
        "content": [{ "type": "text", "text": message.clone() }],
        "structuredContent": {
            "success": false,
            "error": message.clone()
        },
        "isError": true
    })
}

fn jsonrpc_error(id: Value, code: i32, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn start_headless_session(peer_id: &str, conn_type: ConnType) -> Result<SessionID, String> {
    let session_id = SessionID::new_v4();
    flutter::session_add(
        &session_id,
        peer_id,
        conn_type == ConnType::FILE_TRANSFER,
        false,
        conn_type == ConnType::PORT_FORWARD,
        false,
        conn_type == ConnType::TERMINAL,
        "",
        false,
        String::new(),
        false,
        None,
    )
    .map_err(|error| format!("failed to add headless session for '{peer_id}': {error}"))?;
    if let Err(error) = flutter::session_start_headless(&session_id, peer_id) {
        flutter_ffi::session_close(session_id);
        return Err(format!(
            "failed to start headless session for '{peer_id}': {error}"
        ));
    }
    Ok(session_id)
}

fn open_desktop_session(peer_id: &str, headless: bool) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    clear_local_input_lock_for_peer(peer_id);

    if let Some(snapshot) = latest_desktop_session(peer_id) {
        let session_handle = new_desktop_session_handle(peer_id, Some(snapshot.session_id));
        let connected = snapshot.width > 0 && snapshot.height > 0;
        let needs_password = !connected;
        return Ok(json!({
            "success": true,
            "session": session_handle,
            "actualSession": snapshot.session_id.to_string(),
            "peerId": peer_id,
            "headless": snapshot.headless,
            "connected": connected,
            "needsPassword": needs_password,
            "display": snapshot.display,
            "displays": displays_json(&snapshot.displays)
        }));
    }

    let snapshot = if headless {
        let session_id = start_headless_session(peer_id, ConnType::DEFAULT_CONN)?;
        let _ = wait_for_session_ready(session_id, Duration::from_secs(3));
        session_snapshot(session_id)
            .ok_or_else(|| format!("RustDesk did not open a headless desktop session for '{peer_id}'"))?
    } else {
        let before = desktop_session_ids(peer_id);
        crate::run_me(vec!["--connect", peer_id]).map_err(|error| {
            format!("failed to launch the RustDesk desktop connection for '{peer_id}': {error}")
        })?;

        wait_for_desktop_session(peer_id, &before, SESSION_OPEN_TIMEOUT)
            .or_else(|| latest_desktop_session(peer_id))
            .ok_or_else(|| format!("RustDesk did not open a desktop session for '{peer_id}'"))?
    };
    let session_handle = new_desktop_session_handle(peer_id, Some(snapshot.session_id));

    let connected = snapshot.width > 0 && snapshot.height > 0;
    let needs_password = if connected {
        false
    } else {
        flutter_ffi::session_get_remember(snapshot.session_id)
            .map(|remember| !remember)
            .unwrap_or(true)
    };

    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": snapshot.session_id.to_string(),
        "peerId": peer_id,
        "headless": snapshot.headless,
        "connected": connected,
        "needsPassword": needs_password,
        "display": snapshot.display,
        "displays": displays_json(&snapshot.displays)
    }))
}

fn input_password(session_handle: &str, password: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_any(session_handle)?;
    let session = any_session(session_handle)?;
    let conn_type = session.lc.read().unwrap().conn_type;
    session.queue_password(password.to_string());
    if session.has_login_challenge() {
        flutter_ffi::session_login(
            session_id,
            String::new(),
            String::new(),
            password.to_string(),
            false,
        );
    }
    if conn_type == ConnType::PORT_FORWARD {
        // Port forward sessions only authenticate when a local TCP connection is accepted.
        let snapshot = session_snapshot(session_id);
        return Ok(json!({
            "success": true,
            "session": session_handle,
            "actualSession": session_id.to_string(),
            "connected": snapshot.as_ref().map(|snapshot| snapshot.peer_ready).unwrap_or(false),
            "note": "Port forward sessions authenticate when a local connection is accepted; the password is used for the next forwarded connection."
        }));
    }
    let connected = wait_for_session_ready(session_id, SESSION_READY_TIMEOUT);
    let terminal_opened = connected && flush_pending_terminal_open(session_id);
    let snapshot = session_snapshot(session_id);

    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "connected": connected,
        "terminalOpened": terminal_opened,
        "display": snapshot.as_ref().map(|snapshot| snapshot.display).unwrap_or_default(),
        "displays": snapshot
            .as_ref()
            .map(|snapshot| displays_json(&snapshot.displays))
            .unwrap_or_else(|| json!([]))
    }))
}

fn open_terminal_session(
    peer_id: &str,
    rows: u32,
    cols: u32,
    headless: bool,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    clear_local_input_lock_for_peer(peer_id);

    let terminal_id = 1;
    let rows = rows.max(10);
    let cols = cols.max(20);

    // P2-7: Reuse an already-connected terminal session matching the requested headless mode,
    // and ensure terminal 1 is explicitly opened with the requested dimensions.
    if let Some(snapshot) = latest_terminal_session(peer_id) {
        if snapshot.peer_ready && snapshot.headless == headless {
            let session_handle =
                new_session_handle(peer_id, ConnType::TERMINAL, Some(snapshot.session_id));
            clear_terminal_output(snapshot.session_id, terminal_id);
            flutter_ffi::session_open_terminal(snapshot.session_id, terminal_id, rows, cols);
            return Ok(json!({
                "success": true,
                "session": session_handle,
                "actualSession": snapshot.session_id.to_string(),
                "peerId": peer_id,
                "headless": snapshot.headless,
                "terminalId": terminal_id,
                "connected": true,
                "terminalOpened": true,
                "needsPassword": false,
                "reused": true,
                "rows": rows,
                "cols": cols
            }));
        }
    }

    let max_attempts = if headless { 2 } else { 1 };
    let mut last_error: Option<String> = None;

    for attempt in 0..max_attempts {
        let before_err_seq = current_session_error_seq();
        let snapshot = if headless {
            let session_id = start_headless_session(peer_id, ConnType::TERMINAL)?;
            session_snapshot(session_id).ok_or_else(|| {
                format!("RustDesk did not open a headless terminal session for '{peer_id}'")
            })?
        } else {
            let before = terminal_session_ids(peer_id);
            crate::run_me(vec!["--terminal", peer_id]).map_err(|error| {
                format!("failed to launch the RustDesk terminal connection for '{peer_id}': {error}")
            })?;

            wait_for_terminal_session(peer_id, &before, SESSION_OPEN_TIMEOUT)
                .or_else(|| latest_terminal_session(peer_id))
                .ok_or_else(|| format!("RustDesk did not open a terminal session for '{peer_id}'"))?
        };

        let needs_password = flutter_ffi::session_get_remember(snapshot.session_id)
            .map(|remember| !remember)
            .unwrap_or(true);
        clear_terminal_output(snapshot.session_id, terminal_id);

        // `OpenTerminal` is dropped by the peer until the connection is authenticated, so only
        // send it once the session is ready; otherwise defer it until input_password/input_2fa.
        let ready_timeout = if needs_password {
            Duration::from_secs(3)
        } else {
            SESSION_READY_TIMEOUT
        };

        match wait_for_session_ready_outcome(snapshot.session_id, before_err_seq, ready_timeout) {
            SessionWaitOutcome::Ready => {
                let session_handle =
                    new_session_handle(peer_id, ConnType::TERMINAL, Some(snapshot.session_id));
                flutter_ffi::session_open_terminal(snapshot.session_id, terminal_id, rows, cols);
                return Ok(json!({
                    "success": true,
                    "session": session_handle,
                    "actualSession": snapshot.session_id.to_string(),
                    "peerId": peer_id,
                    "headless": snapshot.headless,
                    "terminalId": terminal_id,
                    "connected": true,
                    "terminalOpened": true,
                    "needsPassword": false,
                    "attempts": attempt + 1,
                    "rows": rows,
                    "cols": cols
                }));
            }
            SessionWaitOutcome::Unsupported(reason) => {
                if headless {
                    flutter_ffi::session_close(snapshot.session_id);
                }
                return Err(format!(
                    "Remote terminal is not supported by peer '{peer_id}': {reason}. Upgrade the remote RustDesk client to >= 1.4.1 (and enable terminal access), or use peer_ssh_exec / open_port_forward_session instead."
                ));
            }
            SessionWaitOutcome::Error(reason) => {
                if headless {
                    flutter_ffi::session_close(snapshot.session_id);
                }
                last_error = Some(reason);
                if attempt + 1 < max_attempts {
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }
                return Err(format!(
                    "Failed to open terminal session for peer '{peer_id}' after {} attempt(s): {}",
                    attempt + 1,
                    last_error.unwrap_or_else(|| "connection error".to_string())
                ));
            }
            SessionWaitOutcome::TimedOut => {
                if !needs_password && headless && attempt + 1 < max_attempts {
                    // Cold-start transient timeout: close dead headless session and retry once.
                    flutter_ffi::session_close(snapshot.session_id);
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }
                let session_handle =
                    new_session_handle(peer_id, ConnType::TERMINAL, Some(snapshot.session_id));
                let pending = PENDING_TERMINAL_OPENS.get_or_init(|| Mutex::new(HashMap::new()));
                lock_or_recover(pending).insert(snapshot.session_id, (terminal_id, rows, cols));
                return Ok(json!({
                    "success": true,
                    "session": session_handle,
                    "actualSession": snapshot.session_id.to_string(),
                    "peerId": peer_id,
                    "headless": snapshot.headless,
                    "terminalId": terminal_id,
                    "connected": false,
                    "terminalOpened": false,
                    "needsPassword": needs_password,
                    "attempts": attempt + 1,
                    "rows": rows,
                    "cols": cols
                }));
            }
        }
    }

    Err(format!(
        "Failed to open terminal session for peer '{peer_id}': {}",
        last_error.unwrap_or_else(|| "timed out waiting for peer handshake".to_string())
    ))
}

/// Opens a terminal that was requested before the session finished authenticating.
fn flush_pending_terminal_open(session_id: SessionID) -> bool {
    let Some(pending) = PENDING_TERMINAL_OPENS.get() else {
        return false;
    };
    let entry = lock_or_recover(pending).remove(&session_id);
    match entry {
        Some((terminal_id, rows, cols)) => {
            flutter_ffi::session_open_terminal(session_id, terminal_id, rows, cols);
            true
        }
        None => false,
    }
}

/// Sends a deferred `OpenTerminal` once the session has become ready on its own (e.g. a
/// remembered password that took longer than the initial wait).
fn open_pending_terminal_if_ready(session_id: SessionID) {
    let has_pending = PENDING_TERMINAL_OPENS
        .get()
        .map(|pending| lock_or_recover(pending).contains_key(&session_id))
        .unwrap_or(false);
    if has_pending
        && wait_for_session_ready(session_id, Duration::from_secs(1))
        && flush_pending_terminal_open(session_id)
    {
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn terminal_input(session_handle: &str, terminal_id: i32, data: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_terminal_session_id(session_handle)?;
    open_pending_terminal_if_ready(session_id);
    let session = flutter::sessions::get_session_by_session_id(&session_id)
        .ok_or_else(|| format!("unknown terminal session '{session_handle}'"))?;
    let (data, submit) = normalize_terminal_input(session.peer_platform(), data);
    clear_terminal_output(session_id, terminal_id);
    flutter_ffi::session_send_terminal_input(session_id, terminal_id, data.clone());
    if submit {
        let submit_session_id = session_id;
        let submit_terminal_id = terminal_id;
        let _ = std::thread::Builder::new()
            .name("rustdesk-mcp-terminal-submit".to_string())
            .spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                flutter_ffi::session_send_terminal_input(
                    submit_session_id,
                    submit_terminal_id,
                    "\r".to_string(),
                );
            });
    }
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "terminalId": terminal_id,
        "chars": data.chars().count() + if submit { 1 } else { 0 }
    }))
}

fn terminal_output(session_handle: &str, terminal_id: i32, limit: usize) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_terminal_session_id(session_handle)?;
    let raw_output = cached_terminal_output(session_id, terminal_id, limit);
    let output = strip_terminal_ansi(&raw_output);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "terminalId": terminal_id,
        "output": output,
        "rawOutput": raw_output
    }))
}

fn lock_remote_user_input(session_handle: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let state = lock_or_recover(desktop_session_registry())
        .get(session_handle)
        .cloned()
        .ok_or_else(|| format!("unknown desktop session '{session_handle}'"))?;
    set_local_input_lock_for_peer(&state.peer_id, true);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "peerId": state.peer_id,
        "locked": true
    }))
}

fn unlock_remote_user_input(session_handle: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let state = lock_or_recover(desktop_session_registry())
        .get(session_handle)
        .cloned()
        .ok_or_else(|| format!("unknown desktop session '{session_handle}'"))?;
    set_local_input_lock_for_peer(&state.peer_id, false);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "peerId": state.peer_id,
        "locked": false
    }))
}

fn select_desktop_display(session_handle: &str, display: usize) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let snapshot = session_snapshot(session_id)
        .ok_or_else(|| format!("unknown desktop session '{session_handle}'"))?;
    if !snapshot.displays.iter().any(|item| item.index == display) {
        return Err(format!(
            "display {} is not available for desktop session '{}'",
            display, session_handle
        ));
    }
    flutter_ffi::session_switch_display(true, session_id, vec![display as i32]);
    let updated = wait_for_display_switch(session_handle, display, Duration::from_secs(5))
        .unwrap_or(snapshot);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": updated.session_id.to_string(),
        "display": updated.display,
        "displays": displays_json(&updated.displays)
    }))
}

fn get_desktop_frame_response(
    session_handle: &str,
    requested_display: Option<usize>,
) -> Value {
    let result = get_desktop_frame(session_handle, requested_display);
    match result {
        Ok((payload, png, summary)) => tool_success_with_image(payload, summary, "image/png", &png),
        Err(error) => tool_error(error),
    }
}

fn get_desktop_frame(
    session_handle: &str,
    requested_display: Option<usize>,
) -> Result<(Value, Vec<u8>, String), String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let _session = desktop_session(session_handle)?;
    let snapshot = session_snapshot(session_id)
        .ok_or_else(|| format!("unknown desktop session '{session_handle}'"))?;
    let display = requested_display.unwrap_or(snapshot.display);
    if !snapshot.displays.iter().any(|item| item.index == display) {
        return Err(format!(
            "display {display} is not available for desktop session '{session_id}'"
        ));
    }
    let frame = wait_for_frame(session_id, display, FRAME_WAIT_TIMEOUT).ok_or_else(|| {
        format!("no desktop frame is ready yet for session '{session_id}' display {display}")
    })?;
    let png = encode_png(frame.width, frame.height, &frame.rgba)?;
    let payload = json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "display": frame.display,
        "width": frame.width,
        "height": frame.height,
        "displays": displays_json(&snapshot.displays)
    });
    let summary = format!(
        "desktop frame for session {} display {} ({}x{})",
        session_handle, frame.display, frame.width, frame.height
    );
    Ok((payload, png, summary))
}

fn mouse_move(session_handle: &str, x: i32, y: i32) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = desktop_session(session_handle)?;
    session.send_mouse_agent(MOUSE_TYPE_MOVE, x, y, false, false, false, false);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "x": x,
        "y": y
    }))
}

fn mouse_click(
    session_handle: &str,
    x: i32,
    y: i32,
    button: &str,
    clicks: u32,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = desktop_session(session_handle)?;
    let button_mask = mouse_button_mask(button)?;
    session.send_mouse_agent(MOUSE_TYPE_MOVE, x, y, false, false, false, false);
    for _ in 0..clicks.max(1) {
        session.send_mouse_agent(
            button_mask << 3 | MOUSE_TYPE_DOWN,
            x,
            y,
            false,
            false,
            false,
            false,
        );
        session.send_mouse_agent(
            button_mask << 3 | MOUSE_TYPE_UP,
            x,
            y,
            false,
            false,
            false,
            false,
        );
    }
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "x": x,
        "y": y,
        "button": button,
        "clicks": clicks.max(1)
    }))
}

fn keyboard_input(session_handle: &str, text: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = desktop_session(session_handle)?;
    let mut key_event = KeyEvent::new();
    key_event.mode = KeyboardMode::Legacy.into();
    key_event.press = true;
    key_event.set_seq(text.to_string());
    session.send_key_event_agent(&key_event);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "chars": text.chars().count()
    }))
}

fn keyboard_hotkey(session_handle: &str, keys: &[String]) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = desktop_session(session_handle)?;
    let hotkey = Hotkey::parse(keys)?;
    with_agent_input_bypass(|| -> Result<(), String> {
        let keyboard_mode = session.get_keyboard_mode();
        for modifier in &hotkey.modifiers {
            let key = modifier_rdev_key(*modifier)
                .ok_or_else(|| format!("unsupported modifier '{modifier:?}'"))?;
            let usb_hid = rdev::usb_hid_keycode_from_key(key)
                .ok_or_else(|| format!("missing usb hid mapping for modifier '{modifier:?}'"))?
                as i32;
            session.handle_flutter_key_event(&keyboard_mode, "", usb_hid, 0, true);
        }

        if let Some(target) = hotkey.target {
            match target {
                HotkeyTarget::Control(control_key) => {
                    let key = control_rdev_key(control_key)
                        .ok_or_else(|| format!("unsupported control key '{control_key:?}'"))?;
                    let usb_hid = rdev::usb_hid_keycode_from_key(key)
                        .ok_or_else(|| {
                            format!("missing usb hid mapping for control key '{control_key:?}'")
                        })? as i32;
                    session.handle_flutter_key_event(&keyboard_mode, "", usb_hid, 0, true);
                    session.handle_flutter_key_event(&keyboard_mode, "", usb_hid, 0, false);
                }
                HotkeyTarget::Seq(seq) => {
                    let ch = seq
                        .chars()
                        .next()
                        .ok_or_else(|| "empty hotkey sequence".to_string())?;
                    let key = char_rdev_key(ch)
                        .ok_or_else(|| format!("unsupported hotkey key '{seq}'"))?;
                    let usb_hid = rdev::usb_hid_keycode_from_key(key)
                        .ok_or_else(|| format!("missing usb hid mapping for key '{seq}'"))?
                        as i32;
                    session.handle_flutter_key_event(
                        &keyboard_mode,
                        &ch.to_string(),
                        usb_hid,
                        0,
                        true,
                    );
                    session.handle_flutter_key_event(
                        &keyboard_mode,
                        &ch.to_string(),
                        usb_hid,
                        0,
                        false,
                    );
                }
            }
        }

        for modifier in hotkey.modifiers.iter().rev() {
            let key = modifier_rdev_key(*modifier)
                .ok_or_else(|| format!("unsupported modifier '{modifier:?}'"))?;
            let usb_hid = rdev::usb_hid_keycode_from_key(key)
                .ok_or_else(|| format!("missing usb hid mapping for modifier '{modifier:?}'"))?
                as i32;
            session.handle_flutter_key_event(&keyboard_mode, "", usb_hid, 0, false);
        }
        Ok(())
    })?;
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "keys": keys
    }))
}

fn mcp_enabled() -> bool {
    if MCP_HEADLESS_FORCE_ENABLED.load(Ordering::Relaxed) {
        return true;
    }
    let value = LocalConfig::get_option(MCP_ENABLE_OPTION);
    if value.is_empty() {
        LocalConfig::get_option(MCP_ENABLE_OPTION_LEGACY) == "Y"
    } else {
        value == "Y"
    }
}

fn ensure_mcp_enabled() -> Result<(), String> {
    if mcp_enabled() {
        Ok(())
    } else {
        Err("MCP server is disabled. Enable it in Settings -> Security -> Enable MCP server."
            .to_string())
    }
}

fn desktop_session(session_handle: &str) -> Result<FlutterSession, String> {
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = flutter::sessions::get_session_by_session_id(&session_id)
        .ok_or_else(|| format!("unknown desktop session '{session_handle}'"))?;
    let conn_type = session.lc.read().unwrap().conn_type;
    if conn_type != ConnType::DEFAULT_CONN {
        return Err(format!("session '{session_handle}' is not a desktop session"));
    }
    Ok(session)
}

fn desktop_session_ids(peer_id: &str) -> HashSet<SessionID> {
    desktop_snapshots(peer_id)
        .into_iter()
        .map(|snapshot| snapshot.session_id)
        .collect()
}

fn latest_desktop_session(peer_id: &str) -> Option<AgentBridgeSessionSnapshot> {
    let snapshots = desktop_snapshots(peer_id);
    if snapshots.is_empty() {
        return None;
    }
    snapshots
        .into_iter()
        .max_by_key(|snapshot| {
            cached_frame_timestamp(snapshot.session_id, snapshot.display).unwrap_or(0)
        })
}

fn terminal_session_ids(peer_id: &str) -> HashSet<SessionID> {
    terminal_snapshots(peer_id)
        .into_iter()
        .map(|snapshot| snapshot.session_id)
        .collect()
}

fn latest_terminal_session(peer_id: &str) -> Option<AgentBridgeSessionSnapshot> {
    terminal_snapshots(peer_id)
        .into_iter()
        .max_by_key(|snapshot| snapshot.session_id)
}

fn new_desktop_session_handle(peer_id: &str, actual_session: Option<SessionID>) -> String {
    new_session_handle(peer_id, ConnType::DEFAULT_CONN, actual_session)
}

fn new_session_handle(
    peer_id: &str,
    conn_type: ConnType,
    actual_session: Option<SessionID>,
) -> String {
    let mut registry = lock_or_recover(desktop_session_registry());
    // Reuse the handle already minted for this exact session so repeated open_* calls do not
    // grow the registry without bound.
    if actual_session.is_some() {
        if let Some((handle, _)) = registry.iter().find(|(_, entry)| {
            entry.peer_id == peer_id
                && entry.conn_type == conn_type
                && entry.last_actual_session == actual_session
        }) {
            return handle.clone();
        }
    }
    let handle = SessionID::new_v4().to_string();
    registry.insert(
        handle.clone(),
        DesktopSessionHandle {
            peer_id: peer_id.to_string(),
            conn_type,
            last_actual_session: actual_session,
        },
    );
    handle
}

fn resolve_actual_session_id(session_handle: &str) -> Result<SessionID, String> {
    if let Ok(session_id) = SessionID::from_str(session_handle) {
        if let Some(session) = flutter::sessions::get_session_by_session_id(&session_id) {
            if session.lc.read().unwrap().conn_type == ConnType::DEFAULT_CONN {
                return Ok(session_id);
            }
        }
    }

    let state = lock_or_recover(desktop_session_registry())
        .get(session_handle)
        .cloned()
        .ok_or_else(|| format!("unknown desktop session '{session_handle}'"))?;

    if flutter::get_cur_peer_id() == state.peer_id {
        let current_session_id = flutter::get_cur_session_id();
        if let Some(session) = flutter::sessions::get_session_by_session_id(&current_session_id) {
            if session.lc.read().unwrap().conn_type == ConnType::DEFAULT_CONN {
                lock_or_recover(desktop_session_registry())
                    .entry(session_handle.to_string())
                    .and_modify(|entry| entry.last_actual_session = Some(current_session_id));
                return Ok(current_session_id);
            }
        }
    }

    if let Some(snapshot) = latest_desktop_session(&state.peer_id) {
        lock_or_recover(desktop_session_registry())
            .entry(session_handle.to_string())
            .and_modify(|entry| entry.last_actual_session = Some(snapshot.session_id));
        return Ok(snapshot.session_id);
    }

    if let Some(session_id) = state.last_actual_session {
        if let Some(session) = flutter::sessions::get_session_by_session_id(&session_id) {
            if session.lc.read().unwrap().conn_type == ConnType::DEFAULT_CONN {
                return Ok(session_id);
            }
        }
    }

    let snapshot = wait_for_any_desktop_session(&state.peer_id, Duration::from_secs(5))
        .ok_or_else(|| {
            format!(
                "desktop session '{}' for peer '{}' is not ready",
                session_handle, state.peer_id
            )
        })?;
    lock_or_recover(desktop_session_registry())
        .entry(session_handle.to_string())
        .and_modify(|entry| entry.last_actual_session = Some(snapshot.session_id));
    Ok(snapshot.session_id)
}

fn resolve_actual_terminal_session_id(session_handle: &str) -> Result<SessionID, String> {
    let state = lock_or_recover(desktop_session_registry())
        .get(session_handle)
        .cloned()
        .ok_or_else(|| format!("unknown terminal session '{session_handle}'"))?;

    if let Some(snapshot) = latest_terminal_session(&state.peer_id) {
        lock_or_recover(desktop_session_registry())
            .entry(session_handle.to_string())
            .and_modify(|entry| entry.last_actual_session = Some(snapshot.session_id));
        return Ok(snapshot.session_id);
    }

    if let Some(session_id) = state.last_actual_session {
        if let Some(session) = flutter::sessions::get_session_by_session_id(&session_id) {
            if session.lc.read().unwrap().conn_type == ConnType::TERMINAL {
                return Ok(session_id);
            }
        }
    }

    Err(format!(
        "terminal session '{}' for peer '{}' is not ready",
        session_handle, state.peer_id
    ))
}

fn resolve_actual_session_any(session_handle: &str) -> Result<SessionID, String> {
    let state = lock_or_recover(desktop_session_registry())
        .get(session_handle)
        .cloned()
        .ok_or_else(|| format!("unknown session '{session_handle}'"))?;
    match state.conn_type {
        ConnType::DEFAULT_CONN => resolve_actual_session_id(session_handle),
        ConnType::TERMINAL => resolve_actual_terminal_session_id(session_handle),
        ConnType::FILE_TRANSFER => resolve_actual_file_transfer_session_id(session_handle),
        ConnType::PORT_FORWARD => resolve_actual_port_forward_session_id(session_handle),
        _ => Err(format!("unsupported MCP session type for '{session_handle}'")),
    }
}

fn any_session(session_handle: &str) -> Result<FlutterSession, String> {
    let session_id = resolve_actual_session_any(session_handle)?;
    flutter::sessions::get_session_by_session_id(&session_id)
        .ok_or_else(|| format!("unknown session '{session_handle}'"))
}

fn session_snapshot(session_id: SessionID) -> Option<AgentBridgeSessionSnapshot> {
    flutter::agent_bridge_list_sessions()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session_id)
}

fn desktop_snapshots(peer_id: &str) -> Vec<AgentBridgeSessionSnapshot> {
    flutter::agent_bridge_list_sessions()
        .into_iter()
        .filter(|snapshot| {
            snapshot.peer_id == peer_id && snapshot.conn_type == ConnType::DEFAULT_CONN
        })
        .collect()
}

fn terminal_snapshots(peer_id: &str) -> Vec<AgentBridgeSessionSnapshot> {
    flutter::agent_bridge_list_sessions()
        .into_iter()
        .filter(|snapshot| snapshot.peer_id == peer_id && snapshot.conn_type == ConnType::TERMINAL)
        .collect()
}

fn wait_for_desktop_session(
    peer_id: &str,
    before: &HashSet<SessionID>,
    timeout: Duration,
) -> Option<AgentBridgeSessionSnapshot> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(snapshot) = desktop_snapshots(peer_id)
            .into_iter()
            .find(|snapshot| !before.contains(&snapshot.session_id))
        {
            return Some(snapshot);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}

fn wait_for_terminal_session(
    peer_id: &str,
    before: &HashSet<SessionID>,
    timeout: Duration,
) -> Option<AgentBridgeSessionSnapshot> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(snapshot) = terminal_snapshots(peer_id)
            .into_iter()
            .find(|snapshot| !before.contains(&snapshot.session_id))
        {
            return Some(snapshot);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}

#[derive(Debug, Clone)]
struct SessionErrorEvent {
    seq: u64,
    msgtype: String,
    title: String,
    text: String,
}

fn current_session_error_seq() -> u64 {
    SESSION_ERROR_SEQ.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SessionWaitOutcome {
    Ready,
    Unsupported(String),
    Error(String),
    TimedOut,
}

fn classify_session_error(event: &SessionErrorEvent) -> Option<SessionWaitOutcome> {
    let msgtype = event.msgtype.to_ascii_lowercase();
    let title = event.title.to_ascii_lowercase();
    let text = event.text.to_ascii_lowercase();
    let combined = if event.title.is_empty() {
        event.text.clone()
    } else if event.text.is_empty() {
        event.title.clone()
    } else {
        format!("{}: {}", event.title, event.text)
    };
    if title.contains("not supported")
        || text.contains("not supported")
        || text.contains("unsupported")
        || text.contains("upgrade to version 1.4.1")
    {
        return Some(SessionWaitOutcome::Unsupported(combined));
    }
    if msgtype.contains("error") || msgtype == "restarting" {
        // Only ignore interactive password-prompt errors; let lockout/fatal errors surface.
        if text.contains("wrong password") && !text.contains("too many") {
            return None;
        }
        return Some(SessionWaitOutcome::Error(combined));
    }
    None
}

pub fn record_session_msgbox(session_ids: &[SessionID], msgtype: &str, title: &str, text: &str) {
    if session_ids.is_empty() || !mcp_enabled() {
        return;
    }
    let seq = SESSION_ERROR_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    let event = SessionErrorEvent {
        seq,
        msgtype: msgtype.to_string(),
        title: title.to_string(),
        text: text.to_string(),
    };
    if classify_session_error(&event).is_none() {
        return;
    }
    let cache = SESSION_LAST_ERROR.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = lock_or_recover(cache);
    for sid in session_ids {
        cache.insert(*sid, event.clone());
    }
}

fn get_session_last_error(session_id: SessionID) -> Option<SessionErrorEvent> {
    SESSION_LAST_ERROR
        .get()
        .and_then(|cache| lock_or_recover(cache).get(&session_id).cloned())
}

fn clear_session_last_error(session_id: SessionID) {
    if let Some(cache) = SESSION_LAST_ERROR.get() {
        lock_or_recover(cache).remove(&session_id);
    }
}

/// P1-8: Check readiness FIRST (and clear stale error on ready), and only honor
/// error events recorded strictly after `before_seq`.
fn wait_for_session_ready_outcome(
    session_id: SessionID,
    before_seq: u64,
    timeout: Duration,
) -> SessionWaitOutcome {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(snapshot) = session_snapshot(session_id) {
            let ready = match snapshot.conn_type {
                ConnType::DEFAULT_CONN => snapshot.width > 0 && snapshot.height > 0,
                ConnType::FILE_TRANSFER => snapshot.peer_ready || has_cached_remote_dir(session_id),
                ConnType::TERMINAL => snapshot.peer_ready,
                ConnType::PORT_FORWARD => snapshot.peer_ready,
                _ => snapshot.peer_ready || (snapshot.width > 0 && snapshot.height > 0),
            };
            if ready {
                clear_session_last_error(session_id);
                return SessionWaitOutcome::Ready;
            }
        }
        if let Some(err_event) = get_session_last_error(session_id) {
            if err_event.seq > before_seq {
                if let Some(outcome) = classify_session_error(&err_event) {
                    return outcome;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    if let Some(err_event) = get_session_last_error(session_id) {
        if err_event.seq > before_seq {
            if let Some(outcome) = classify_session_error(&err_event) {
                return outcome;
            }
        }
    }
    SessionWaitOutcome::TimedOut
}

fn wait_for_session_ready(session_id: SessionID, timeout: Duration) -> bool {
    let before_seq = current_session_error_seq();
    wait_for_session_ready_outcome(session_id, before_seq, timeout) == SessionWaitOutcome::Ready
}

fn wait_for_any_desktop_session(
    peer_id: &str,
    timeout: Duration,
) -> Option<AgentBridgeSessionSnapshot> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(snapshot) = latest_desktop_session(peer_id) {
            return Some(snapshot);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}

fn wait_for_display_switch(
    session_handle: &str,
    display: usize,
    timeout: Duration,
) -> Option<AgentBridgeSessionSnapshot> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let session_id = resolve_actual_session_id(session_handle).ok()?;
        if let Some(snapshot) = session_snapshot(session_id) {
            if snapshot.display == display {
                return Some(snapshot);
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    None
}

fn wait_for_frame(
    session_id: SessionID,
    display: usize,
    timeout: Duration,
) -> Option<AgentBridgeFrameSnapshot> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(frame) = cached_frame(session_id, display) {
            return Some(frame);
        }
        if let Some(frame) = flutter::agent_bridge_get_frame(&session_id, display) {
            return Some(frame);
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    None
}

fn displays_json(displays: &[AgentBridgeDisplaySnapshot]) -> Value {
    Value::Array(
        displays
            .iter()
            .map(|display| {
                json!({
                    "index": display.index,
                    "width": display.width,
                    "height": display.height
                })
            })
            .collect(),
    )
}

fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    let mut png = Vec::new();
    let mut encoder = repng::Options::smallest(width, height)
        .build(&mut png)
        .map_err(|error| format!("failed to create PNG encoder: {error}"))?;
    encoder
        .write(rgba)
        .map_err(|error| format!("failed to encode desktop frame: {error}"))?;
    encoder
        .finish()
        .map_err(|error| format!("failed to finalize desktop frame PNG: {error}"))?;
    Ok(png)
}

fn coordinate(value: u32, name: &str) -> Result<i32, ProtocolError> {
    value.try_into().map_err(|_| {
        ProtocolError::new(
            -32602,
            format!("{name} is outside RustDesk's pointer coordinate range"),
        )
    })
}

fn required_str<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, ProtocolError> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError::new(-32602, format!("missing or invalid string '{key}'")))
}

fn required_u32(args: &Map<String, Value>, key: &str) -> Result<u32, ProtocolError> {
    let value = args
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| ProtocolError::new(-32602, format!("missing or invalid integer '{key}'")))?;
    value.try_into().map_err(|_| {
        ProtocolError::new(
            -32602,
            format!("'{key}' is outside the supported integer range"),
        )
    })
}

fn optional_u32(args: &Map<String, Value>, key: &str) -> Result<Option<u32>, ProtocolError> {
    let Some(value) = args.get(key) else {
        return Ok(None);
    };
    let value = value
        .as_u64()
        .ok_or_else(|| ProtocolError::new(-32602, format!("'{key}' must be an integer")))?;
    let value = value.try_into().map_err(|_| {
        ProtocolError::new(
            -32602,
            format!("'{key}' is outside the supported integer range"),
        )
    })?;
    Ok(Some(value))
}

fn required_i32(args: &Map<String, Value>, key: &str) -> Result<i32, ProtocolError> {
    let value = args
        .get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| ProtocolError::new(-32602, format!("missing or invalid integer '{key}'")))?;
    value.try_into().map_err(|_| {
        ProtocolError::new(
            -32602,
            format!("'{key}' is outside the supported integer range"),
        )
    })
}

fn required_string_array(
    args: &Map<String, Value>,
    key: &str,
) -> Result<Vec<String>, ProtocolError> {
    let items = args
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| ProtocolError::new(-32602, format!("missing or invalid array '{key}'")))?;
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        let value = item
            .as_str()
            .ok_or_else(|| ProtocolError::new(-32602, format!("'{key}' must contain strings")))?;
        values.push(value.to_string());
    }
    if values.is_empty() {
        return Err(ProtocolError::new(
            -32602,
            format!("'{key}' must not be empty"),
        ));
    }
    Ok(values)
}

#[derive(Debug, Default)]
struct Hotkey {
    modifiers: Vec<ControlKey>,
    target: Option<HotkeyTarget>,
}

#[derive(Debug, Clone)]
enum HotkeyTarget {
    Control(ControlKey),
    Seq(String),
}

impl Hotkey {
    fn parse(keys: &[String]) -> Result<Self, String> {
        if keys.is_empty() {
            return Err("hotkey must not be empty".to_string());
        }

        let mut hotkey = Hotkey::default();
        for key in keys {
            let normalized = normalize_key(key);
            if let Some(modifier) = modifier_key(&normalized) {
                hotkey.modifiers.push(modifier);
                continue;
            }
            hotkey.target = Some(match control_key(&normalized) {
                Some(control_key) => HotkeyTarget::Control(control_key),
                None => {
                    if normalized.chars().count() == 1 {
                        HotkeyTarget::Seq(normalized)
                    } else {
                        return Err(format!("unsupported hotkey key '{key}'"));
                    }
                }
            });
        }
        Ok(hotkey)
    }
}

fn mouse_button_mask(button: &str) -> Result<i32, String> {
    match button.trim().to_ascii_lowercase().as_str() {
        "" | "left" => Ok(MOUSE_BUTTON_LEFT),
        "right" => Ok(MOUSE_BUTTON_RIGHT),
        "middle" | "wheel" => Ok(MOUSE_BUTTON_WHEEL),
        value => Err(format!("unsupported mouse button '{value}'")),
    }
}

fn normalize_key(key: &str) -> String {
    key.trim()
        .to_ascii_lowercase()
        .replace('-', "")
        .replace('_', "")
        .replace(' ', "")
}

fn modifier_key(key: &str) -> Option<ControlKey> {
    match key {
        "ctrl" | "control" => Some(ControlKey::Control),
        "alt" | "option" => Some(ControlKey::Alt),
        "shift" => Some(ControlKey::Shift),
        "meta" | "cmd" | "command" | "win" | "windows" | "super" => Some(ControlKey::Meta),
        _ => None,
    }
}

fn control_key(key: &str) -> Option<ControlKey> {
    match key {
        "backspace" => Some(ControlKey::Backspace),
        "capslock" => Some(ControlKey::CapsLock),
        "delete" | "del" => Some(ControlKey::Delete),
        "down" | "downarrow" => Some(ControlKey::DownArrow),
        "end" => Some(ControlKey::End),
        "esc" | "escape" => Some(ControlKey::Escape),
        "home" => Some(ControlKey::Home),
        "insert" | "ins" => Some(ControlKey::Insert),
        "left" | "leftarrow" => Some(ControlKey::LeftArrow),
        "pagedown" => Some(ControlKey::PageDown),
        "pageup" => Some(ControlKey::PageUp),
        "enter" | "return" => Some(ControlKey::Return),
        "right" | "rightarrow" => Some(ControlKey::RightArrow),
        "space" => Some(ControlKey::Space),
        "tab" => Some(ControlKey::Tab),
        "up" | "uparrow" => Some(ControlKey::UpArrow),
        "ctrlaltdel" | "ctrlaltdelete" => Some(ControlKey::CtrlAltDel),
        "lockscreen" => Some(ControlKey::LockScreen),
        "f1" => Some(ControlKey::F1),
        "f2" => Some(ControlKey::F2),
        "f3" => Some(ControlKey::F3),
        "f4" => Some(ControlKey::F4),
        "f5" => Some(ControlKey::F5),
        "f6" => Some(ControlKey::F6),
        "f7" => Some(ControlKey::F7),
        "f8" => Some(ControlKey::F8),
        "f9" => Some(ControlKey::F9),
        "f10" => Some(ControlKey::F10),
        "f11" => Some(ControlKey::F11),
        "f12" => Some(ControlKey::F12),
        _ => None,
    }
}

fn modifier_rdev_key(key: ControlKey) -> Option<rdev::Key> {
    match key {
        ControlKey::Control => Some(rdev::Key::ControlLeft),
        ControlKey::Alt => Some(rdev::Key::Alt),
        ControlKey::Shift => Some(rdev::Key::ShiftLeft),
        ControlKey::Meta => Some(rdev::Key::MetaLeft),
        _ => None,
    }
}

fn control_rdev_key(key: ControlKey) -> Option<rdev::Key> {
    match key {
        ControlKey::Backspace => Some(rdev::Key::Backspace),
        ControlKey::CapsLock => Some(rdev::Key::CapsLock),
        ControlKey::Delete => Some(rdev::Key::Delete),
        ControlKey::DownArrow => Some(rdev::Key::DownArrow),
        ControlKey::End => Some(rdev::Key::End),
        ControlKey::Escape => Some(rdev::Key::Escape),
        ControlKey::Home => Some(rdev::Key::Home),
        ControlKey::Insert => Some(rdev::Key::Insert),
        ControlKey::LeftArrow => Some(rdev::Key::LeftArrow),
        ControlKey::PageDown => Some(rdev::Key::PageDown),
        ControlKey::PageUp => Some(rdev::Key::PageUp),
        ControlKey::Return => Some(rdev::Key::Return),
        ControlKey::RightArrow => Some(rdev::Key::RightArrow),
        ControlKey::Space => Some(rdev::Key::Space),
        ControlKey::Tab => Some(rdev::Key::Tab),
        ControlKey::UpArrow => Some(rdev::Key::UpArrow),
        ControlKey::F1 => Some(rdev::Key::F1),
        ControlKey::F2 => Some(rdev::Key::F2),
        ControlKey::F3 => Some(rdev::Key::F3),
        ControlKey::F4 => Some(rdev::Key::F4),
        ControlKey::F5 => Some(rdev::Key::F5),
        ControlKey::F6 => Some(rdev::Key::F6),
        ControlKey::F7 => Some(rdev::Key::F7),
        ControlKey::F8 => Some(rdev::Key::F8),
        ControlKey::F9 => Some(rdev::Key::F9),
        ControlKey::F10 => Some(rdev::Key::F10),
        ControlKey::F11 => Some(rdev::Key::F11),
        ControlKey::F12 => Some(rdev::Key::F12),
        _ => None,
    }
}

fn char_rdev_key(ch: char) -> Option<rdev::Key> {
    match ch.to_ascii_lowercase() {
        'a' => Some(rdev::Key::KeyA),
        'b' => Some(rdev::Key::KeyB),
        'c' => Some(rdev::Key::KeyC),
        'd' => Some(rdev::Key::KeyD),
        'e' => Some(rdev::Key::KeyE),
        'f' => Some(rdev::Key::KeyF),
        'g' => Some(rdev::Key::KeyG),
        'h' => Some(rdev::Key::KeyH),
        'i' => Some(rdev::Key::KeyI),
        'j' => Some(rdev::Key::KeyJ),
        'k' => Some(rdev::Key::KeyK),
        'l' => Some(rdev::Key::KeyL),
        'm' => Some(rdev::Key::KeyM),
        'n' => Some(rdev::Key::KeyN),
        'o' => Some(rdev::Key::KeyO),
        'p' => Some(rdev::Key::KeyP),
        'q' => Some(rdev::Key::KeyQ),
        'r' => Some(rdev::Key::KeyR),
        's' => Some(rdev::Key::KeyS),
        't' => Some(rdev::Key::KeyT),
        'u' => Some(rdev::Key::KeyU),
        'v' => Some(rdev::Key::KeyV),
        'w' => Some(rdev::Key::KeyW),
        'x' => Some(rdev::Key::KeyX),
        'y' => Some(rdev::Key::KeyY),
        'z' => Some(rdev::Key::KeyZ),
        '0' => Some(rdev::Key::Num0),
        '1' => Some(rdev::Key::Num1),
        '2' => Some(rdev::Key::Num2),
        '3' => Some(rdev::Key::Num3),
        '4' => Some(rdev::Key::Num4),
        '5' => Some(rdev::Key::Num5),
        '6' => Some(rdev::Key::Num6),
        '7' => Some(rdev::Key::Num7),
        '8' => Some(rdev::Key::Num8),
        '9' => Some(rdev::Key::Num9),
        _ => None,
    }
}

fn read_limited_line<R: BufRead>(reader: &mut R, line: &mut String) -> io::Result<usize> {
    let read = reader
        .take(MCP_HTTP_MAX_HEADER_LINE_BYTES)
        .read_line(line)?;
    if read as u64 >= MCP_HTTP_MAX_HEADER_LINE_BYTES && !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP header line is too long",
        ));
    }
    Ok(read)
}

fn read_http_request(stream: &TcpStream) -> io::Result<Option<HttpRequest>> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if read_limited_line(&mut reader, &mut request_line)? == 0 {
        return Ok(None);
    }
    let request_line = request_line.trim_end_matches(['\r', '\n']);
    if request_line.is_empty() {
        return Ok(None);
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    let _version = parts.next().unwrap_or_default().to_string();

    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    let mut header_count = 0usize;
    loop {
        let mut line = String::new();
        let read = read_limited_line(&mut reader, &mut line)?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MCP_HTTP_MAX_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many HTTP headers",
            ));
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if key == "content-length" {
                content_length = value.parse::<usize>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length header")
                })?;
            }
            headers.insert(key, value);
        }
    }

    if content_length > MCP_HTTP_MAX_BODY_BYTES {
        return Ok(Some(HttpRequest {
            method,
            path,
            headers,
            body: Vec::new(),
            body_too_large: true,
        }));
    }

    let mut body = vec![0; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    Ok(Some(HttpRequest {
        method,
        path,
        headers,
        body,
        body_too_large: false,
    }))
}

fn write_http_response(stream: &mut TcpStream, response: HttpResponse) -> io::Result<()> {
    let mut headers = vec![
        ("Connection".to_string(), "close".to_string()),
        ("Content-Length".to_string(), response.body.len().to_string()),
        (
            "MCP-Protocol-Version".to_string(),
            MCP_PROTOCOL_VERSION.to_string(),
        ),
    ];
    if let Some(content_type) = response.content_type {
        headers.push(("Content-Type".to_string(), content_type.to_string()));
    }
    headers.extend(response.headers);

    let mut out = format!("HTTP/1.1 {} {}\r\n", response.status_code, response.reason);
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");

    stream.write_all(out.as_bytes())?;
    if !response.body.is_empty() {
        stream.write_all(&response.body)?;
    }
    stream.flush()
}

struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    body_too_large: bool,
}

struct HttpResponse {
    status_code: u16,
    reason: &'static str,
    content_type: Option<&'static str>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn empty(status_code: u16, reason: &'static str) -> Self {
        Self {
            status_code,
            reason,
            content_type: None,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn text(status_code: u16, reason: &'static str, body: impl Into<String>) -> Self {
        Self {
            status_code,
            reason,
            content_type: Some("text/plain; charset=utf-8"),
            headers: Vec::new(),
            body: body.into().into_bytes(),
        }
    }

    fn json(status_code: u16, reason: &'static str, body: Value) -> Self {
        Self {
            status_code,
            reason,
            content_type: Some("application/json; charset=utf-8"),
            headers: Vec::new(),
            body: body.to_string().into_bytes(),
        }
    }
}

#[derive(Debug, Clone)]
struct DesktopSessionHandle {
    peer_id: String,
    conn_type: ConnType,
    last_actual_session: Option<SessionID>,
}

fn desktop_session_registry() -> &'static Mutex<HashMap<String, DesktopSessionHandle>> {
    DESKTOP_SESSION_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn should_drop_user_input(peer_id: &str) -> bool {
    let bypassed = AGENT_INPUT_BYPASS.with(|flag| flag.get() > 0);
    if bypassed {
        return false;
    }
    LOCKED_REMOTE_INPUT_PEERS
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .map(|locked| locked.contains(peer_id))
        .unwrap_or(false)
}

fn set_local_input_lock_for_peer(peer_id: &str, locked: bool) {
    let peers = LOCKED_REMOTE_INPUT_PEERS.get_or_init(|| Mutex::new(HashSet::new()));
    if let Ok(mut peers) = peers.lock() {
        if locked {
            peers.insert(peer_id.to_string());
        } else {
            peers.remove(peer_id);
        }
    }
}

pub fn clear_local_input_lock_for_peer(peer_id: &str) {
    set_local_input_lock_for_peer(peer_id, false);
}

/// Drops every MCP cache keyed by a UI session id. Called when the session is closed so
/// long-running clients do not accumulate frames, terminal output or finished jobs.
pub fn purge_session_caches(session_id: SessionID) {
    if let Some(cache) = FRAME_CACHE.get() {
        lock_or_recover(cache).retain(|(sid, _), _| *sid != session_id);
    }
    if let Some(cache) = TERMINAL_CACHE.get() {
        lock_or_recover(cache).retain(|(sid, _), _| *sid != session_id);
    }
    if let Some(cache) = FILE_DIR_CACHE.get() {
        lock_or_recover(cache).remove(&session_id);
    }
    if let Some(cache) = FILE_EMPTY_DIRS_CACHE.get() {
        lock_or_recover(cache).remove(&session_id);
    }
    if let Some(cache) = FILE_TRANSFER_JOBS.get() {
        lock_or_recover(cache).retain(|(sid, _), _| *sid != session_id);
    }
    if let Some(cache) = PENDING_TERMINAL_OPENS.get() {
        lock_or_recover(cache).remove(&session_id);
    }
    if let Some(cache) = FILE_DIR_QUERY_LOCKS.get() {
        lock_or_recover(cache).remove(&session_id);
    }
    if let Some(cache) = SESSION_LAST_ERROR.get() {
        lock_or_recover(cache).remove(&session_id);
    }
    if let Some(owned) = TUNNEL_OWNED_PF_SESSIONS.get() {
        lock_or_recover(owned).remove(&session_id);
    }
    crate::ssh_tunnel::purge_session_tunnels(session_id);
}

/// Drops peer-keyed MCP caches once the last session of `conn_type` for the peer is gone.
pub fn purge_peer_caches(peer_id: &str, conn_type: ConnType) {
    match conn_type {
        ConnType::DEFAULT_CONN => {
            if let Some(cache) = REMOTE_CLIPBOARD_CACHE.get() {
                lock_or_recover(cache).remove(peer_id);
            }
        }
        ConnType::PORT_FORWARD | ConnType::RDP => {
            if let Some(cache) = PORT_FORWARD_STATES.get() {
                lock_or_recover(cache).retain(|(pid, _), _| pid != peer_id);
            }
            if let Some(cache) = PORT_FORWARD_CONN_ERRORS.get() {
                lock_or_recover(cache).retain(|(pid, _), _| pid != peer_id);
            }
            crate::ssh_tunnel::purge_peer_tunnels(peer_id);
        }
        _ => {}
    }
}

pub fn record_terminal_response(session_ids: &[SessionID], response: &TerminalResponse) {
    if session_ids.is_empty() || !mcp_enabled() {
        return;
    }
    let Some((terminal_id, text)) = terminal_response_text(response) else {
        return;
    };
    let cache = TERMINAL_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = lock_or_recover(cache);
    for session_id in session_ids {
        let entry = cache.entry((*session_id, terminal_id)).or_default();
        entry.text.push_str(&text);
        trim_terminal_buffer(entry);
    }
}

/// Rolling per-terminal output buffer. `base` is the absolute stream offset (in bytes) of
/// `text[0]`, so readers can track their own position across truncation and clears.
#[derive(Debug, Default, Clone)]
struct TerminalBuffer {
    base: u64,
    text: String,
}

fn trim_terminal_buffer(buffer: &mut TerminalBuffer) {
    if buffer.text.len() <= TERMINAL_CACHE_MAX_BYTES {
        return;
    }
    let mut keep_from = buffer.text.len() - TERMINAL_CACHE_MAX_BYTES;
    while keep_from < buffer.text.len() && !buffer.text.is_char_boundary(keep_from) {
        keep_from += 1;
    }
    buffer.text.drain(..keep_from);
    buffer.base = buffer.base.saturating_add(keep_from as u64);
}

fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

fn terminal_response_text(response: &TerminalResponse) -> Option<(i32, String)> {
    match response.union.as_ref()? {
        terminal_response::Union::Opened(opened) => Some((
            opened.terminal_id,
            format!(
                "[terminal opened {} success={}]\n",
                opened.terminal_id, opened.success
            ),
        )),
        terminal_response::Union::Data(data) => {
            let output_data = if data.compressed {
                hbb_common::compress::decompress(&data.data)
            } else {
                data.data.to_vec()
            };
            Some((data.terminal_id, decode_terminal_bytes(&output_data)))
        }
        terminal_response::Union::Closed(closed) => Some((
            closed.terminal_id,
            format!(
                "\n[terminal closed {}, exit_code={}]\n",
                closed.terminal_id, closed.exit_code
            ),
        )),
        terminal_response::Union::Error(error) => Some((
            error.terminal_id,
            format!("\n[terminal error {}: {}]\n", error.terminal_id, error.message),
        )),
        _ => None,
    }
}

fn cached_terminal_output(session_id: SessionID, terminal_id: i32, limit: usize) -> String {
    let output = TERMINAL_CACHE
        .get()
        .map(|cache| {
            lock_or_recover(cache)
                .get(&(session_id, terminal_id))
                .map(|buffer| buffer.text.clone())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let char_len = output.chars().count();
    if char_len <= limit {
        output
    } else {
        output
            .chars()
            .skip(char_len.saturating_sub(limit))
            .collect()
    }
}

/// Absolute stream offset just past the last cached byte for a terminal.
fn terminal_output_end(session_id: SessionID, terminal_id: i32) -> u64 {
    TERMINAL_CACHE
        .get()
        .and_then(|cache| {
            lock_or_recover(cache)
                .get(&(session_id, terminal_id))
                .map(|buffer| buffer.base.saturating_add(buffer.text.len() as u64))
        })
        .unwrap_or(0)
}

/// Returns the terminal output appended since the absolute offset `from`, the new end offset,
/// and whether some output between `from` and the returned text was already evicted.
fn terminal_output_since(session_id: SessionID, terminal_id: i32, from: u64) -> (String, u64, bool) {
    let Some(cache) = TERMINAL_CACHE.get() else {
        return (String::new(), from, false);
    };
    let cache = lock_or_recover(cache);
    let Some(buffer) = cache.get(&(session_id, terminal_id)) else {
        return (String::new(), from, false);
    };
    let end = buffer.base.saturating_add(buffer.text.len() as u64);
    if from == end {
        return (String::new(), end, false);
    }
    if from > end {
        // The buffer was reset (e.g. the session was purged and re-created).
        return (buffer.text.clone(), end, true);
    }
    if from < buffer.base {
        return (buffer.text.clone(), end, true);
    }
    let mut offset = usize::try_from(from - buffer.base).unwrap_or(buffer.text.len());
    while offset < buffer.text.len() && !buffer.text.is_char_boundary(offset) {
        offset += 1;
    }
    let text = buffer.text.get(offset..).unwrap_or_default().to_string();
    (text, end, false)
}

fn clear_terminal_output(session_id: SessionID, terminal_id: i32) {
    let cache = TERMINAL_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = lock_or_recover(cache);
    if let Some(buffer) = cache.get_mut(&(session_id, terminal_id)) {
        // Keep the entry so absolute offsets stay monotonic for concurrent readers.
        buffer.base = buffer.base.saturating_add(buffer.text.len() as u64);
        buffer.text.clear();
    }
}

fn decode_terminal_bytes(bytes: &[u8]) -> String {
    let decoded = match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => {
            let (decoded, _, had_errors) = GBK.decode(bytes);
            if had_errors {
                String::from_utf8_lossy(bytes).to_string()
            } else {
                decoded.into_owned()
            }
        }
    };
    repair_utf8_mojibake(&decoded)
}

fn normalize_terminal_input(platform: String, data: &str) -> (String, bool) {
    let _is_windows = platform.eq_ignore_ascii_case("Windows");
    if let Some(stripped) = data.strip_suffix("\r\n") {
        return (stripped.to_string(), true);
    }
    if let Some(stripped) = data.strip_suffix('\n') {
        return (stripped.to_string(), true);
    }
    (data.to_string(), false)
}

fn repair_utf8_mojibake(input: &str) -> String {
    if !input.chars().any(|ch| matches!(ch as u32, 0x80..=0x9f | 0x00c0..=0x00ff)) {
        return input.to_string();
    }

    let mut bytes = Vec::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if code <= 0x00ff {
            bytes.push(code as u8);
        } else {
            return input.to_string();
        }
    }

    let Ok(repaired) = String::from_utf8(bytes) else {
        return input.to_string();
    };

    let repaired_non_ascii = repaired.chars().filter(|ch| !ch.is_ascii()).count();
    let input_non_ascii = input.chars().filter(|ch| !ch.is_ascii()).count();
    let has_c1_controls = input.chars().any(|ch| matches!(ch as u32, 0x80..=0x9f));
    if repaired_non_ascii > input_non_ascii || has_c1_controls {
        repaired
    } else {
        input.to_string()
    }
}

fn strip_terminal_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut copy_start = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if copy_start < i {
                out.push_str(&String::from_utf8_lossy(&bytes[copy_start..i]));
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                i += 2;
                while i < bytes.len() {
                    let b = bytes[i];
                    if (0x40..=0x7e).contains(&b) {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                copy_start = i;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if i + 1 < bytes.len() && bytes[i] == 0x1b && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                copy_start = i;
                continue;
            }
            // Other escapes: charset designators (`ESC ( B`) and two-byte sequences
            // such as `ESC =`, `ESC >`, `ESC 7`, `ESC 8`. Only skip ASCII bytes so a
            // malformed escape can never split a UTF-8 code point.
            let next = bytes.get(i + 1).copied();
            i += 1;
            if let Some(next) = next {
                if next.is_ascii() {
                    i += 1;
                    if matches!(next, b'(' | b')' | b'*' | b'+') {
                        if let Some(designator) = bytes.get(i).copied() {
                            if designator.is_ascii() {
                                i += 1;
                            }
                        }
                    }
                }
            }
            copy_start = i;
            continue;
        }
        i += 1;
    }
    if copy_start < bytes.len() {
        out.push_str(&String::from_utf8_lossy(&bytes[copy_start..]));
    }
    out.retain(|ch| ch == '\n' || ch == '\t' || !ch.is_control());
    out
}

/// Returns the byte index where a trailing, still-incomplete escape sequence starts (so it
/// can be carried over to the next chunk), or `text.len()` when the text ends cleanly.
fn incomplete_escape_start(text: &str) -> usize {
    let bytes = text.as_bytes();
    let Some(idx) = bytes.iter().rposition(|byte| *byte == 0x1b) else {
        return bytes.len();
    };
    if bytes.len() - idx > 4096 {
        return bytes.len();
    }
    let rest = &bytes[idx + 1..];
    let complete = match rest.first() {
        None => false,
        Some(b'[') => rest[1..].iter().any(|byte| (0x40..=0x7e).contains(byte)),
        Some(b']') => rest[1..].iter().any(|byte| *byte == 0x07),
        Some(b'(') | Some(b')') | Some(b'*') | Some(b'+') => rest.len() >= 2,
        Some(_) => true,
    };
    if complete {
        bytes.len()
    } else {
        idx
    }
}

fn with_agent_input_bypass<T>(f: impl FnOnce() -> T) -> T {
    AGENT_INPUT_BYPASS.with(|flag| {
        let current = flag.get();
        flag.set(current + 1);
        let result = f();
        flag.set(current);
        result
    })
}

#[derive(Debug, Clone)]
struct CachedFrame {
    session_id: SessionID,
    display: usize,
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    captured_at_ms: u64,
}

pub fn record_frame(session_ids: &[SessionID], display: usize, rgba: &scrap::ImageRgb) {
    if session_ids.is_empty() || rgba.raw.is_empty() || rgba.w == 0 || rgba.h == 0 {
        return;
    }
    if !mcp_enabled() {
        return;
    }
    let width = rgba.w.min(u32::MAX as usize) as u32;
    let height = rgba.h.min(u32::MAX as usize) as u32;
    let captured_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or_default();
    let cache = FRAME_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut cache) = cache.lock() else {
        return;
    };
    for session_id in session_ids {
        cache.insert(
            (*session_id, display),
            CachedFrame {
                session_id: *session_id,
                display,
                width,
                height,
                rgba: rgba.raw.clone(),
                captured_at_ms,
            },
        );
    }
}

fn cached_frame(session_id: SessionID, display: usize) -> Option<AgentBridgeFrameSnapshot> {
    let cache = FRAME_CACHE.get()?;
    let cache = cache.lock().ok()?;
    let frame = cache.get(&(session_id, display))?.clone();
    Some(AgentBridgeFrameSnapshot {
        session_id: frame.session_id,
        display: frame.display,
        width: frame.width,
        height: frame.height,
        rgba: frame.rgba,
    })
}

fn cached_frame_timestamp(session_id: SessionID, display: usize) -> Option<u64> {
    let cache = FRAME_CACHE.get()?;
    let cache = cache.lock().ok()?;
    cache.get(&(session_id, display)).map(|frame| frame.captured_at_ms)
}

#[derive(Debug)]
struct ProtocolError {
    code: i32,
    message: String,
}

impl ProtocolError {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

fn optional_str<'a>(
    args: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, ProtocolError> {
    let Some(value) = args.get(key) else {
        return Ok(None);
    };
    let text = value
        .as_str()
        .ok_or_else(|| ProtocolError::new(-32602, format!("'{key}' must be a string")))?;
    Ok(Some(text))
}

fn optional_bool(args: &Map<String, Value>, key: &str) -> Result<Option<bool>, ProtocolError> {
    let Some(value) = args.get(key) else {
        return Ok(None);
    };
    let flag = value
        .as_bool()
        .ok_or_else(|| ProtocolError::new(-32602, format!("'{key}' must be a boolean")))?;
    Ok(Some(flag))
}

fn parse_overwrite_policy(value: Option<&str>) -> Result<bool, ProtocolError> {
    match value
        .unwrap_or("overwrite")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "overwrite" => Ok(true),
        "skip" => Ok(false),
        other => Err(ProtocolError::new(
            -32602,
            format!("unsupported overwrite policy '{other}', expected 'overwrite' or 'skip'"),
        )),
    }
}

fn next_mcp_file_job_id() -> i32 {
    let previous = FILE_JOB_ID_COUNTER
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            Some(if current < FILE_JOB_ID_MIN || current >= i32::MAX - 1 {
                FILE_JOB_ID_MIN
            } else {
                current + 1
            })
        })
        .unwrap_or(FILE_JOB_ID_MIN);
    previous.max(FILE_JOB_ID_MIN)
}

fn next_file_event_seq() -> u64 {
    FILE_EVENT_SEQ.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, Clone)]
struct CachedRemoteEntry {
    name: String,
    entry_type: String,
    size: u64,
    modified_time: u64,
}

#[derive(Debug, Clone)]
struct CachedRemoteDir {
    seq: u64,
    path: String,
    entries: Vec<CachedRemoteEntry>,
}

#[derive(Debug, Clone)]
struct CachedEmptyDirs {
    seq: u64,
    root_path: String,
    empty_dirs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileTransferDirection {
    Upload,
    Download,
    CreateDir,
    Delete,
    Rename,
}

impl FileTransferDirection {
    fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
            Self::CreateDir => "create_dir",
            Self::Delete => "delete",
            Self::Rename => "rename",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileTransferStatus {
    Running,
    Done,
    Error,
    Cancelled,
}

impl FileTransferStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Done => "done",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone)]
struct FileTransferJobState {
    job_id: i32,
    direction: FileTransferDirection,
    local_path: String,
    remote_path: String,
    is_dir: bool,
    overwrite_existing: bool,
    status: FileTransferStatus,
    total_files: usize,
    total_size: u64,
    finished_size: u64,
    current_file_num: i32,
    speed: f64,
    error: Option<String>,
    /// The job finished but some files were skipped because they already existed.
    skipped: bool,
    /// The peer has reported the job's file list (`update_folder_files`).
    files_listed: bool,
    /// The transferred source is a single file (not a directory).
    source_is_file: bool,
    /// Name of the first entry in the reported file list (used by recursive delete).
    first_entry_name: Option<String>,
}

impl FileTransferJobState {
    fn new(
        job_id: i32,
        direction: FileTransferDirection,
        local_path: &str,
        remote_path: &str,
        is_dir: bool,
        overwrite_existing: bool,
    ) -> Self {
        Self {
            job_id,
            direction,
            local_path: local_path.to_string(),
            remote_path: remote_path.to_string(),
            is_dir,
            overwrite_existing,
            status: FileTransferStatus::Running,
            total_files: 0,
            total_size: 0,
            finished_size: 0,
            current_file_num: 0,
            speed: 0.0,
            error: None,
            skipped: false,
            files_listed: false,
            source_is_file: false,
            first_entry_name: None,
        }
    }
}

fn file_transfer_snapshots(peer_id: &str) -> Vec<AgentBridgeSessionSnapshot> {
    flutter::agent_bridge_list_sessions()
        .into_iter()
        .filter(|snapshot| {
            snapshot.peer_id == peer_id && snapshot.conn_type == ConnType::FILE_TRANSFER
        })
        .collect()
}

fn file_transfer_session_ids(peer_id: &str) -> HashSet<SessionID> {
    file_transfer_snapshots(peer_id)
        .into_iter()
        .map(|snapshot| snapshot.session_id)
        .collect()
}

fn latest_file_transfer_session(peer_id: &str) -> Option<AgentBridgeSessionSnapshot> {
    file_transfer_snapshots(peer_id)
        .into_iter()
        .max_by_key(|snapshot| snapshot.session_id)
}

fn wait_for_file_transfer_session(
    peer_id: &str,
    before: &HashSet<SessionID>,
    timeout: Duration,
) -> Option<AgentBridgeSessionSnapshot> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(snapshot) = file_transfer_snapshots(peer_id)
            .into_iter()
            .find(|snapshot| !before.contains(&snapshot.session_id))
        {
            return Some(snapshot);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}

fn resolve_actual_file_transfer_session_id(session_handle: &str) -> Result<SessionID, String> {
    if let Ok(session_id) = SessionID::from_str(session_handle) {
        if let Some(session) = flutter::sessions::get_session_by_session_id(&session_id) {
            if session.lc.read().unwrap().conn_type == ConnType::FILE_TRANSFER {
                return Ok(session_id);
            }
        }
    }

    let state = lock_or_recover(desktop_session_registry())
        .get(session_handle)
        .cloned()
        .ok_or_else(|| format!("unknown file transfer session '{session_handle}'"))?;

    if let Some(snapshot) = latest_file_transfer_session(&state.peer_id) {
        lock_or_recover(desktop_session_registry())
            .entry(session_handle.to_string())
            .and_modify(|entry| entry.last_actual_session = Some(snapshot.session_id));
        return Ok(snapshot.session_id);
    }

    if let Some(session_id) = state.last_actual_session {
        if let Some(session) = flutter::sessions::get_session_by_session_id(&session_id) {
            if session.lc.read().unwrap().conn_type == ConnType::FILE_TRANSFER {
                return Ok(session_id);
            }
        }
    }

    Err(format!(
        "file transfer session '{}' for peer '{}' is not ready",
        session_handle, state.peer_id
    ))
}

fn open_file_transfer_session(peer_id: &str, headless: bool) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    clear_local_input_lock_for_peer(peer_id);

    if let Some(snapshot) = latest_file_transfer_session(peer_id) {
        let session_handle =
            new_session_handle(peer_id, ConnType::FILE_TRANSFER, Some(snapshot.session_id));
        let connected = snapshot.peer_ready || has_cached_remote_dir(snapshot.session_id);
        let needs_password = if connected {
            false
        } else {
            flutter_ffi::session_get_remember(snapshot.session_id)
                .map(|remember| !remember)
                .unwrap_or(true)
        };
        let home_dir = cached_remote_dir(snapshot.session_id).map(|dir| dir.path);
        return Ok(json!({
            "success": true,
            "session": session_handle,
            "actualSession": snapshot.session_id.to_string(),
            "peerId": peer_id,
            "headless": snapshot.headless,
            "connected": connected,
            "needsPassword": needs_password,
            "remotePlatform": snapshot.peer_platform,
            "homeDir": home_dir
        }));
    }

    let snapshot = if headless {
        let session_id = start_headless_session(peer_id, ConnType::FILE_TRANSFER)?;
        let _ = wait_for_session_ready(session_id, Duration::from_secs(3));
        session_snapshot(session_id).ok_or_else(|| {
            format!("RustDesk did not open a headless file transfer session for '{peer_id}'")
        })?
    } else {
        let before = file_transfer_session_ids(peer_id);
        crate::run_me(vec!["--file-transfer", peer_id]).map_err(|error| {
            format!(
                "failed to launch the RustDesk file transfer connection for '{peer_id}': {error}"
            )
        })?;

        wait_for_file_transfer_session(peer_id, &before, SESSION_OPEN_TIMEOUT)
            .or_else(|| latest_file_transfer_session(peer_id))
            .ok_or_else(|| {
                format!("RustDesk did not open a file transfer session for '{peer_id}'")
            })?
    };
    let session_handle =
        new_session_handle(peer_id, ConnType::FILE_TRANSFER, Some(snapshot.session_id));

    let connected = snapshot.peer_ready || has_cached_remote_dir(snapshot.session_id);
    let needs_password = if connected {
        false
    } else {
        flutter_ffi::session_get_remember(snapshot.session_id)
            .map(|remember| !remember)
            .unwrap_or(true)
    };
    let home_dir = cached_remote_dir(snapshot.session_id).map(|dir| dir.path);

    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": snapshot.session_id.to_string(),
        "peerId": peer_id,
        "headless": snapshot.headless,
        "connected": connected,
        "needsPassword": needs_password,
        "remotePlatform": snapshot.peer_platform,
        "homeDir": home_dir
    }))
}

fn list_remote_dir(
    session_handle: &str,
    path: &str,
    include_hidden: bool,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_file_transfer_session_id(session_handle)?;
    // Directory listings share a single per-session cache slot, so serialize queries and
    // only accept a listing whose reported path matches the requested one.
    let query_lock = file_dir_query_lock(session_id);
    let _query_guard = lock_or_recover(&*query_lock);
    let before_seq = cached_remote_dir(session_id)
        .map(|dir| dir.seq)
        .unwrap_or(0);
    flutter_ffi::session_read_remote_dir(session_id, path.to_string(), include_hidden);

    let (dir, path_matched) = wait_for_remote_dir(session_id, before_seq, path, FILE_DIR_WAIT_TIMEOUT)
        .ok_or_else(|| {
            format!(
                "timed out waiting for remote directory listing for '{}' on session '{}' (the path may not exist or may not be readable)",
                path, session_handle
            )
        })?;

    let entries = dir
        .entries
        .into_iter()
        .map(|entry| {
            json!({
                "name": entry.name,
                "type": entry.entry_type,
                "size": entry.size,
                "modifiedTime": entry.modified_time
            })
        })
        .collect::<Vec<_>>();

    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "path": dir.path,
        "pathMatched": path_matched,
        "count": entries.len(),
        "entries": entries
    }))
}

fn create_remote_dir(session_handle: &str, path: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    if path.trim().is_empty() {
        return Err("remote directory path must not be empty".to_string());
    }
    let session_id = resolve_actual_file_transfer_session_id(session_handle)?;
    let job_id = create_remote_dir_sync(session_id, path, FILE_CREATE_DIR_WAIT_TIMEOUT)?;
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "jobId": job_id,
        "path": path
    }))
}

fn create_remote_dir_sync(
    session_id: SessionID,
    remote_path: &str,
    timeout: Duration,
) -> Result<i32, String> {
    let job_id = next_mcp_file_job_id();
    register_file_transfer_job(
        session_id,
        FileTransferJobState::new(
            job_id,
            FileTransferDirection::CreateDir,
            "",
            remote_path,
            true,
            true,
        ),
    );
    flutter_ffi::session_create_dir(session_id, job_id, remote_path.to_string(), true);

    let state = wait_for_file_job(session_id, job_id, timeout).ok_or_else(|| {
        format!("timed out creating remote directory '{remote_path}' (job {job_id})")
    })?;
    match state.status {
        FileTransferStatus::Done => Ok(job_id),
        FileTransferStatus::Error => Err(state.error.unwrap_or_else(|| {
            format!("failed to create remote directory '{remote_path}'")
        })),
        FileTransferStatus::Cancelled => {
            Err(format!("creating remote directory '{remote_path}' was cancelled"))
        }
        FileTransferStatus::Running => Err(format!(
            "timed out creating remote directory '{remote_path}' (job {job_id})"
        )),
    }
}

fn upload_path(
    session_handle: &str,
    local_path: &str,
    remote_path: &str,
    include_hidden: bool,
    overwrite_existing: bool,
    wait: bool,
    timeout_seconds: u32,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    if local_path.trim().is_empty() || remote_path.trim().is_empty() {
        return Err("localPath and remotePath must not be empty".to_string());
    }
    let session_id = resolve_actual_file_transfer_session_id(session_handle)?;
    let local = Path::new(local_path);
    let metadata = std::fs::metadata(local)
        .map_err(|error| format!("cannot access local path '{local_path}': {error}"))?;
    let is_dir = metadata.is_dir();

    let remote_platform = flutter_ffi::session_get_platform(session_id, true);
    let remote_is_windows = remote_platform.eq_ignore_ascii_case("Windows")
        || looks_like_windows_path(remote_path);

    let dir_scan = if is_dir {
        Some(scan_local_dir_tree(local, include_hidden)?)
    } else {
        None
    };

    if let Some(scan) = &dir_scan {
        if !scan.has_files {
            let mut created_dirs = Vec::new();
            let targets = if scan.empty_rel_dirs.is_empty() {
                vec![remote_path.to_string()]
            } else {
                scan.empty_rel_dirs
                    .iter()
                    .map(|rel| join_remote_path(remote_path, rel, remote_is_windows))
                    .collect::<Vec<_>>()
            };
            for dir_target in targets {
                create_remote_dir_sync(session_id, &dir_target, FILE_CREATE_DIR_WAIT_TIMEOUT)?;
                created_dirs.push(dir_target);
            }
            return Ok(json!({
                "success": true,
                "session": session_handle,
                "actualSession": session_id.to_string(),
                "jobId": 0,
                "status": "done",
                "direction": "upload",
                "isDir": true,
                "localPath": local_path,
                "remotePath": remote_path,
                "totalFiles": 0,
                "totalSize": 0,
                "finishedSize": 0,
                "emptyDirsCreated": created_dirs
            }));
        }
    }

    let job_id = next_mcp_file_job_id();
    let mut job_state = FileTransferJobState::new(
        job_id,
        FileTransferDirection::Upload,
        local_path,
        remote_path,
        is_dir,
        overwrite_existing,
    );
    job_state.total_files = if is_dir { 0 } else { 1 };
    job_state.total_size = if is_dir { 0 } else { metadata.len() };
    job_state.source_is_file = !is_dir;
    register_file_transfer_job(session_id, job_state);

    flutter_ffi::session_send_files(
        session_id,
        job_id,
        local_path.to_string(),
        remote_path.to_string(),
        0,
        include_hidden,
        false,
        is_dir,
    );

    let empty_dir_targets = dir_scan
        .as_ref()
        .map(|scan| {
            scan.empty_rel_dirs
                .iter()
                .filter(|rel| !rel.is_empty())
                .map(|rel| join_remote_path(remote_path, rel, remote_is_windows))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    if !wait {
        for dir_target in &empty_dir_targets {
            let dir_job_id = next_mcp_file_job_id();
            flutter_ffi::session_create_dir(session_id, dir_job_id, dir_target.clone(), true);
        }
        let state = get_file_job_state(session_id, job_id);
        return Ok(file_job_json(
            session_handle,
            session_id,
            job_id,
            state.as_ref(),
            empty_dir_targets,
        ));
    }

    let timeout = Duration::from_secs(timeout_seconds as u64);
    let state = wait_for_file_job(session_id, job_id, timeout).ok_or_else(|| {
        format!(
            "timed out waiting for upload job {job_id} ('{local_path}' -> '{remote_path}') after {timeout_seconds}s"
        )
    })?;

    if state.status == FileTransferStatus::Error {
        return Err(state
            .error
            .unwrap_or_else(|| format!("upload job {job_id} failed")));
    }
    if state.status == FileTransferStatus::Cancelled {
        return Err(format!("upload job {job_id} was cancelled"));
    }

    let mut created_empty_dirs = Vec::new();
    for dir_target in empty_dir_targets {
        if create_remote_dir_sync(session_id, &dir_target, FILE_CREATE_DIR_WAIT_TIMEOUT).is_ok() {
            created_empty_dirs.push(dir_target);
        }
    }

    Ok(file_job_json(
        session_handle,
        session_id,
        job_id,
        Some(&state),
        created_empty_dirs,
    ))
}

fn download_path(
    session_handle: &str,
    remote_path: &str,
    local_path: &str,
    include_hidden: bool,
    overwrite_existing: bool,
    wait: bool,
    timeout_seconds: u32,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    if remote_path.trim().is_empty() || local_path.trim().is_empty() {
        return Err("remotePath and localPath must not be empty".to_string());
    }
    let session_id = resolve_actual_file_transfer_session_id(session_handle)?;

    let local = Path::new(local_path);
    if let Some(parent) = local.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "failed to create local parent directory '{}': {error}",
                    parent.display()
                )
            })?;
        }
    }

    let job_id = next_mcp_file_job_id();
    register_file_transfer_job(
        session_id,
        FileTransferJobState::new(
            job_id,
            FileTransferDirection::Download,
            local_path,
            remote_path,
            false,
            overwrite_existing,
        ),
    );

    flutter_ffi::session_send_files(
        session_id,
        job_id,
        remote_path.to_string(),
        local_path.to_string(),
        0,
        include_hidden,
        true,
        false,
    );

    let timeout = Duration::from_secs(timeout_seconds as u64);
    if !wait {
        // Mirror empty remote sub-directories once the transfer finishes in the background.
        let background_remote = remote_path.to_string();
        let background_local = local.to_path_buf();
        let spawned = std::thread::Builder::new()
            .name("rustdesk-mcp-download-dirs".to_string())
            .spawn(move || {
                if let Some(state) = wait_for_file_job(session_id, job_id, timeout) {
                    if state.status == FileTransferStatus::Done {
                        finalize_download_dirs(
                            session_id,
                            &state,
                            &background_remote,
                            &background_local,
                            include_hidden,
                        );
                    }
                }
            });
        if let Err(error) = spawned {
            log::warn!("RustDesk MCP failed to spawn empty-dir sync thread: {error}");
        }
        let state = get_file_job_state(session_id, job_id);
        return Ok(file_job_json(
            session_handle,
            session_id,
            job_id,
            state.as_ref(),
            Vec::new(),
        ));
    }

    let state = wait_for_file_job(session_id, job_id, timeout).ok_or_else(|| {
        format!(
            "timed out waiting for download job {job_id} ('{remote_path}' -> '{local_path}') after {timeout_seconds}s"
        )
    })?;

    if state.status == FileTransferStatus::Error {
        return Err(state
            .error
            .unwrap_or_else(|| format!("download job {job_id} failed")));
    }
    if state.status == FileTransferStatus::Cancelled {
        return Err(format!("download job {job_id} was cancelled"));
    }

    let created_empty_dirs =
        finalize_download_dirs(session_id, &state, remote_path, local, include_hidden);

    Ok(file_job_json(
        session_handle,
        session_id,
        job_id,
        Some(&state),
        created_empty_dirs,
    ))
}

/// After a successful download, make sure directory downloads also materialize the local
/// root (for completely empty remote directories) and any empty remote sub-directories.
/// Single-file downloads skip this: the peer never answers an empty-dir query for a file.
fn finalize_download_dirs(
    session_id: SessionID,
    state: &FileTransferJobState,
    remote_path: &str,
    local_root: &Path,
    include_hidden: bool,
) -> Vec<String> {
    if state.source_is_file || (local_root.is_file() && state.total_files <= 1) {
        return Vec::new();
    }
    let mut created = Vec::new();
    if !local_root.exists() && std::fs::create_dir_all(local_root).is_ok() {
        created.push(local_root.to_string_lossy().to_string());
    }
    created.extend(sync_downloaded_empty_dirs(
        session_id,
        remote_path,
        local_root,
        include_hidden,
    ));
    created
}

fn sync_downloaded_empty_dirs(
    session_id: SessionID,
    remote_path: &str,
    local_root: &Path,
    include_hidden: bool,
) -> Vec<String> {
    let before_seq = cached_empty_dirs(session_id)
        .map(|entry| entry.seq)
        .unwrap_or(0);
    flutter_ffi::session_read_remote_empty_dirs_recursive_sync(
        session_id,
        remote_path.to_string(),
        include_hidden,
    );

    let Some(res) = wait_for_empty_dirs(session_id, before_seq, FILE_EMPTY_DIRS_WAIT_TIMEOUT)
    else {
        return Vec::new();
    };
    // Anchor everything to the caller's requested path. The peer-reported root is only
    // accepted when it refers to the same directory, so a malicious peer cannot re-root
    // the relative paths we derive from its response.
    let root_ref = if res.root_path.is_empty() || remote_root_matches(remote_path, &res.root_path) {
        if res.root_path.is_empty() {
            remote_path
        } else {
            res.root_path.as_str()
        }
    } else {
        log::warn!(
            "Ignoring empty-dir response for unexpected root '{}' (requested '{}')",
            res.root_path,
            remote_path
        );
        return Vec::new();
    };
    let mut created = Vec::new();
    for empty_dir in &res.empty_dirs {
        let Some(rel) = relative_remote_components(root_ref, empty_dir) else {
            continue;
        };
        if rel.is_empty() || !rel.iter().all(|part| is_safe_relative_component(part)) {
            continue;
        }
        let mut target = PathBuf::from(local_root);
        for part in rel {
            target.push(part);
        }
        if !target.starts_with(local_root) {
            continue;
        }
        if std::fs::create_dir_all(&target).is_ok() {
            created.push(target.to_string_lossy().to_string());
        }
    }
    created
}

/// A relative path component is safe to join onto a local directory only if it is a single
/// normal component: no separators, drive prefixes, `.`/`..`, or NUL bytes.
fn is_safe_relative_component(part: &str) -> bool {
    if part.is_empty() || part == "." || part == ".." {
        return false;
    }
    if part.contains(['/', '\\', ':', '\0']) {
        return false;
    }
    let mut components = Path::new(part).components();
    matches!(
        (components.next(), components.next()),
        (Some(std::path::Component::Normal(_)), None)
    )
}

fn normalize_remote_path(path: &str) -> String {
    let unified = path.trim().replace('\\', "/");
    let trimmed = unified.trim_end_matches('/');
    let trimmed = if trimmed.is_empty() && unified.starts_with('/') {
        "/"
    } else {
        trimmed
    };
    if looks_like_windows_path(path) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

/// Whether a peer-reported directory path refers to the requested one. Empty and `~`-based
/// requests are resolved by the peer, so any reported path is accepted for them.
fn remote_paths_match(requested: &str, reported: &str) -> bool {
    let requested = requested.trim();
    if requested.is_empty() || requested.starts_with('~') {
        return true;
    }
    normalize_remote_path(requested) == normalize_remote_path(reported)
}

/// Like [`remote_paths_match`], but also accepts a reported absolute root whose trailing
/// components equal a relative requested path (the peer resolves relative paths).
fn remote_root_matches(requested: &str, reported: &str) -> bool {
    if remote_paths_match(requested, reported) {
        return true;
    }
    let requested_parts = split_normalized_components(requested);
    let reported_parts = split_normalized_components(reported);
    if requested_parts.is_empty()
        || requested_parts.iter().any(|part| *part == "..")
        || requested_parts.len() > reported_parts.len()
    {
        return false;
    }
    let case_insensitive = looks_like_windows_path(requested) || looks_like_windows_path(reported);
    let offset = reported_parts.len() - requested_parts.len();
    requested_parts
        .iter()
        .zip(reported_parts[offset..].iter())
        .all(|(left, right)| {
            if case_insensitive {
                left.eq_ignore_ascii_case(right)
            } else {
                left == right
            }
        })
}

fn file_dir_query_lock(session_id: SessionID) -> Arc<Mutex<()>> {
    let locks = FILE_DIR_QUERY_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    lock_or_recover(locks)
        .entry(session_id)
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn get_file_transfer_status(session_handle: &str, job_id: i32) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_file_transfer_session_id(session_handle)?;
    let state = get_file_job_state(session_id, job_id).ok_or_else(|| {
        format!("unknown file transfer job {job_id} on session '{session_handle}'")
    })?;
    Ok(file_job_json(
        session_handle,
        session_id,
        job_id,
        Some(&state),
        Vec::new(),
    ))
}

fn cancel_file_transfer(session_handle: &str, job_id: i32) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_file_transfer_session_id(session_handle)?;
    flutter_ffi::session_cancel_job(session_id, job_id);
    if let Some(cache) = FILE_TRANSFER_JOBS.get() {
        if let Ok(mut cache) = cache.lock() {
            if let Some(job) = cache.get_mut(&(session_id, job_id)) {
                if job.status == FileTransferStatus::Running {
                    job.status = FileTransferStatus::Cancelled;
                }
            }
        }
    }
    let state = get_file_job_state(session_id, job_id);
    Ok(file_job_json(
        session_handle,
        session_id,
        job_id,
        state.as_ref(),
        Vec::new(),
    ))
}

fn file_job_json(
    session_handle: &str,
    session_id: SessionID,
    job_id: i32,
    state: Option<&FileTransferJobState>,
    empty_dirs_created: Vec<String>,
) -> Value {
    match state {
        Some(job) => json!({
            "success": job.status != FileTransferStatus::Error && job.status != FileTransferStatus::Cancelled,
            "session": session_handle,
            "actualSession": session_id.to_string(),
            "jobId": job.job_id,
            "status": job.status.as_str(),
            "direction": job.direction.as_str(),
            "isDir": job.is_dir,
            "localPath": job.local_path,
            "remotePath": job.remote_path,
            "totalFiles": job.total_files,
            "totalSize": job.total_size,
            "finishedSize": job.finished_size,
            "currentFileNum": job.current_file_num,
            "speed": job.speed,
            "emptyDirsCreated": empty_dirs_created,
            "skipped": job.skipped,
            "error": job.error
        }),
        None => json!({
            "success": true,
            "session": session_handle,
            "actualSession": session_id.to_string(),
            "jobId": job_id,
            "status": "unknown",
            "emptyDirsCreated": empty_dirs_created
        }),
    }
}

fn register_file_transfer_job(session_id: SessionID, state: FileTransferJobState) {
    let cache = FILE_TRANSFER_JOBS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = lock_or_recover(cache);
    if cache.len() >= FILE_TRANSFER_JOBS_MAX {
        // Evict the oldest finished jobs (job ids are monotonically increasing).
        let mut finished: Vec<(SessionID, i32)> = cache
            .iter()
            .filter(|(_, job)| job.status != FileTransferStatus::Running)
            .map(|(key, _)| *key)
            .collect();
        finished.sort_by_key(|(_, job_id)| *job_id);
        let excess = cache.len() + 1 - FILE_TRANSFER_JOBS_MAX / 2;
        for key in finished.into_iter().take(excess) {
            cache.remove(&key);
        }
    }
    cache.insert((session_id, state.job_id), state);
}

fn get_file_job_state(session_id: SessionID, job_id: i32) -> Option<FileTransferJobState> {
    FILE_TRANSFER_JOBS
        .get()?
        .lock()
        .ok()?
        .get(&(session_id, job_id))
        .cloned()
}

fn wait_for_file_job(
    session_id: SessionID,
    job_id: i32,
    timeout: Duration,
) -> Option<FileTransferJobState> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(state) = get_file_job_state(session_id, job_id) {
            if state.status != FileTransferStatus::Running {
                return Some(state);
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    None
}

fn has_cached_remote_dir(session_id: SessionID) -> bool {
    cached_remote_dir(session_id).is_some()
}

fn cached_remote_dir(session_id: SessionID) -> Option<CachedRemoteDir> {
    FILE_DIR_CACHE
        .get()?
        .lock()
        .ok()?
        .get(&session_id)
        .cloned()
}

fn wait_for_remote_dir(
    session_id: SessionID,
    before_seq: u64,
    requested_path: &str,
    timeout: Duration,
) -> Option<(CachedRemoteDir, bool)> {
    let deadline = Instant::now() + timeout;
    // Once an unrelated listing shows up (UI refresh, initial home-dir push), give the
    // requested listing a short grace period before falling back to the newest one.
    let mut mismatch: Option<(CachedRemoteDir, Instant)> = None;
    let mut last_seq = before_seq;
    while Instant::now() < deadline {
        if let Some(dir) = cached_remote_dir(session_id) {
            if dir.seq > last_seq {
                last_seq = dir.seq;
                if remote_paths_match(requested_path, &dir.path) {
                    return Some((dir, true));
                }
                let first_seen = mismatch
                    .as_ref()
                    .map(|(_, seen)| *seen)
                    .unwrap_or_else(Instant::now);
                mismatch = Some((dir, first_seen));
            }
        }
        let grace_expired = mismatch
            .as_ref()
            .map(|(_, seen)| seen.elapsed() >= Duration::from_secs(3))
            .unwrap_or(false);
        if grace_expired {
            return mismatch.map(|(dir, _)| (dir, false));
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    mismatch.map(|(dir, _)| (dir, false))
}

fn cached_empty_dirs(session_id: SessionID) -> Option<CachedEmptyDirs> {
    FILE_EMPTY_DIRS_CACHE
        .get()?
        .lock()
        .ok()?
        .get(&session_id)
        .cloned()
}

fn wait_for_empty_dirs(
    session_id: SessionID,
    before_seq: u64,
    timeout: Duration,
) -> Option<CachedEmptyDirs> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(entry) = cached_empty_dirs(session_id) {
            if entry.seq > before_seq {
                return Some(entry);
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    None
}

fn file_entry_type_name(entry_type: i32) -> &'static str {
    if entry_type == FileType::Dir as i32 {
        "dir"
    } else if entry_type == FileType::DirLink as i32 {
        "dirLink"
    } else if entry_type == FileType::DirDrive as i32 {
        "dirDrive"
    } else if entry_type == FileType::File as i32 {
        "file"
    } else if entry_type == FileType::FileLink as i32 {
        "fileLink"
    } else {
        "unknown"
    }
}

pub fn record_file_folder_files(
    session_ids: &[SessionID],
    id: i32,
    entries: &[FileEntry],
    path: &str,
    is_local: bool,
    only_count: bool,
) {
    if session_ids.is_empty() {
        return;
    }

    if id > 0 {
        let total_files = entries.len();
        let total_size = entries.iter().map(|entry| entry.size).sum::<u64>();
        let is_multi_or_nested = total_files > 1
            || entries
                .iter()
                .any(|entry| entry.name.contains('/') || entry.name.contains('\\'));
        let source_is_file = total_files == 1 && entries[0].name.is_empty();
        let first_entry_name = entries.first().map(|entry| entry.name.clone());
        if let Some(cache) = FILE_TRANSFER_JOBS.get() {
            let mut cache = lock_or_recover(cache);
            for session_id in session_ids {
                if let Some(job) = cache.get_mut(&(*session_id, id)) {
                    job.total_files = total_files;
                    job.total_size = total_size;
                    job.files_listed = true;
                    job.source_is_file = source_is_file;
                    job.first_entry_name = first_entry_name.clone();
                    if is_multi_or_nested {
                        job.is_dir = true;
                    }
                }
            }
        }
    }

    if id == 0 && !is_local && !only_count {
        let seq = next_file_event_seq();
        let mapped = entries
            .iter()
            .map(|entry| CachedRemoteEntry {
                name: entry.name.clone(),
                entry_type: file_entry_type_name(entry.entry_type.value()).to_string(),
                size: entry.size,
                modified_time: entry.modified_time,
            })
            .collect::<Vec<_>>();
        let cache = FILE_DIR_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(mut cache) = cache.lock() {
            for session_id in session_ids {
                cache.insert(
                    *session_id,
                    CachedRemoteDir {
                        seq,
                        path: path.to_string(),
                        entries: mapped.clone(),
                    },
                );
            }
        }
    }
}

pub fn record_file_empty_dirs(session_ids: &[SessionID], res: &ReadEmptyDirsResponse) {
    if session_ids.is_empty() {
        return;
    }
    let seq = next_file_event_seq();
    let empty_dirs = res
        .empty_dirs
        .iter()
        .map(|fd| fd.path.clone())
        .collect::<Vec<_>>();
    let cache = FILE_EMPTY_DIRS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut cache) = cache.lock() {
        for session_id in session_ids {
            cache.insert(
                *session_id,
                CachedEmptyDirs {
                    seq,
                    root_path: res.path.clone(),
                    empty_dirs: empty_dirs.clone(),
                },
            );
        }
    }
}

pub fn record_file_job_progress(
    session_ids: &[SessionID],
    id: i32,
    file_num: i32,
    speed: f64,
    finished_size: f64,
) {
    if session_ids.is_empty() {
        return;
    }
    let Some(cache) = FILE_TRANSFER_JOBS.get() else {
        return;
    };
    let Ok(mut cache) = cache.lock() else {
        return;
    };
    for session_id in session_ids {
        if let Some(job) = cache.get_mut(&(*session_id, id)) {
            job.current_file_num = file_num;
            job.speed = speed;
            if finished_size >= 0.0 {
                job.finished_size = finished_size as u64;
            }
        }
    }
}

pub fn record_file_job_done(session_ids: &[SessionID], id: i32, file_num: i32) {
    if session_ids.is_empty() {
        return;
    }
    let Some(cache) = FILE_TRANSFER_JOBS.get() else {
        return;
    };
    let Ok(mut cache) = cache.lock() else {
        return;
    };
    for session_id in session_ids {
        if let Some(job) = cache.get_mut(&(*session_id, id)) {
            if job.status == FileTransferStatus::Running {
                // Recursive deletes report `job_done` periodically while files remain;
                // only the completion of the last listed file finishes the job.
                if job.direction == FileTransferDirection::Delete
                    && job.total_files > 0
                    && file_num >= 0
                    && (file_num as usize) + 1 < job.total_files
                {
                    job.current_file_num = file_num;
                    continue;
                }
                job.status = FileTransferStatus::Done;
                job.current_file_num = file_num;
                if job.total_size > 0 && job.finished_size < job.total_size {
                    job.finished_size = job.total_size;
                }
            }
        }
    }
}

pub fn record_file_job_error(session_ids: &[SessionID], id: i32, err: &str, file_num: i32) {
    if session_ids.is_empty() {
        return;
    }
    let Some(cache) = FILE_TRANSFER_JOBS.get() else {
        return;
    };
    let Ok(mut cache) = cache.lock() else {
        return;
    };
    for session_id in session_ids {
        if let Some(job) = cache.get_mut(&(*session_id, id)) {
            if job.status == FileTransferStatus::Running {
                job.current_file_num = file_num;
                if err == "skipped" {
                    // RustDesk reports skipped (already existing / identical) files through
                    // job_error("skipped"); the Flutter UI treats this as a finished job.
                    job.status = FileTransferStatus::Done;
                    job.skipped = true;
                } else {
                    job.status = FileTransferStatus::Error;
                    job.error = Some(err.to_string());
                }
            }
        }
    }
}

pub fn handle_file_override_confirm(
    session_ids: &[SessionID],
    id: i32,
    file_num: i32,
    is_upload: bool,
) -> bool {
    let Some(cache) = FILE_TRANSFER_JOBS.get() else {
        return false;
    };
    let Ok(cache) = cache.lock() else {
        return false;
    };
    for session_id in session_ids {
        if let Some(job) = cache.get(&(*session_id, id)) {
            let need_override = job.overwrite_existing;
            let target_session = *session_id;
            drop(cache);
            flutter_ffi::session_set_confirm_override_file(
                target_session,
                id,
                file_num,
                need_override,
                true,
                is_upload,
            );
            return true;
        }
    }
    false
}

#[derive(Debug, Default)]
struct LocalDirScan {
    has_files: bool,
    empty_rel_dirs: Vec<Vec<String>>,
}

fn scan_local_dir_tree(root: &Path, include_hidden: bool) -> Result<LocalDirScan, String> {
    let mut scan = LocalDirScan::default();
    let mut rel = Vec::new();
    scan_local_dir_recursive(root, include_hidden, &mut rel, &mut scan)?;
    Ok(scan)
}

fn scan_local_dir_recursive(
    dir: &Path,
    include_hidden: bool,
    rel: &mut Vec<String>,
    scan: &mut LocalDirScan,
) -> Result<bool, String> {
    let read_dir = std::fs::read_dir(dir)
        .map_err(|error| format!("failed to read local directory '{}': {error}", dir.display()))?;
    let mut has_any_visible_child = false;
    for entry_res in read_dir {
        let entry = entry_res.map_err(|error| {
            format!(
                "failed to iterate local directory '{}': {error}",
                dir.display()
            )
        })?;
        let name = entry.file_name().to_string_lossy().to_string();
        let meta = entry.metadata().map_err(|error| {
            format!(
                "failed to stat local entry '{}': {error}",
                entry.path().display()
            )
        })?;
        if !include_hidden && is_hidden_local_entry(&name, &meta) {
            continue;
        }
        has_any_visible_child = true;
        if meta.is_dir() {
            rel.push(name);
            let _ = scan_local_dir_recursive(&entry.path(), include_hidden, rel, scan)?;
            rel.pop();
        } else {
            scan.has_files = true;
        }
    }
    if !has_any_visible_child {
        scan.empty_rel_dirs.push(rel.clone());
    }
    Ok(has_any_visible_child)
}

fn is_hidden_local_entry(name: &str, meta: &std::fs::Metadata) -> bool {
    if name.starts_with('.') {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
        if (meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN) != 0 {
            return true;
        }
    }
    #[cfg(not(windows))]
    let _ = meta;
    false
}

fn looks_like_windows_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || path.contains('\\')
}

fn join_remote_path(base: &str, rel_components: &[String], is_windows: bool) -> String {
    if rel_components.is_empty() {
        return base.to_string();
    }
    let sep = if is_windows { '\\' } else { '/' };
    let trimmed = if base == "/" || base == "\\" {
        base
    } else {
        base.trim_end_matches(['/', '\\'])
    };
    let mut out = String::from(trimmed);
    for comp in rel_components {
        if comp.is_empty() || comp == "." || comp == ".." {
            continue;
        }
        if !out.is_empty() && !out.ends_with('/') && !out.ends_with('\\') {
            out.push(sep);
        }
        out.push_str(comp);
    }
    out
}

fn split_normalized_components(path: &str) -> Vec<&str> {
    path.split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != ".")
        .collect()
}

fn relative_remote_components(root: &str, child: &str) -> Option<Vec<String>> {
    let root_parts = split_normalized_components(root);
    let child_parts = split_normalized_components(child);
    if child_parts.len() < root_parts.len() {
        return None;
    }
    let case_insensitive = looks_like_windows_path(root) || looks_like_windows_path(child);
    for (r, c) in root_parts.iter().zip(child_parts.iter()) {
        let eq = if case_insensitive {
            r.eq_ignore_ascii_case(c)
        } else {
            r == c
        };
        if !eq {
            return None;
        }
    }
    let mut rel = Vec::with_capacity(child_parts.len() - root_parts.len());
    for part in &child_parts[root_parts.len()..] {
        if *part == ".." {
            return None;
        }
        rel.push((*part).to_string());
    }
    Some(rel)
}

#[cfg(test)]
mod file_transfer_tests {
    use super::*;

    #[test]
    fn join_remote_path_handles_windows_and_unix() {
        assert_eq!(
            join_remote_path(
                r"C:\Users\demo\out\",
                &["a".to_string(), "b".to_string()],
                true
            ),
            r"C:\Users\demo\out\a\b"
        );
        assert_eq!(
            join_remote_path("/tmp/out/", &["a".to_string(), "b".to_string()], false),
            "/tmp/out/a/b"
        );
        assert_eq!(join_remote_path("/tmp/out", &[], false), "/tmp/out");
    }

    #[test]
    fn relative_remote_components_strips_root_safely() {
        assert_eq!(
            relative_remote_components(r"C:\Data\Proj", r"c:\data\proj\sub\empty"),
            Some(vec!["sub".to_string(), "empty".to_string()])
        );
        assert_eq!(
            relative_remote_components("/var/data", "/var/data/a/b"),
            Some(vec!["a".to_string(), "b".to_string()])
        );
        assert_eq!(
            relative_remote_components("/var/data", "/var/data/../etc"),
            None
        );
    }

    #[test]
    fn tools_list_exposes_file_transfer_tools() {
        let value = tools_list();
        let names = value["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["name"].as_str())
            .collect::<Vec<_>>();
        for expected in [
            "open_file_transfer_session",
            "list_remote_dir",
            "create_remote_dir",
            "upload_path",
            "download_path",
            "get_file_transfer_status",
            "cancel_file_transfer",
            "open_port_forward_session",
            "list_port_forwards",
            "add_port_forward",
            "remove_port_forward",
            "list_peers",
            "list_sessions",
            "close_session",
            "terminal_exec",
            "mouse_scroll",
            "mouse_drag",
            "delete_remote_path",
            "rename_remote_path",
            "send_ctrl_alt_del",
            "lock_remote_screen",
            "toggle_privacy_mode",
            "elevate_session",
            "change_resolution",
            "toggle_virtual_display",
            "write_remote_clipboard",
            "read_remote_clipboard",
            "set_recording",
            "input_2fa",
            "list_ssh_targets",
            "peer_sftp_list",
            "peer_sftp_download",
            "peer_sftp_upload",
            "peer_ssh_exec",
        ] {
            assert!(names.contains(&expected), "missing MCP tool {expected}");
        }
        for tool in value["tools"].as_array().unwrap() {
            let name = tool["name"].as_str().unwrap_or("");
            if matches!(
                name,
                "list_ssh_targets"
                    | "peer_sftp_list"
                    | "peer_sftp_download"
                    | "peer_sftp_upload"
                    | "peer_ssh_exec"
            ) {
                let props = tool["inputSchema"]["properties"].as_object().unwrap();
                for forbidden in ["password", "passphrase", "privateKey", "private_key"] {
                    assert!(
                        !props.contains_key(forbidden),
                        "SSH/SFTP tool '{name}' must not accept '{forbidden}' in MCP args"
                    );
                }
            }
        }
    }

    #[test]
    fn classify_session_error_detects_unsupported_terminal_immediately() {
        let ev = SessionErrorEvent {
            seq: 1,
            msgtype: "error".to_string(),
            title: "Remote terminal not supported".to_string(),
            text: "Remote terminal is not supported by the remote side. Please upgrade to version 1.4.1 or higher.".to_string(),
        };
        assert!(matches!(
            classify_session_error(&ev),
            Some(SessionWaitOutcome::Unsupported(_))
        ));
        let lockout = SessionErrorEvent {
            seq: 2,
            msgtype: "error".to_string(),
            title: "Login Error".to_string(),
            text: "Too many wrong password attempts".to_string(),
        };
        assert!(matches!(
            classify_session_error(&lockout),
            Some(SessionWaitOutcome::Error(_))
        ));
    }

    #[test]
    fn extract_marked_terminal_output_strips_markers() {
        let raw = "C:\\>echo __S__\n__S__\nhello world\nline 2\nC:\\>echo __E__\n__E__\n";
        assert_eq!(
            extract_marked_terminal_output(raw, "__S__", "__E__", ""),
            Some(("hello world\nline 2".to_string(), None))
        );
    }

    #[test]
    fn extract_marked_terminal_output_keeps_unterminated_output_and_exit_code() {
        let raw = "user@host:~$ echo __S__\n__S__\nuser@host:~$ printf abc\nabcuser@host:~$ echo __E__:$?\n__E__:3\n";
        assert_eq!(
            extract_marked_terminal_output(raw, "__S__", "__E__", "printf abc"),
            Some(("abc".to_string(), Some(3)))
        );
    }

    #[test]
    fn terminal_buffer_trim_respects_char_boundaries() {
        let mut buffer = TerminalBuffer::default();
        buffer.text = "中".repeat(TERMINAL_CACHE_MAX_BYTES / 3 + 7);
        buffer.text.insert(0, 'a');
        trim_terminal_buffer(&mut buffer);
        assert!(buffer.text.len() <= TERMINAL_CACHE_MAX_BYTES);
        assert!(buffer.text.chars().all(|ch| ch == '中'));
        assert!(buffer.base > 0);
    }

    #[test]
    fn strip_terminal_ansi_removes_escapes_and_controls() {
        assert_eq!(
            strip_terminal_ansi("\u{1b}[1;32mok\u{1b}[0m\r\n\u{1b}]0;title\u{7}\u{1b}=\u{1b}(Bdone\u{8}"),
            "ok\ndone"
        );
        assert_eq!(incomplete_escape_start("abc\u{1b}[1;3"), 3);
        assert_eq!(incomplete_escape_start("abc\u{1b}[1;3m"), 9);
    }

    #[test]
    fn loopback_host_validation() {
        for host in ["127.0.0.1", "127.0.0.1:59940", "localhost", "LOCALHOST:59940", "[::1]", "[::1]:59940"] {
            assert!(is_loopback_host(host), "{host} should be accepted");
        }
        for host in ["evil.com", "127.0.0.1.evil.com", "localhost:abc", "[::1]x", "192.168.1.2:59940", ""] {
            assert!(!is_loopback_host(host), "{host} should be rejected");
        }
    }

    #[test]
    fn safe_path_components_reject_traversal() {
        assert!(is_safe_relative_component("sub"));
        assert!(!is_safe_relative_component(".."));
        assert!(!is_safe_relative_component("."));
        assert!(!is_safe_relative_component("C:"));
        assert!(!is_safe_relative_component("a\u{0}b"));
        assert!(!is_safe_relative_component(""));
    }

    #[test]
    fn rename_target_resolves_bare_names_against_parent() {
        assert_eq!(resolve_rename_target(r"C:\data\a.txt", "b.txt"), r"C:\data\b.txt");
        assert_eq!(resolve_rename_target("/var/data/a.txt", "b.txt"), "/var/data/b.txt");
        assert_eq!(resolve_rename_target("/var/data/a.txt", "/tmp/b.txt"), "/tmp/b.txt");
    }
}

fn optional_port_u16(args: &Map<String, Value>, key: &str) -> Result<Option<u16>, ProtocolError> {
    let Some(port) = optional_u32(args, key)? else {
        return Ok(None);
    };
    if !(1..=65535).contains(&port) {
        return Err(ProtocolError::new(
            -32602,
            format!("'{key}' must be between 1 and 65535"),
        ));
    }
    Ok(Some(port as u16))
}

fn required_port(args: &Map<String, Value>, key: &str) -> Result<i32, ProtocolError> {
    let port = required_i32(args, key)?;
    if !(1..=65535).contains(&port) {
        return Err(ProtocolError::new(
            -32602,
            format!("'{key}' must be between 1 and 65535"),
        ));
    }
    Ok(port)
}

fn port_forward_snapshots(peer_id: &str) -> Vec<AgentBridgeSessionSnapshot> {
    flutter::agent_bridge_list_sessions()
        .into_iter()
        .filter(|snapshot| {
            snapshot.peer_id == peer_id && snapshot.conn_type == ConnType::PORT_FORWARD
        })
        .collect()
}

fn port_forward_session_ids(peer_id: &str) -> HashSet<SessionID> {
    port_forward_snapshots(peer_id)
        .into_iter()
        .map(|snapshot| snapshot.session_id)
        .collect()
}

fn latest_port_forward_session(peer_id: &str) -> Option<AgentBridgeSessionSnapshot> {
    port_forward_snapshots(peer_id)
        .into_iter()
        .max_by_key(|snapshot| snapshot.session_id)
}

fn wait_for_port_forward_session(
    peer_id: &str,
    before: &HashSet<SessionID>,
    timeout: Duration,
) -> Option<AgentBridgeSessionSnapshot> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(snapshot) = port_forward_snapshots(peer_id)
            .into_iter()
            .find(|snapshot| !before.contains(&snapshot.session_id))
        {
            return Some(snapshot);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}

fn resolve_actual_port_forward_session_id(session_handle: &str) -> Result<SessionID, String> {
    if let Ok(session_id) = SessionID::from_str(session_handle) {
        if let Some(session) = flutter::sessions::get_session_by_session_id(&session_id) {
            if session.lc.read().unwrap().conn_type == ConnType::PORT_FORWARD {
                return Ok(session_id);
            }
        }
    }

    let state = lock_or_recover(desktop_session_registry())
        .get(session_handle)
        .cloned()
        .ok_or_else(|| format!("unknown port forward session '{session_handle}'"))?;

    if let Some(snapshot) = latest_port_forward_session(&state.peer_id) {
        lock_or_recover(desktop_session_registry())
            .entry(session_handle.to_string())
            .and_modify(|entry| entry.last_actual_session = Some(snapshot.session_id));
        return Ok(snapshot.session_id);
    }

    if let Some(session_id) = state.last_actual_session {
        if let Some(session) = flutter::sessions::get_session_by_session_id(&session_id) {
            if session.lc.read().unwrap().conn_type == ConnType::PORT_FORWARD {
                return Ok(session_id);
            }
        }
    }

    Err(format!(
        "port forward session '{}' for peer '{}' is not ready",
        session_handle, state.peer_id
    ))
}

fn session_port_forwards(session_id: SessionID) -> Vec<(i32, String, i32)> {
    flutter::sessions::get_session_by_session_id(&session_id)
        .map(|session| session.lc.read().unwrap().port_forwards.clone())
        .unwrap_or_default()
}

fn port_forwards_json(forwards: &[(i32, String, i32)]) -> Value {
    Value::Array(
        forwards
            .iter()
            .map(|(local_port, remote_host, remote_port)| {
                json!({
                    "localPort": local_port,
                    "remoteHost": if remote_host.is_empty() { "localhost" } else { remote_host.as_str() },
                    "remotePort": remote_port
                })
            })
            .collect(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PortForwardRuntimeState {
    Listening,
    Stopped,
    Error(String),
}

#[derive(Debug, Clone)]
struct PortForwardRuntimeEntry {
    seq: u64,
    /// Identifies the listener instance that owns this entry (the seq of its first event).
    generation: u64,
    state: PortForwardRuntimeState,
}

fn next_port_forward_event_seq() -> u64 {
    PORT_FORWARD_EVENT_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// Records that a listener started and returns its generation, which must be passed to
/// [`record_port_forward_stopped`] so a stale listener cannot clobber a newer one's state.
pub fn record_port_forward_listening(peer_id: &str, local_port: i32) -> u64 {
    let seq = next_port_forward_event_seq();
    let cache = PORT_FORWARD_STATES.get_or_init(|| Mutex::new(HashMap::new()));
    lock_or_recover(cache).insert(
        (peer_id.to_string(), local_port),
        PortForwardRuntimeEntry {
            seq,
            generation: seq,
            state: PortForwardRuntimeState::Listening,
        },
    );
    seq
}

pub fn record_port_forward_stopped(peer_id: &str, local_port: i32, generation: u64) {
    let Some(cache) = PORT_FORWARD_STATES.get() else {
        return;
    };
    let mut cache = lock_or_recover(cache);
    if let Some(entry) = cache.get_mut(&(peer_id.to_string(), local_port)) {
        if entry.generation == generation {
            entry.seq = next_port_forward_event_seq();
            entry.state = PortForwardRuntimeState::Stopped;
        }
    }
}

pub fn record_port_forward_error(peer_id: &str, local_port: i32, error: &str) {
    let seq = next_port_forward_event_seq();
    let cache = PORT_FORWARD_STATES.get_or_init(|| Mutex::new(HashMap::new()));
    lock_or_recover(cache).insert(
        (peer_id.to_string(), local_port),
        PortForwardRuntimeEntry {
            seq,
            generation: seq,
            state: PortForwardRuntimeState::Error(error.to_string()),
        },
    );
}

pub fn record_port_forward_conn_error(peer_id: &str, local_port: i32, error: &str) {
    let cache = PORT_FORWARD_CONN_ERRORS.get_or_init(|| Mutex::new(HashMap::new()));
    lock_or_recover(cache).insert((peer_id.to_string(), local_port), error.to_string());
}

pub(crate) fn take_port_forward_conn_error_for_tunnel(
    peer_id: &str,
    local_port: i32,
) -> Option<String> {
    PORT_FORWARD_CONN_ERRORS
        .get()
        .and_then(|cache| lock_or_recover(cache).remove(&(peer_id.to_string(), local_port)))
}

pub(crate) fn ensure_headless_port_forward_session_for_tunnel(
    peer_id: &str,
) -> Result<SessionID, String> {
    // Prefer an existing tunnel-owned headless PF session first; fall back to any live PF session.
    if let Some(owned) = TUNNEL_OWNED_PF_SESSIONS.get() {
        let owned = lock_or_recover(owned);
        if let Some(snapshot) = port_forward_snapshots(peer_id)
            .into_iter()
            .find(|s| owned.contains(&s.session_id))
        {
            return Ok(snapshot.session_id);
        }
    }
    if let Some(snapshot) = latest_port_forward_session(peer_id) {
        return Ok(snapshot.session_id);
    }
    let sid = start_headless_session(peer_id, ConnType::PORT_FORWARD)?;
    let owned = TUNNEL_OWNED_PF_SESSIONS.get_or_init(|| Mutex::new(HashSet::new()));
    lock_or_recover(owned).insert(sid);
    Ok(sid)
}

pub(crate) fn is_port_forward_listening_for_tunnel(
    peer_id: &str,
    session_id: SessionID,
    local_port: i32,
) -> bool {
    if flutter::sessions::get_session_by_session_id(&session_id).is_none() {
        return false;
    }
    get_port_forward_state(peer_id, local_port)
        .map(|entry| entry.state == PortForwardRuntimeState::Listening)
        .unwrap_or(false)
}

pub(crate) fn add_port_forward_for_tunnel(
    session_id: SessionID,
    peer_id: &str,
    local_port: i32,
    remote_host: &str,
    remote_port: i32,
) -> Result<(), String> {
    let before_seq = get_port_forward_state(peer_id, local_port)
        .map(|entry| entry.seq)
        .unwrap_or(0);
    flutter_ffi::session_add_port_forward(
        session_id,
        local_port,
        remote_host.to_string(),
        remote_port,
    );
    let state = wait_for_port_forward_state_after(
        peer_id,
        local_port,
        before_seq,
        Duration::from_secs(5),
    );
    match state.as_ref().map(|entry| &entry.state) {
        Some(PortForwardRuntimeState::Listening) => Ok(()),
        Some(PortForwardRuntimeState::Error(err)) => {
            flutter_ffi::session_remove_port_forward(session_id, local_port);
            Err(format!("listener bind error on 127.0.0.1:{local_port}: {err}"))
        }
        Some(PortForwardRuntimeState::Stopped) | None => {
            flutter_ffi::session_remove_port_forward(session_id, local_port);
            Err(format!(
                "timed out waiting for RustDesk port-forward listener on 127.0.0.1:{local_port}"
            ))
        }
    }
}

pub(crate) fn remove_port_forward_for_tunnel(session_id: SessionID, local_port: u16) {
    if flutter::sessions::get_session_by_session_id(&session_id).is_none() {
        return;
    }
    flutter_ffi::session_remove_port_forward(session_id, local_port as i32);
    // P1-7: Only close PF sessions that were created by the tunnel pool itself (never a user's session).
    let is_tunnel_owned = TUNNEL_OWNED_PF_SESSIONS
        .get()
        .map(|owned| lock_or_recover(owned).contains(&session_id))
        .unwrap_or(false);
    if is_tunnel_owned && session_port_forwards(session_id).is_empty() {
        flutter_ffi::session_close(session_id);
    }
}

fn get_port_forward_state(peer_id: &str, local_port: i32) -> Option<PortForwardRuntimeEntry> {
    PORT_FORWARD_STATES
        .get()
        .and_then(|cache| lock_or_recover(cache).get(&(peer_id.to_string(), local_port)).cloned())
}

fn wait_for_port_forward_state_after(
    peer_id: &str,
    local_port: i32,
    before_seq: u64,
    timeout: Duration,
) -> Option<PortForwardRuntimeEntry> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(entry) = get_port_forward_state(peer_id, local_port) {
            if entry.seq > before_seq {
                return Some(entry);
            }
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    None
}

fn peer_id_for_port_forward_session(session_id: SessionID) -> Option<String> {
    flutter::sessions::get_session_by_session_id(&session_id)
        .map(|session| session.lc.read().unwrap().get_id().to_string())
}

fn open_port_forward_session(peer_id: &str, headless: bool) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    clear_local_input_lock_for_peer(peer_id);

    if let Some(snapshot) = latest_port_forward_session(peer_id) {
        let session_handle =
            new_session_handle(peer_id, ConnType::PORT_FORWARD, Some(snapshot.session_id));
        let needs_password = flutter_ffi::session_get_remember(snapshot.session_id)
            .map(|remember| !remember)
            .unwrap_or(true);
        let forwards = session_port_forwards(snapshot.session_id);
        return Ok(json!({
            "success": true,
            "session": session_handle,
            "actualSession": snapshot.session_id.to_string(),
            "peerId": peer_id,
            "headless": snapshot.headless,
            "needsPassword": needs_password,
            "portForwards": port_forwards_json(&forwards)
        }));
    }

    let snapshot = if headless {
        let session_id = start_headless_session(peer_id, ConnType::PORT_FORWARD)?;
        session_snapshot(session_id).ok_or_else(|| {
            format!("RustDesk did not open a headless port forward session for '{peer_id}'")
        })?
    } else {
        let before = port_forward_session_ids(peer_id);
        crate::run_me(vec!["--port-forward", peer_id]).map_err(|error| {
            format!(
                "failed to launch the RustDesk port forward connection for '{peer_id}': {error}"
            )
        })?;

        wait_for_port_forward_session(peer_id, &before, SESSION_OPEN_TIMEOUT)
            .or_else(|| latest_port_forward_session(peer_id))
            .ok_or_else(|| {
                format!("RustDesk did not open a port forward session for '{peer_id}'")
            })?
    };
    let session_handle =
        new_session_handle(peer_id, ConnType::PORT_FORWARD, Some(snapshot.session_id));
    let needs_password = flutter_ffi::session_get_remember(snapshot.session_id)
        .map(|remember| !remember)
        .unwrap_or(true);
    let forwards = session_port_forwards(snapshot.session_id);

    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": snapshot.session_id.to_string(),
        "peerId": peer_id,
        "headless": snapshot.headless,
        "needsPassword": needs_password,
        "portForwards": port_forwards_json(&forwards)
    }))
}

fn list_port_forwards(session_handle: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_port_forward_session_id(session_handle)?;
    let forwards = session_port_forwards(session_id);
    let peer_id = peer_id_for_port_forward_session(session_id).unwrap_or_default();
    let mut entries = port_forwards_json(&forwards);
    if let Value::Array(items) = &mut entries {
        for (item, (local_port, _, _)) in items.iter_mut().zip(forwards.iter()) {
            let (state, error) = match get_port_forward_state(&peer_id, *local_port).map(|entry| entry.state) {
                Some(PortForwardRuntimeState::Listening) => ("listening", None),
                Some(PortForwardRuntimeState::Stopped) => ("stopped", None),
                Some(PortForwardRuntimeState::Error(error)) => ("error", Some(error)),
                None => ("unknown", None),
            };
            if let Value::Object(map) = item {
                map.insert("state".to_string(), json!(state));
                map.insert("error".to_string(), json!(error));
            }
        }
    }
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "count": forwards.len(),
        "portForwards": entries
    }))
}

fn add_port_forward(
    session_handle: &str,
    local_port: i32,
    remote_host: &str,
    remote_port: i32,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_port_forward_session_id(session_handle)?;
    let host = if remote_host.trim().is_empty() {
        "localhost".to_string()
    } else {
        remote_host.trim().to_string()
    };

    let peer_id = peer_id_for_port_forward_session(session_id)
        .ok_or_else(|| format!("unknown port forward session '{session_handle}'"))?;
    let previous = get_port_forward_state(&peer_id, local_port);
    let existing = session_port_forwards(session_id);
    if existing.iter().any(|(port, _, _)| *port == local_port) {
        let listening = previous
            .as_ref()
            .map(|entry| entry.state == PortForwardRuntimeState::Listening)
            .unwrap_or(false);
        if listening {
            return Err(format!(
                "localPort {local_port} is already forwarded on session '{session_handle}'"
            ));
        }
        // A saved rule that is not listening (bind failure / stopped): replace it.
        flutter_ffi::session_remove_port_forward(session_id, local_port);
    }
    let before_seq = previous.map(|entry| entry.seq).unwrap_or(0);

    flutter_ffi::session_add_port_forward(session_id, local_port, host.clone(), remote_port);
    let state = wait_for_port_forward_state_after(
        &peer_id,
        local_port,
        before_seq,
        Duration::from_secs(5),
    );
    let listening = match state.as_ref().map(|entry| &entry.state) {
        Some(PortForwardRuntimeState::Listening) => true,
        Some(PortForwardRuntimeState::Error(err)) => {
            flutter_ffi::session_remove_port_forward(session_id, local_port);
            return Err(format!(
                "failed to listen on 127.0.0.1:{local_port} for '{host}:{remote_port}': {err}"
            ));
        }
        Some(PortForwardRuntimeState::Stopped) | None => false,
    };
    let forwards = session_port_forwards(session_id);

    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "localPort": local_port,
        "remoteHost": host,
        "remotePort": remote_port,
        "listening": listening,
        "portForwards": port_forwards_json(&forwards)
    }))
}

fn remove_port_forward(session_handle: &str, local_port: i32) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_port_forward_session_id(session_handle)?;
    let peer_id = peer_id_for_port_forward_session(session_id)
        .ok_or_else(|| format!("unknown port forward session '{session_handle}'"))?;
    let configured = session_port_forwards(session_id)
        .iter()
        .any(|(port, _, _)| *port == local_port);
    let prev = get_port_forward_state(&peer_id, local_port);
    if !configured && prev.is_none() {
        return Err(format!(
            "localPort {local_port} is not forwarded on session '{session_handle}'"
        ));
    }
    let was_listening = prev
        .as_ref()
        .map(|entry| entry.state == PortForwardRuntimeState::Listening)
        .unwrap_or(false);
    let before_seq = prev.map(|entry| entry.seq).unwrap_or(0);

    flutter_ffi::session_remove_port_forward(session_id, local_port);
    if was_listening {
        let stopped = wait_for_port_forward_state_after(
            &peer_id,
            local_port,
            before_seq,
            Duration::from_secs(5),
        )
        .map(|entry| entry.state == PortForwardRuntimeState::Stopped)
        .unwrap_or(false);
        if !stopped {
            return Err(format!(
                "the rule for localPort {local_port} was removed, but its listener did not stop within 5s and may still be bound"
            ));
        }
    } else {
        std::thread::sleep(Duration::from_millis(120));
    }
    let forwards = session_port_forwards(session_id);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "removedLocalPort": local_port,
        "closed": true,
        "portForwards": port_forwards_json(&forwards)
    }))
}

fn required_bool(args: &Map<String, Value>, key: &str) -> Result<bool, ProtocolError> {
    args.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| ProtocolError::new(-32602, format!("missing or invalid boolean '{key}'")))
}

fn optional_i32(args: &Map<String, Value>, key: &str) -> Result<Option<i32>, ProtocolError> {
    let Some(value) = args.get(key) else {
        return Ok(None);
    };
    let value = value
        .as_i64()
        .ok_or_else(|| ProtocolError::new(-32602, format!("'{key}' must be an integer")))?;
    let value = value.try_into().map_err(|_| {
        ProtocolError::new(
            -32602,
            format!("'{key}' is outside the supported integer range"),
        )
    })?;
    Ok(Some(value))
}

#[derive(Debug, Clone)]
struct CachedClipboard {
    text: String,
    format: String,
    truncated: bool,
    updated_at_ms: u64,
}

fn clipboard_format_name(format: ClipboardFormat) -> &'static str {
    match format {
        ClipboardFormat::Text => "text",
        ClipboardFormat::Rtf => "rtf",
        ClipboardFormat::Html => "html",
        ClipboardFormat::ImageRgba => "image_rgba",
        ClipboardFormat::ImagePng => "image_png",
        ClipboardFormat::ImageSvg => "image_svg",
        _ => "other",
    }
}

fn truncate_to_char_boundary(text: &mut String, max_bytes: usize) -> bool {
    if text.len() <= max_bytes {
        return false;
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text.truncate(cut);
    true
}

pub fn record_remote_clipboards(peer_id: &str, clipboards: &[Clipboard]) {
    if peer_id.is_empty() || clipboards.is_empty() || !mcp_enabled() {
        return;
    }
    let mut latest: Option<CachedClipboard> = None;
    let mut first_format: Option<&'static str> = None;
    for cb in clipboards {
        let format = cb.format.enum_value_or_default();
        if format != ClipboardFormat::Text {
            if first_format.is_none() {
                first_format = Some(clipboard_format_name(format));
            }
            continue;
        }
        // Bound the work done on untrusted peer data before (and after) decompression.
        if cb.content.len() > CLIPBOARD_MAX_BYTES {
            continue;
        }
        let bytes = if cb.compress {
            hbb_common::compress::decompress(&cb.content)
        } else {
            cb.content.to_vec()
        };
        let mut text = String::from_utf8_lossy(&bytes).into_owned();
        let truncated = truncate_to_char_boundary(&mut text, CLIPBOARD_MAX_BYTES);
        latest = Some(CachedClipboard {
            text,
            format: "text".to_string(),
            truncated,
            updated_at_ms: 0,
        });
    }
    let mut entry = match (latest, first_format) {
        (Some(entry), _) => entry,
        // The peer copied non-text content: drop the stale text so callers do not read it.
        (None, Some(format)) => CachedClipboard {
            text: String::new(),
            format: format.to_string(),
            truncated: false,
            updated_at_ms: 0,
        },
        (None, None) => return,
    };
    entry.updated_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or_default();
    let cache = REMOTE_CLIPBOARD_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    lock_or_recover(cache).insert(peer_id.to_string(), entry);
}

fn conn_type_name(conn_type: ConnType) -> &'static str {
    match conn_type {
        ConnType::DEFAULT_CONN => "desktop",
        ConnType::FILE_TRANSFER => "file_transfer",
        ConnType::PORT_FORWARD => "port_forward",
        ConnType::RDP => "rdp",
        ConnType::VIEW_CAMERA => "view_camera",
        ConnType::TERMINAL => "terminal",
    }
}

fn sanitize_peer_entry(value: &Value, fav_set: &HashSet<String>, source: &str) -> Option<Value> {
    let obj = value.as_object()?;
    let id = obj.get("id").and_then(Value::as_str)?.trim();
    if id.is_empty() {
        return None;
    }
    let pick = |key: &str| {
        obj.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    Some(json!({
        "id": id,
        "alias": pick("alias"),
        "hostname": pick("hostname"),
        "username": pick("username"),
        "platform": pick("platform"),
        "favorite": fav_set.contains(id),
        "source": source
    }))
}

fn list_peers(include_lan: bool) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let fav_ids = flutter_ffi::main_get_fav();
    let fav_set: HashSet<String> = fav_ids.iter().cloned().collect();

    let recent_json = flutter_ffi::main_load_recent_peers_for_ab("[]".to_string());
    let mut peers = Vec::new();
    let mut seen = HashSet::new();
    if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&recent_json) {
        for item in &items {
            if let Some(peer) = sanitize_peer_entry(item, &fav_set, "recent") {
                if let Some(id) = peer.get("id").and_then(Value::as_str) {
                    if seen.insert(id.to_string()) {
                        peers.push(peer);
                    }
                }
            }
        }
    }

    if include_lan {
        let lan_json = flutter_ffi::main_get_lan_peers();
        if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&lan_json) {
            for item in &items {
                if let Some(peer) = sanitize_peer_entry(item, &fav_set, "lan") {
                    if let Some(id) = peer.get("id").and_then(Value::as_str) {
                        if seen.insert(id.to_string()) {
                            peers.push(peer);
                        }
                    }
                }
            }
        }
    }

    // Favorites that are neither recent nor discovered on the LAN would otherwise be listed
    // in `favorites` without any peer details.
    for id in &fav_ids {
        let id = id.trim();
        if id.is_empty() || seen.contains(id) {
            continue;
        }
        let config = PeerConfig::load(id);
        seen.insert(id.to_string());
        peers.push(json!({
            "id": id,
            "alias": config.options.get("alias").cloned().unwrap_or_default(),
            "hostname": config.info.hostname.clone(),
            "username": config.info.username.clone(),
            "platform": config.info.platform.clone(),
            "favorite": true,
            "source": "favorite"
        }));
    }

    Ok(json!({
        "success": true,
        "count": peers.len(),
        "favorites": fav_ids,
        "peers": peers
    }))
}

fn list_sessions() -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let snapshots = flutter::agent_bridge_list_sessions();
    let registry_snapshot: Vec<(String, DesktopSessionHandle)> = desktop_session_registry()
        .lock()
        .map(|reg| reg.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();

    let sessions = snapshots
        .into_iter()
        .map(|snapshot| {
            let handles = registry_snapshot
                .iter()
                .filter(|(_, entry)| {
                    entry.conn_type == snapshot.conn_type
                        && entry.peer_id == snapshot.peer_id
                        && entry.last_actual_session == Some(snapshot.session_id)
                })
                .map(|(handle, _)| handle.clone())
                .collect::<Vec<_>>();
            let connected = match snapshot.conn_type {
                ConnType::DEFAULT_CONN => snapshot.width > 0 && snapshot.height > 0,
                ConnType::FILE_TRANSFER => {
                    snapshot.peer_ready || has_cached_remote_dir(snapshot.session_id)
                }
                ConnType::TERMINAL => snapshot.peer_ready,
                ConnType::PORT_FORWARD => snapshot.peer_ready,
                _ => snapshot.peer_ready || (snapshot.width > 0 && snapshot.height > 0),
            };
            json!({
                "actualSession": snapshot.session_id.to_string(),
                "handles": handles,
                "peerId": snapshot.peer_id,
                "connType": conn_type_name(snapshot.conn_type),
                "peerPlatform": snapshot.peer_platform,
                "headless": snapshot.headless,
                "connected": connected,
                "display": snapshot.display,
                "displays": displays_json(&snapshot.displays)
            })
        })
        .collect::<Vec<_>>();

    Ok(json!({
        "success": true,
        "count": sessions.len(),
        "sessions": sessions
    }))
}

fn resolve_any_session_id_including_raw(session_handle: &str) -> Result<SessionID, String> {
    if let Ok(session_id) = resolve_actual_session_any(session_handle) {
        return Ok(session_id);
    }
    if let Ok(session_id) = SessionID::from_str(session_handle) {
        if flutter::sessions::get_session_by_session_id(&session_id).is_some() {
            return Ok(session_id);
        }
    }
    Err(format!("unknown session '{session_handle}'"))
}

fn close_session(session_handle: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_any_session_id_including_raw(session_handle)?;
    let peer_id = flutter::sessions::get_session_by_session_id(&session_id)
        .map(|session| session.lc.read().unwrap().get_id().to_string())
        .unwrap_or_default();

    flutter_ffi::session_close(session_id);
    if let Ok(mut reg) = desktop_session_registry().lock() {
        reg.remove(session_handle);
        reg.retain(|_, entry| entry.last_actual_session != Some(session_id));
    }

    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "peerId": peer_id,
        "closed": true
    }))
}

struct MarkerLine {
    start: usize,
    end: usize,
    suffix: String,
}

/// Finds the first complete (newline-terminated) line whose trimmed content is `marker`,
/// optionally followed by `:<suffix>` when `allow_suffix` is set.
fn find_marker_line(text: &str, marker: &str, allow_suffix: bool) -> Option<MarkerLine> {
    let mut line_start = 0usize;
    while let Some(rel) = text[line_start..].find('\n') {
        let line_end = line_start + rel;
        let line = text[line_start..line_end].trim();
        if let Some(rest) = line.strip_prefix(marker) {
            if rest.is_empty() || (allow_suffix && rest.starts_with(':')) {
                return Some(MarkerLine {
                    start: line_start,
                    end: line_end + 1,
                    suffix: rest.trim_start_matches(':').trim().to_string(),
                });
            }
        }
        line_start = line_end + 1;
    }
    None
}

/// Extracts the shell prompt printed in front of the echoed `echo <marker>` input line.
fn detect_terminal_prompt(before_marker: &str, marker: &str) -> String {
    let echo = format!("echo {marker}");
    let Some(pos) = before_marker.rfind(echo.as_str()) else {
        return String::new();
    };
    let line_begin = before_marker[..pos].rfind('\n').map(|idx| idx + 1).unwrap_or(0);
    before_marker[line_begin..pos].trim().to_string()
}

/// Removes the echoed command line, the echoed end-marker input and trailing prompts from
/// the text captured between the start and end marker lines. Output that was not
/// terminated by a newline (and therefore shares a line with the next prompt) is kept.
fn clean_marked_body(
    body: &str,
    command: &str,
    prompt: &str,
    end_marker: &str,
    strip_command_echo: bool,
) -> String {
    let mut lines: Vec<String> = body.split('\n').map(|line| line.to_string()).collect();
    if strip_command_echo {
        while lines
            .first()
            .map(|line| line.trim().is_empty())
            .unwrap_or(false)
        {
            lines.remove(0);
        }
        let first_command_line = command.lines().next().unwrap_or_default().trim();
        if !first_command_line.is_empty() {
            let is_echo = lines
                .first()
                .map(|line| line.trim_end().ends_with(first_command_line))
                .unwrap_or(false);
            if is_echo {
                lines.remove(0);
            }
        }
    }
    while lines
        .last()
        .map(|line| line.trim().is_empty())
        .unwrap_or(false)
    {
        lines.pop();
    }
    let echo_end = format!("echo {end_marker}");
    if let Some(last) = lines.pop() {
        let kept = match last.find(echo_end.as_str()) {
            Some(pos) => {
                let head = last[..pos].trim_end();
                let head = if prompt.is_empty() {
                    head
                } else {
                    head.strip_suffix(prompt).unwrap_or(head)
                };
                head.to_string()
            }
            None => last,
        };
        if !kept.trim().is_empty() {
            lines.push(kept);
        }
    }
    while lines
        .last()
        .map(|line| {
            let trimmed = line.trim();
            trimmed.is_empty() || (!prompt.is_empty() && trimmed == prompt)
        })
        .unwrap_or(false)
    {
        lines.pop();
    }
    lines.join("\n")
}

/// Extracts the output between the start and end marker lines from a complete, ANSI-stripped
/// transcript. Returns the cleaned output and the exit code reported after the end marker.
fn extract_marked_terminal_output(
    text: &str,
    start_marker: &str,
    end_marker: &str,
    command: &str,
) -> Option<(String, Option<i32>)> {
    let start = find_marker_line(text, start_marker, false)?;
    let prompt = detect_terminal_prompt(&text[..start.start], start_marker);
    let rest = &text[start.end..];
    let end = find_marker_line(rest, end_marker, true)?;
    let output = clean_marked_body(&rest[..end.start], command, &prompt, end_marker, true);
    Some((output, end.suffix.parse::<i32>().ok()))
}

/// Allows at most one `terminal_exec` per (session, terminal) at a time; markers and
/// captured output of concurrent executions would otherwise interleave.
struct TerminalExecGuard {
    key: (SessionID, i32),
}

impl TerminalExecGuard {
    fn acquire(session_id: SessionID, terminal_id: i32) -> Option<Self> {
        let busy = TERMINAL_EXEC_BUSY.get_or_init(|| Mutex::new(HashSet::new()));
        if lock_or_recover(busy).insert((session_id, terminal_id)) {
            Some(Self {
                key: (session_id, terminal_id),
            })
        } else {
            None
        }
    }
}

impl Drop for TerminalExecGuard {
    fn drop(&mut self) {
        if let Some(busy) = TERMINAL_EXEC_BUSY.get() {
            lock_or_recover(busy).remove(&self.key);
        }
    }
}

fn terminal_closed_note(text: &str, terminal_id: i32) -> Option<String> {
    for prefix in [
        format!("[terminal closed {terminal_id},"),
        format!("[terminal error {terminal_id}:"),
    ] {
        if let Some(pos) = text.find(prefix.as_str()) {
            let note = &text[pos..];
            let note_end = note.find(']').map(|idx| idx + 1).unwrap_or(note.len());
            return Some(note[..note_end].to_string());
        }
    }
    None
}

fn tail_chars(text: &str, limit: usize) -> (String, bool) {
    let count = text.chars().count();
    if count <= limit {
        (text.to_string(), false)
    } else {
        (text.chars().skip(count - limit).collect(), true)
    }
}

fn terminal_exec(
    session_handle: &str,
    terminal_id: i32,
    command: &str,
    timeout_seconds: u32,
    limit: usize,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let command_line = command.trim_end_matches(['\r', '\n']);
    if command_line.trim().is_empty() {
        return Err("command must not be empty".to_string());
    }
    let session_id = resolve_actual_terminal_session_id(session_handle)?;
    open_pending_terminal_if_ready(session_id);
    let session = flutter::sessions::get_session_by_session_id(&session_id)
        .ok_or_else(|| format!("unknown terminal session '{session_handle}'"))?;
    let is_windows = session.peer_platform().eq_ignore_ascii_case("Windows");
    let _guard = TerminalExecGuard::acquire(session_id, terminal_id).ok_or_else(|| {
        format!(
            "another terminal_exec is still running on terminal {terminal_id} of session '{session_handle}'"
        )
    })?;

    let nonce = TERMINAL_EXEC_NONCE.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default();
    let start_marker = format!("__RDMCP_S_{ts}_{nonce}__");
    let end_marker = format!("__RDMCP_E_{ts}_{nonce}__");
    // `%ERRORLEVEL%` is expanded by cmd.exe; `$?` by POSIX shells. Shells that do not expand
    // them simply print the literal text, which yields `exitCode: null`.
    let end_echo = if is_windows {
        format!("echo {end_marker}:%ERRORLEVEL%\r")
    } else {
        format!("echo {end_marker}:$?\r")
    };

    let deadline = Instant::now() + Duration::from_secs(timeout_seconds as u64);
    let start_deadline = std::cmp::min(deadline, Instant::now() + TERMINAL_EXEC_START_TIMEOUT);
    let mut read_pos = terminal_output_end(session_id, terminal_id);
    let mut carry = String::new();
    let mut clean = String::new();
    let mut prompt = String::new();
    let mut started = false;
    let mut lost_output = false;
    let mut front_truncated = false;

    flutter_ffi::session_send_terminal_input(
        session_id,
        terminal_id,
        format!("echo {start_marker}\r"),
    );

    loop {
        let (chunk, next_pos, lost) = terminal_output_since(session_id, terminal_id, read_pos);
        read_pos = next_pos;
        lost_output |= lost;
        if !chunk.is_empty() {
            carry.push_str(&chunk);
            let split = incomplete_escape_start(&carry);
            let pending = carry.split_off(split);
            clean.push_str(&strip_terminal_ansi(&carry));
            carry = pending;
        }

        if let Some(note) = terminal_closed_note(&clean, terminal_id) {
            let (tail, truncated) = tail_chars(&clean, limit);
            return Ok(json!({
                "success": false,
                "session": session_handle,
                "actualSession": session_id.to_string(),
                "terminalId": terminal_id,
                "command": command,
                "completed": false,
                "terminalClosed": true,
                "error": note,
                "output": tail,
                "truncated": truncated || lost_output || front_truncated
            }));
        }

        if !started {
            if let Some(marker) = find_marker_line(&clean, &start_marker, false) {
                prompt = detect_terminal_prompt(&clean[..marker.start], &start_marker);
                clean.drain(..marker.end);
                started = true;
                flutter_ffi::session_send_terminal_input(
                    session_id,
                    terminal_id,
                    format!("{command_line}\r"),
                );
                std::thread::sleep(Duration::from_millis(30));
                flutter_ffi::session_send_terminal_input(session_id, terminal_id, end_echo.clone());
                continue;
            }
            if Instant::now() >= start_deadline {
                let (tail, _) = tail_chars(&clean, limit);
                return Err(format!(
                    "terminal {terminal_id} did not respond to the start marker within {}s; make sure the terminal is open and authenticated. Recent output: {tail}",
                    TERMINAL_EXEC_START_TIMEOUT.as_secs()
                ));
            }
        } else if let Some(marker) = find_marker_line(&clean, &end_marker, true) {
            let output = clean_marked_body(
                &clean[..marker.start],
                command_line,
                &prompt,
                &end_marker,
                !front_truncated,
            );
            let exit_code = marker.suffix.parse::<i32>().ok();
            let (output, truncated) = tail_chars(&output, limit);
            return Ok(json!({
                "success": true,
                "session": session_handle,
                "actualSession": session_id.to_string(),
                "terminalId": terminal_id,
                "command": command,
                "completed": true,
                "exitCode": exit_code,
                "output": output,
                "truncated": truncated || lost_output || front_truncated
            }));
        }

        if clean.len() > TERMINAL_EXEC_MAX_COLLECT_BYTES {
            let mut cut = clean.len() - TERMINAL_EXEC_MAX_COLLECT_BYTES;
            while cut < clean.len() && !clean.is_char_boundary(cut) {
                cut += 1;
            }
            clean.drain(..cut);
            front_truncated = true;
        }

        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let (tail, truncated) = tail_chars(&clean, limit);
    Ok(json!({
        "success": false,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "terminalId": terminal_id,
        "command": command,
        "completed": false,
        "timedOut": true,
        "output": tail,
        "truncated": truncated || lost_output || front_truncated
    }))
}

fn mouse_scroll(
    session_handle: &str,
    delta_y: i32,
    delta_x: i32,
    x: Option<i32>,
    y: Option<i32>,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let position = match (x, y) {
        (Some(px), Some(py)) => Some((px, py)),
        (None, None) => None,
        _ => return Err("x and y must be provided together".to_string()),
    };
    // Deltas are wheel notches; the remote side scales each notch (e.g. x120 on Windows).
    let delta_y = delta_y.clamp(-MOUSE_SCROLL_MAX_NOTCHES, MOUSE_SCROLL_MAX_NOTCHES);
    let delta_x = delta_x.clamp(-MOUSE_SCROLL_MAX_NOTCHES, MOUSE_SCROLL_MAX_NOTCHES);
    if delta_x == 0 && delta_y == 0 {
        return Err("deltaY or deltaX must be non-zero".to_string());
    }
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = desktop_session(session_handle)?;
    if let Some((px, py)) = position {
        session.send_mouse_agent(MOUSE_TYPE_MOVE, px, py, false, false, false, false);
        std::thread::sleep(Duration::from_millis(30));
    }
    session.send_mouse_agent(MOUSE_TYPE_WHEEL, delta_x, delta_y, false, false, false, false);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "deltaX": delta_x,
        "deltaY": delta_y,
        "x": x,
        "y": y
    }))
}

fn mouse_drag(
    session_handle: &str,
    from_x: i32,
    from_y: i32,
    to_x: i32,
    to_y: i32,
    button: &str,
    steps: u32,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = desktop_session(session_handle)?;
    let button_mask = mouse_button_mask(button)?;

    session.send_mouse_agent(MOUSE_TYPE_MOVE, from_x, from_y, false, false, false, false);
    std::thread::sleep(Duration::from_millis(25));
    session.send_mouse_agent(
        button_mask << 3 | MOUSE_TYPE_DOWN,
        from_x,
        from_y,
        false,
        false,
        false,
        false,
    );
    let step_count = steps.max(1);
    for idx in 1..=step_count {
        let ratio = idx as f64 / step_count as f64;
        let cur_x = from_x + ((to_x - from_x) as f64 * ratio).round() as i32;
        let cur_y = from_y + ((to_y - from_y) as f64 * ratio).round() as i32;
        std::thread::sleep(Duration::from_millis(15));
        session.send_mouse_agent(MOUSE_TYPE_MOVE, cur_x, cur_y, false, false, false, false);
    }
    std::thread::sleep(Duration::from_millis(20));
    session.send_mouse_agent(
        button_mask << 3 | MOUSE_TYPE_UP,
        to_x,
        to_y,
        false,
        false,
        false,
        false,
    );

    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "fromX": from_x,
        "fromY": from_y,
        "toX": to_x,
        "toY": to_y,
        "button": button,
        "steps": step_count
    }))
}

fn delete_remote_path(
    session_handle: &str,
    path: &str,
    recursive: bool,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    if path.trim().is_empty() {
        return Err("path must not be empty".to_string());
    }
    let session_id = resolve_actual_file_transfer_session_id(session_handle)?;
    let session = flutter::sessions::get_session_by_session_id(&session_id)
        .ok_or_else(|| format!("unknown file transfer session '{session_handle}'"))?;

    if !recursive {
        let job_id = next_mcp_file_job_id();
        register_file_transfer_job(
            session_id,
            FileTransferJobState::new(job_id, FileTransferDirection::Delete, "", path, false, true),
        );
        flutter_ffi::session_remove_file(session_id, job_id, path.to_string(), 0, true);
        let state = wait_for_job_outcome(session_id, job_id, FILE_CREATE_DIR_WAIT_TIMEOUT, || {
            format!("timed out deleting remote path '{path}' (job {job_id})")
        });
        return match state {
            Ok(_) => Ok(delete_result_json(session_handle, session_id, job_id, path, false, 0)),
            Err(file_error) => {
                // `remove_file` fails on directories; delete the directory only if it is empty.
                let listing = list_remote_dir(&session_id.to_string(), path, true).ok();
                let entry_count = listing
                    .as_ref()
                    .filter(|value| value["pathMatched"].as_bool().unwrap_or(false))
                    .and_then(|value| value["count"].as_u64());
                match entry_count {
                    Some(0) => {
                        let dir_job = remove_remote_empty_dirs(session_id, path)?;
                        Ok(delete_result_json(session_handle, session_id, dir_job, path, false, 0))
                    }
                    Some(count) => Err(format!(
                        "'{path}' is a directory with {count} entries; pass recursive=true to delete it"
                    )),
                    None => Err(file_error),
                }
            }
        };
    }

    // Recursive delete mirrors the RustDesk UI flow: enumerate every file below `path`,
    // delete them one by one (the io loop chains the removals once no-confirm is set),
    // then remove the remaining (now empty) directory tree.
    let job_id = next_mcp_file_job_id();
    register_file_transfer_job(
        session_id,
        FileTransferJobState::new(job_id, FileTransferDirection::Delete, "", path, true, true),
    );
    flutter_ffi::session_read_dir_to_remove_recursive(session_id, job_id, path.to_string(), true, true);
    let listed = wait_for_file_job_listing(session_id, job_id, FILE_DIR_WAIT_TIMEOUT)
        .ok_or_else(|| format!("timed out listing remote path '{path}' for deletion (job {job_id})"))?;
    if listed.status == FileTransferStatus::Error {
        return Err(listed
            .error
            .unwrap_or_else(|| format!("failed to list remote path '{path}' for deletion")));
    }

    let mut deleted_files = 0usize;
    if listed.total_files > 0 {
        let first_name = listed.first_entry_name.clone().unwrap_or_default();
        let first_path = if first_name.is_empty() {
            path.to_string()
        } else {
            format!("{}{}{}", path, session.get_path_sep(true), first_name)
        };
        session.send(Data::SetNoConfirm(job_id));
        flutter_ffi::session_remove_file(session_id, job_id, first_path, 0, true);
        let per_file_budget = Duration::from_millis(200).saturating_mul(listed.total_files.min(100_000) as u32);
        let timeout = std::cmp::min(
            FILE_CREATE_DIR_WAIT_TIMEOUT.saturating_add(per_file_budget),
            Duration::from_secs(FILE_TRANSFER_MAX_TIMEOUT_SECS as u64),
        );
        wait_for_job_outcome(session_id, job_id, timeout, || {
            format!("timed out deleting files below remote path '{path}' (job {job_id})")
        })?;
        deleted_files = listed.total_files;
    }
    if listed.source_is_file {
        // `path` itself was a single file and has been deleted above.
        return Ok(delete_result_json(session_handle, session_id, job_id, path, true, deleted_files));
    }

    remove_remote_empty_dirs(session_id, path)?;
    Ok(delete_result_json(session_handle, session_id, job_id, path, true, deleted_files))
}

fn delete_result_json(
    session_handle: &str,
    session_id: SessionID,
    job_id: i32,
    path: &str,
    recursive: bool,
    deleted_files: usize,
) -> Value {
    json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "jobId": job_id,
        "path": path,
        "recursive": recursive,
        "deletedFiles": deleted_files
    })
}

/// Removes `path` and every empty directory below it (peer-side `remove_all_empty_dir`).
fn remove_remote_empty_dirs(session_id: SessionID, path: &str) -> Result<i32, String> {
    let job_id = next_mcp_file_job_id();
    register_file_transfer_job(
        session_id,
        FileTransferJobState::new(job_id, FileTransferDirection::Delete, "", path, true, true),
    );
    flutter_ffi::session_remove_all_empty_dirs(session_id, job_id, path.to_string(), true);
    wait_for_job_outcome(session_id, job_id, FILE_CREATE_DIR_WAIT_TIMEOUT, || {
        format!("timed out removing remote directory '{path}' (job {job_id})")
    })?;
    Ok(job_id)
}

fn wait_for_job_outcome(
    session_id: SessionID,
    job_id: i32,
    timeout: Duration,
    timeout_message: impl Fn() -> String,
) -> Result<FileTransferJobState, String> {
    let state = wait_for_file_job(session_id, job_id, timeout).ok_or_else(&timeout_message)?;
    match state.status {
        FileTransferStatus::Done => Ok(state),
        FileTransferStatus::Error => Err(state
            .error
            .unwrap_or_else(|| format!("remote file job {job_id} failed"))),
        FileTransferStatus::Cancelled => Err(format!("remote file job {job_id} was cancelled")),
        FileTransferStatus::Running => Err(timeout_message()),
    }
}

fn wait_for_file_job_listing(
    session_id: SessionID,
    job_id: i32,
    timeout: Duration,
) -> Option<FileTransferJobState> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(state) = get_file_job_state(session_id, job_id) {
            if state.files_listed || state.status != FileTransferStatus::Running {
                return Some(state);
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    None
}

/// Predicts the destination path of a rename. The peer joins `newName` onto the parent of
/// `path` (bare names stay in the same directory; absolute names move the entry).
fn resolve_rename_target(path: &str, new_name: &str) -> String {
    let new_name = new_name.trim();
    if new_name.contains(['/', '\\']) || looks_like_windows_path(new_name) {
        return new_name.to_string();
    }
    let trimmed = path.trim_end_matches(['/', '\\']);
    match trimmed.rfind(['/', '\\']) {
        Some(idx) => format!("{}{}", &trimmed[..=idx], new_name),
        None => new_name.to_string(),
    }
}

fn rename_remote_path(
    session_handle: &str,
    path: &str,
    new_name: &str,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    if path.trim().is_empty() || new_name.trim().is_empty() {
        return Err("path and newName must not be empty".to_string());
    }
    let target = resolve_rename_target(path, new_name);
    let session_id = resolve_actual_file_transfer_session_id(session_handle)?;
    let job_id = next_mcp_file_job_id();
    register_file_transfer_job(
        session_id,
        FileTransferJobState::new(job_id, FileTransferDirection::Rename, "", path, false, true),
    );

    flutter_ffi::session_rename_file(session_id, job_id, path.to_string(), new_name.to_string(), true);

    wait_for_job_outcome(session_id, job_id, FILE_CREATE_DIR_WAIT_TIMEOUT, || {
        format!("timed out renaming remote path '{path}' to '{target}' (job {job_id})")
    })?;
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "jobId": job_id,
        "path": path,
        "newName": new_name,
        "newPath": target
    }))
}

fn send_ctrl_alt_del(session_handle: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = desktop_session(session_handle)?;
    // Build the event for the target session's platform (not the UI's focused tab) and send
    // it through the agent path so an active local input lock does not drop it.
    let mut key_event = KeyEvent::new();
    if session.peer_platform() == "Windows" {
        key_event.set_control_key(ControlKey::CtrlAltDel);
        key_event.down = true;
    } else {
        key_event.set_control_key(ControlKey::Delete);
        crate::keyboard::client::legacy_modifiers(&mut key_event, true, true, false, false);
        key_event.press = true;
    }
    key_event.mode = KeyboardMode::Legacy.into();
    session.send_key_event_agent(&key_event);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string()
    }))
}

fn lock_remote_screen(session_handle: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = desktop_session(session_handle)?;
    session.send_key_event_agent(&crate::keyboard::client::event_lock_screen());
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string()
    }))
}

fn toggle_privacy_mode(
    session_handle: &str,
    enabled: bool,
    impl_key: &str,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    flutter_ffi::session_toggle_privacy_mode(session_id, impl_key.to_string(), enabled);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "enabled": enabled,
        "implKey": impl_key
    }))
}

fn elevate_session(
    session_handle: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let mode = match (username, password) {
        (Some(user), Some(pass)) if !user.trim().is_empty() => {
            flutter_ffi::session_elevate_with_logon(
                session_id,
                user.to_string(),
                pass.to_string(),
            );
            "logon"
        }
        (None, None) => {
            flutter_ffi::session_elevate_direct(session_id);
            "direct"
        }
        _ => {
            return Err(
                "username and password must be provided together (omit both for direct elevation)"
                    .to_string(),
            )
        }
    };
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "mode": mode
    }))
}

fn change_resolution(
    session_handle: &str,
    display: i32,
    width: i32,
    height: i32,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    if display < 0 || width < 320 || height < 240 {
        return Err(format!(
            "invalid resolution request: display must be >= 0, width >= 320 and height >= 240 (got display={display}, {width}x{height})"
        ));
    }
    let session_id = resolve_actual_session_id(session_handle)?;
    flutter_ffi::session_change_resolution(session_id, display, width, height);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "display": display,
        "width": width,
        "height": height
    }))
}

fn toggle_virtual_display(
    session_handle: &str,
    index: i32,
    enabled: bool,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    if index < 0 {
        return Err(format!("virtual display index must be >= 0 (got {index})"));
    }
    let session_id = resolve_actual_session_id(session_handle)?;
    flutter_ffi::session_toggle_virtual_display(session_id, index, enabled);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "index": index,
        "enabled": enabled
    }))
}

fn write_remote_clipboard(session_handle: &str, text: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = desktop_session(session_handle)?;
    if text.len() > CLIPBOARD_MAX_BYTES {
        return Err(format!(
            "clipboard text is {} bytes; the limit is {CLIPBOARD_MAX_BYTES} bytes",
            text.len()
        ));
    }
    if session.lc.read().unwrap().disable_clipboard.v {
        return Err("clipboard sync is disabled for this session".to_string());
    }
    if !*session.server_clipboard_enabled.read().unwrap() {
        return Err("the remote peer does not allow clipboard access for this session".to_string());
    }
    let raw = text.as_bytes();
    let compressed = hbb_common::compress::compress(raw);
    let compress = compressed.len() < raw.len();
    let mut cb = Clipboard::new();
    cb.content = if compress {
        compressed.into()
    } else {
        raw.to_vec().into()
    };
    cb.compress = compress;
    cb.format = ClipboardFormat::Text.into();
    let mut msg = Message::new();
    msg.set_clipboard(cb);
    session.send(Data::Message(msg));
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "chars": text.chars().count(),
        "compressed": compress
    }))
}

fn read_remote_clipboard(session_handle: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = desktop_session(session_handle)?;
    let peer_id = session.lc.read().unwrap().get_id().to_string();
    let cached = REMOTE_CLIPBOARD_CACHE
        .get()
        .and_then(|cache| lock_or_recover(cache).get(&peer_id).cloned());
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "peerId": peer_id,
        "hasContent": cached.as_ref().map(|item| !item.text.is_empty()).unwrap_or(false),
        "format": cached.as_ref().map(|item| item.format.clone()),
        "text": cached.as_ref().map(|item| item.text.clone()).unwrap_or_default(),
        "truncated": cached.as_ref().map(|item| item.truncated).unwrap_or(false),
        "updatedAtMs": cached.as_ref().map(|item| item.updated_at_ms).unwrap_or(0)
    }))
}

fn set_recording(session_handle: &str, enabled: bool) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    flutter_ffi::session_record_screen(session_id, enabled);
    std::thread::sleep(Duration::from_millis(120));
    let recording = flutter_ffi::session_get_is_recording(session_id).0;
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "requested": enabled,
        "recording": recording
    }))
}

fn input_2fa(
    session_handle: &str,
    code: &str,
    trust_this_device: bool,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_any(session_handle)?;
    let conn_type = flutter::sessions::get_session_by_session_id(&session_id)
        .map(|session| session.lc.read().unwrap().conn_type)
        .ok_or_else(|| format!("unknown session '{session_handle}'"))?;
    flutter_ffi::session_send2fa(session_id, code.to_string(), trust_this_device);
    if conn_type == ConnType::PORT_FORWARD {
        let connected = session_snapshot(session_id)
            .map(|snapshot| snapshot.peer_ready)
            .unwrap_or(false);
        return Ok(json!({
            "success": true,
            "session": session_handle,
            "actualSession": session_id.to_string(),
            "connected": connected,
            "trustThisDevice": trust_this_device,
            "note": "Port forward sessions only accept a 2FA code while a forwarded connection is logging in."
        }));
    }
    let connected = wait_for_session_ready(session_id, SESSION_READY_TIMEOUT);
    let terminal_opened = connected && flush_pending_terminal_open(session_id);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "connected": connected,
        "terminalOpened": terminal_opened,
        "trustThisDevice": trust_this_device
    }))
}
