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
    config::LocalConfig,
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
        atomic::{AtomicI32, AtomicU64, Ordering},
        Mutex, Once, OnceLock,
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

static START_MCP_SERVER: Once = Once::new();
static DESKTOP_SESSION_REGISTRY: OnceLock<Mutex<HashMap<String, DesktopSessionHandle>>> =
    OnceLock::new();
static FRAME_CACHE: OnceLock<Mutex<HashMap<(SessionID, usize), CachedFrame>>> = OnceLock::new();
static LOCKED_REMOTE_INPUT_PEERS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static TERMINAL_CACHE: OnceLock<Mutex<HashMap<(SessionID, i32), String>>> = OnceLock::new();
static FILE_JOB_ID_COUNTER: AtomicI32 = AtomicI32::new(100_000_000);
static FILE_EVENT_SEQ: AtomicU64 = AtomicU64::new(1);
static FILE_DIR_CACHE: OnceLock<Mutex<HashMap<SessionID, CachedRemoteDir>>> = OnceLock::new();
static FILE_EMPTY_DIRS_CACHE: OnceLock<Mutex<HashMap<SessionID, CachedEmptyDirs>>> =
    OnceLock::new();
static FILE_TRANSFER_JOBS: OnceLock<Mutex<HashMap<(SessionID, i32), FileTransferJobState>>> =
    OnceLock::new();
static PORT_FORWARD_EVENT_SEQ: AtomicU64 = AtomicU64::new(1);
static PORT_FORWARD_STATES: OnceLock<Mutex<HashMap<(String, i32), PortForwardRuntimeEntry>>> =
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

fn serve_http() -> io::Result<()> {
    let listener = TcpListener::bind(MCP_LISTEN_ADDR)?;
    log::info!("RustDesk MCP HTTP listening on http://{MCP_LISTEN_ADDR}{MCP_HTTP_PATH}");
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let _ = std::thread::Builder::new()
                    .name("rustdesk-mcp-http-client".to_string())
                    .spawn(move || {
                        if let Err(error) = handle_http_client(stream) {
                            log::warn!("RustDesk MCP HTTP client ended with error: {error}");
                        }
                    });
            }
            Err(error) => log::warn!("RustDesk MCP accept failed: {error}"),
        }
    }
    Ok(())
}

fn handle_http_client(mut stream: TcpStream) -> io::Result<()> {
    let request = match read_http_request(&stream)? {
        Some(request) => request,
        None => return Ok(()),
    };
    let response = route_http_request(request);
    write_http_response(&mut stream, response)
}

fn route_http_request(request: HttpRequest) -> HttpResponse {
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
                "Open a RustDesk desktop session through the normal user connection path.",
                json!({
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
                    "required": ["id"],
                    "additionalProperties": false
                })
            ),
            tool_def(
                "open_terminal_session",
                "Open a RustDesk terminal session and create terminal id 1.",
                json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "rows": { "type": "integer", "minimum": 1 },
                        "cols": { "type": "integer", "minimum": 1 }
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
                "Open a RustDesk file transfer session for a remote peer.",
                json!({
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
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
                "Open or reuse a RustDesk TCP tunnel (port forwarding) session for a remote peer.",
                json!({
                    "type": "object",
                    "properties": { "id": { "type": "string" } },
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
                "Execute a command in an open RustDesk terminal session and wait for completion, returning captured output between unique markers.",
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
                "Scroll the remote mouse wheel on a desktop session. Positive deltaY scrolls up, negative deltaY scrolls down.",
                json!({
                    "type": "object",
                    "properties": {
                        "session": { "type": "string" },
                        "deltaY": { "type": "integer" },
                        "deltaX": { "type": "integer" },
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
                "Delete a remote file or directory (set recursive=true for directories) on an open RustDesk file transfer session.",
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
                "Rename a remote file or directory on an open RustDesk file transfer session.",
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
                "Request elevation (UAC / administrator privileges) on a remote desktop session. Omit username/password for direct elevation.",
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
        "open_desktop_session" => tool_payload_result(open_desktop_session(required_str(args, "id")?)),
        "open_terminal_session" => tool_payload_result(open_terminal_session(
            required_str(args, "id")?,
            optional_u32(args, "rows")?.unwrap_or(30),
            optional_u32(args, "cols")?.unwrap_or(120),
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
        "open_file_transfer_session" => {
            tool_payload_result(open_file_transfer_session(required_str(args, "id")?))
        }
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
        "open_port_forward_session" => {
            tool_payload_result(open_port_forward_session(required_str(args, "id")?))
        }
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

fn open_desktop_session(peer_id: &str) -> Result<Value, String> {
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
            "connected": connected,
            "needsPassword": needs_password,
            "display": snapshot.display,
            "displays": displays_json(&snapshot.displays)
        }));
    }

    let before = desktop_session_ids(peer_id);
    crate::run_me(vec!["--connect", peer_id]).map_err(|error| {
        format!("failed to launch the RustDesk desktop connection for '{peer_id}': {error}")
    })?;

    let snapshot = wait_for_desktop_session(peer_id, &before, SESSION_OPEN_TIMEOUT)
        .or_else(|| latest_desktop_session(peer_id))
        .ok_or_else(|| format!("RustDesk did not open a desktop session for '{peer_id}'"))?;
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
    let connected = wait_for_session_ready(session_id, SESSION_READY_TIMEOUT);
    let snapshot = session_snapshot(session_id);

    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "connected": connected,
        "display": snapshot.as_ref().map(|snapshot| snapshot.display).unwrap_or_default(),
        "displays": snapshot
            .as_ref()
            .map(|snapshot| displays_json(&snapshot.displays))
            .unwrap_or_else(|| json!([]))
    }))
}

fn open_terminal_session(peer_id: &str, rows: u32, cols: u32) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    clear_local_input_lock_for_peer(peer_id);
    let before = terminal_session_ids(peer_id);
    crate::run_me(vec!["--terminal", peer_id]).map_err(|error| {
        format!("failed to launch the RustDesk terminal connection for '{peer_id}': {error}")
    })?;

    let snapshot = wait_for_terminal_session(peer_id, &before, SESSION_OPEN_TIMEOUT)
        .or_else(|| latest_terminal_session(peer_id))
        .ok_or_else(|| format!("RustDesk did not open a terminal session for '{peer_id}'"))?;

    let terminal_id = 1;
    clear_terminal_output(snapshot.session_id, terminal_id);
    flutter_ffi::session_open_terminal(snapshot.session_id, terminal_id, rows.max(10), cols.max(20));
    let session_handle = new_session_handle(peer_id, ConnType::TERMINAL, Some(snapshot.session_id));
    let needs_password = flutter_ffi::session_get_remember(snapshot.session_id)
        .map(|remember| !remember)
        .unwrap_or(true);

    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": snapshot.session_id.to_string(),
        "peerId": peer_id,
        "terminalId": terminal_id,
        "needsPassword": needs_password,
        "rows": rows.max(10),
        "cols": cols.max(20)
    }))
}

fn terminal_input(session_handle: &str, terminal_id: i32, data: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_terminal_session_id(session_handle)?;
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
    let state = desktop_session_registry()
        .lock()
        .unwrap()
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
    let state = desktop_session_registry()
        .lock()
        .unwrap()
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
    let handle = SessionID::new_v4().to_string();
    desktop_session_registry().lock().unwrap().insert(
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

    let state = desktop_session_registry()
        .lock()
        .unwrap()
        .get(session_handle)
        .cloned()
        .ok_or_else(|| format!("unknown desktop session '{session_handle}'"))?;

    if flutter::get_cur_peer_id() == state.peer_id {
        let current_session_id = flutter::get_cur_session_id();
        if let Some(session) = flutter::sessions::get_session_by_session_id(&current_session_id) {
            if session.lc.read().unwrap().conn_type == ConnType::DEFAULT_CONN {
                desktop_session_registry()
                    .lock()
                    .unwrap()
                    .entry(session_handle.to_string())
                    .and_modify(|entry| entry.last_actual_session = Some(current_session_id));
                return Ok(current_session_id);
            }
        }
    }

    if let Some(snapshot) = latest_desktop_session(&state.peer_id) {
        desktop_session_registry()
            .lock()
            .unwrap()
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
    desktop_session_registry()
        .lock()
        .unwrap()
        .entry(session_handle.to_string())
        .and_modify(|entry| entry.last_actual_session = Some(snapshot.session_id));
    Ok(snapshot.session_id)
}

fn resolve_actual_terminal_session_id(session_handle: &str) -> Result<SessionID, String> {
    let state = desktop_session_registry()
        .lock()
        .unwrap()
        .get(session_handle)
        .cloned()
        .ok_or_else(|| format!("unknown terminal session '{session_handle}'"))?;

    if let Some(snapshot) = latest_terminal_session(&state.peer_id) {
        desktop_session_registry()
            .lock()
            .unwrap()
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
    let state = desktop_session_registry()
        .lock()
        .unwrap()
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

fn wait_for_session_ready(session_id: SessionID, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(snapshot) = session_snapshot(session_id) {
            let ready = match snapshot.conn_type {
                ConnType::DEFAULT_CONN => snapshot.width > 0 && snapshot.height > 0,
                ConnType::FILE_TRANSFER => snapshot.peer_ready || has_cached_remote_dir(session_id),
                ConnType::TERMINAL => snapshot.peer_ready,
                ConnType::PORT_FORWARD => true,
                _ => snapshot.peer_ready || (snapshot.width > 0 && snapshot.height > 0),
            };
            if ready {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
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

fn read_http_request(stream: &TcpStream) -> io::Result<Option<HttpRequest>> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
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
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if key == "content-length" {
                content_length = value.parse::<usize>().unwrap_or_default();
            }
            headers.insert(key, value);
        }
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
    }))
}

fn write_http_response(stream: &mut TcpStream, response: HttpResponse) -> io::Result<()> {
    let mut headers = vec![
        ("Connection".to_string(), "close".to_string()),
        ("Content-Length".to_string(), response.body.len().to_string()),
        (
            "Access-Control-Allow-Origin".to_string(),
            "*".to_string(),
        ),
        (
            "Access-Control-Allow-Headers".to_string(),
            "Content-Type, Accept, MCP-Protocol-Version".to_string(),
        ),
        (
            "Access-Control-Allow-Methods".to_string(),
            "POST, GET, OPTIONS".to_string(),
        ),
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

pub fn record_terminal_response(session_ids: &[SessionID], response: &TerminalResponse) {
    let Some((terminal_id, text)) = terminal_response_text(response) else {
        return;
    };
    let cache = TERMINAL_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut cache) = cache.lock() else {
        return;
    };
    for session_id in session_ids {
        let entry = cache.entry((*session_id, terminal_id)).or_default();
        entry.push_str(&text);
        if entry.len() > 262_144 {
            let keep_from = entry.len() - 262_144;
            *entry = entry[keep_from..].to_string();
        }
    }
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
        .and_then(|cache| cache.lock().ok())
        .and_then(|cache| cache.get(&(session_id, terminal_id)).cloned())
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

fn clear_terminal_output(session_id: SessionID, terminal_id: i32) {
    let cache = TERMINAL_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut cache) = cache.lock() {
        cache.remove(&(session_id, terminal_id));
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
                if let Ok(text) = std::str::from_utf8(&bytes[copy_start..i]) {
                    out.push_str(text);
                }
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
        }
        i += 1;
    }
    if copy_start < bytes.len() {
        if let Ok(text) = std::str::from_utf8(&bytes[copy_start..]) {
            out.push_str(text);
        }
    }
    out.replace('\r', "")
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
    FILE_JOB_ID_COUNTER.fetch_add(1, Ordering::Relaxed)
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

    let state = desktop_session_registry()
        .lock()
        .unwrap()
        .get(session_handle)
        .cloned()
        .ok_or_else(|| format!("unknown file transfer session '{session_handle}'"))?;

    if let Some(snapshot) = latest_file_transfer_session(&state.peer_id) {
        desktop_session_registry()
            .lock()
            .unwrap()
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

fn open_file_transfer_session(peer_id: &str) -> Result<Value, String> {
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
            "connected": connected,
            "needsPassword": needs_password,
            "remotePlatform": snapshot.peer_platform,
            "homeDir": home_dir
        }));
    }

    let before = file_transfer_session_ids(peer_id);
    crate::run_me(vec!["--file-transfer", peer_id]).map_err(|error| {
        format!("failed to launch the RustDesk file transfer connection for '{peer_id}': {error}")
    })?;

    let snapshot = wait_for_file_transfer_session(peer_id, &before, SESSION_OPEN_TIMEOUT)
        .or_else(|| latest_file_transfer_session(peer_id))
        .ok_or_else(|| {
            format!("RustDesk did not open a file transfer session for '{peer_id}'")
        })?;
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
    let before_seq = cached_remote_dir(session_id)
        .map(|dir| dir.seq)
        .unwrap_or(0);
    flutter_ffi::session_read_remote_dir(session_id, path.to_string(), include_hidden);

    let dir = wait_for_remote_dir(session_id, before_seq, FILE_DIR_WAIT_TIMEOUT).ok_or_else(
        || {
            format!(
                "timed out waiting for remote directory listing for '{}' on session '{}'",
                path, session_handle
            )
        },
    )?;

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
        FileTransferJobState {
            job_id,
            direction: FileTransferDirection::CreateDir,
            local_path: String::new(),
            remote_path: remote_path.to_string(),
            is_dir: true,
            overwrite_existing: true,
            status: FileTransferStatus::Running,
            total_files: 0,
            total_size: 0,
            finished_size: 0,
            current_file_num: 0,
            speed: 0.0,
            error: None,
        },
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
    register_file_transfer_job(
        session_id,
        FileTransferJobState {
            job_id,
            direction: FileTransferDirection::Upload,
            local_path: local_path.to_string(),
            remote_path: remote_path.to_string(),
            is_dir,
            overwrite_existing,
            status: FileTransferStatus::Running,
            total_files: if is_dir { 0 } else { 1 },
            total_size: if is_dir { 0 } else { metadata.len() },
            finished_size: 0,
            current_file_num: 0,
            speed: 0.0,
            error: None,
        },
    );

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
        FileTransferJobState {
            job_id,
            direction: FileTransferDirection::Download,
            local_path: local_path.to_string(),
            remote_path: remote_path.to_string(),
            is_dir: false,
            overwrite_existing,
            status: FileTransferStatus::Running,
            total_files: 0,
            total_size: 0,
            finished_size: 0,
            current_file_num: 0,
            speed: 0.0,
            error: None,
        },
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

    if !wait {
        let state = get_file_job_state(session_id, job_id);
        return Ok(file_job_json(
            session_handle,
            session_id,
            job_id,
            state.as_ref(),
            Vec::new(),
        ));
    }

    let timeout = Duration::from_secs(timeout_seconds as u64);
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
        sync_downloaded_empty_dirs(session_id, remote_path, local, include_hidden);

    Ok(file_job_json(
        session_handle,
        session_id,
        job_id,
        Some(&state),
        created_empty_dirs,
    ))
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
    let mut created = Vec::new();
    let root_ref = if res.root_path.is_empty() {
        remote_path
    } else {
        res.root_path.as_str()
    };
    for empty_dir in res.empty_dirs {
        let Some(rel) = relative_remote_components(root_ref, &empty_dir) else {
            continue;
        };
        let mut target = PathBuf::from(local_root);
        for part in rel {
            target.push(part);
        }
        if std::fs::create_dir_all(&target).is_ok() {
            created.push(target.to_string_lossy().to_string());
        }
    }
    created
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
                job.status = FileTransferStatus::Cancelled;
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
    if let Ok(mut cache) = cache.lock() {
        cache.insert((session_id, state.job_id), state);
    }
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
    timeout: Duration,
) -> Option<CachedRemoteDir> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(dir) = cached_remote_dir(session_id) {
            if dir.seq > before_seq {
                return Some(dir);
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    None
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
        if let Some(cache) = FILE_TRANSFER_JOBS.get() {
            if let Ok(mut cache) = cache.lock() {
                for session_id in session_ids {
                    if let Some(job) = cache.get_mut(&(*session_id, id)) {
                        job.total_files = total_files;
                        job.total_size = total_size;
                        if is_multi_or_nested {
                            job.is_dir = true;
                        }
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
                job.status = FileTransferStatus::Error;
                job.current_file_num = file_num;
                job.error = Some(err.to_string());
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
        ] {
            assert!(names.contains(&expected), "missing MCP tool {expected}");
        }
    }

    #[test]
    fn extract_marked_terminal_output_strips_markers() {
        let raw = "C:\\>echo __S__\n__S__\nhello world\nline 2\nC:\\>echo __E__\n__E__\n";
        assert_eq!(
            extract_marked_terminal_output(raw, "__S__", "__E__"),
            Some("hello world\nline 2".to_string())
        );
    }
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

    let state = desktop_session_registry()
        .lock()
        .unwrap()
        .get(session_handle)
        .cloned()
        .ok_or_else(|| format!("unknown port forward session '{session_handle}'"))?;

    if let Some(snapshot) = latest_port_forward_session(&state.peer_id) {
        desktop_session_registry()
            .lock()
            .unwrap()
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
    state: PortForwardRuntimeState,
}

fn next_port_forward_event_seq() -> u64 {
    PORT_FORWARD_EVENT_SEQ.fetch_add(1, Ordering::Relaxed)
}

pub fn record_port_forward_listening(peer_id: &str, local_port: i32) {
    set_port_forward_state(peer_id, local_port, PortForwardRuntimeState::Listening);
}

pub fn record_port_forward_stopped(peer_id: &str, local_port: i32) {
    set_port_forward_state(peer_id, local_port, PortForwardRuntimeState::Stopped);
}

pub fn record_port_forward_error(peer_id: &str, local_port: i32, error: &str) {
    set_port_forward_state(
        peer_id,
        local_port,
        PortForwardRuntimeState::Error(error.to_string()),
    );
}

fn set_port_forward_state(peer_id: &str, local_port: i32, state: PortForwardRuntimeState) {
    let seq = next_port_forward_event_seq();
    let cache = PORT_FORWARD_STATES.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut cache) = cache.lock() {
        cache.insert(
            (peer_id.to_string(), local_port),
            PortForwardRuntimeEntry { seq, state },
        );
    }
}

fn get_port_forward_state(peer_id: &str, local_port: i32) -> Option<PortForwardRuntimeEntry> {
    PORT_FORWARD_STATES
        .get()?
        .lock()
        .ok()?
        .get(&(peer_id.to_string(), local_port))
        .cloned()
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

fn open_port_forward_session(peer_id: &str) -> Result<Value, String> {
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
            "needsPassword": needs_password,
            "portForwards": port_forwards_json(&forwards)
        }));
    }

    let before = port_forward_session_ids(peer_id);
    crate::run_me(vec!["--port-forward", peer_id]).map_err(|error| {
        format!("failed to launch the RustDesk port forward connection for '{peer_id}': {error}")
    })?;

    let snapshot = wait_for_port_forward_session(peer_id, &before, SESSION_OPEN_TIMEOUT)
        .or_else(|| latest_port_forward_session(peer_id))
        .ok_or_else(|| {
            format!("RustDesk did not open a port forward session for '{peer_id}'")
        })?;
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
        "needsPassword": needs_password,
        "portForwards": port_forwards_json(&forwards)
    }))
}

fn list_port_forwards(session_handle: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_port_forward_session_id(session_handle)?;
    let forwards = session_port_forwards(session_id);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "count": forwards.len(),
        "portForwards": port_forwards_json(&forwards)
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

    let existing = session_port_forwards(session_id);
    if existing.iter().any(|(port, _, _)| *port == local_port) {
        return Err(format!(
            "localPort {local_port} is already forwarded on session '{session_handle}'"
        ));
    }

    let peer_id = peer_id_for_port_forward_session(session_id)
        .ok_or_else(|| format!("unknown port forward session '{session_handle}'"))?;
    let before_seq = get_port_forward_state(&peer_id, local_port)
        .map(|entry| entry.seq)
        .unwrap_or(0);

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
    let prev = get_port_forward_state(&peer_id, local_port);
    let was_listening = prev
        .as_ref()
        .map(|entry| entry.state == PortForwardRuntimeState::Listening)
        .unwrap_or(false);
    let before_seq = prev.map(|entry| entry.seq).unwrap_or(0);

    flutter_ffi::session_remove_port_forward(session_id, local_port);
    let closed = if was_listening {
        wait_for_port_forward_state_after(&peer_id, local_port, before_seq, Duration::from_secs(3))
            .map(|entry| entry.state == PortForwardRuntimeState::Stopped)
            .unwrap_or(false)
    } else {
        std::thread::sleep(Duration::from_millis(120));
        true
    };
    let forwards = session_port_forwards(session_id);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "removedLocalPort": local_port,
        "closed": closed,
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
    updated_at_ms: u64,
}

pub fn record_remote_clipboards(peer_id: &str, clipboards: &[Clipboard]) {
    if peer_id.is_empty() || clipboards.is_empty() {
        return;
    }
    let mut latest_text = None;
    for cb in clipboards {
        if cb.format.enum_value_or_default() != ClipboardFormat::Text {
            continue;
        }
        let bytes = if cb.compress {
            hbb_common::compress::decompress(&cb.content)
        } else {
            cb.content.to_vec()
        };
        if let Ok(text) = String::from_utf8(bytes) {
            latest_text = Some(text);
        }
    }
    let Some(text) = latest_text else {
        return;
    };
    let updated_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or_default();
    let cache = REMOTE_CLIPBOARD_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut cache) = cache.lock() {
        cache.insert(
            peer_id.to_string(),
            CachedClipboard {
                text,
                updated_at_ms,
            },
        );
    }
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
                ConnType::PORT_FORWARD => true,
                _ => snapshot.peer_ready || (snapshot.width > 0 && snapshot.height > 0),
            };
            json!({
                "actualSession": snapshot.session_id.to_string(),
                "handles": handles,
                "peerId": snapshot.peer_id,
                "connType": conn_type_name(snapshot.conn_type),
                "peerPlatform": snapshot.peer_platform,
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

fn extract_marked_terminal_output(
    text: &str,
    start_marker: &str,
    end_marker: &str,
) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let start_idx = lines.iter().position(|line| line.trim() == start_marker)?;
    let end_rel_idx = lines[start_idx + 1..]
        .iter()
        .position(|line| line.trim() == end_marker)?;
    let end_idx = start_idx + 1 + end_rel_idx;

    let mut slice: Vec<&str> = lines[start_idx + 1..end_idx].to_vec();
    if let Some(last) = slice.last() {
        if last.contains(end_marker) {
            slice.pop();
        }
    }
    Some(slice.join("\n").trim().to_string())
}

fn terminal_exec(
    session_handle: &str,
    terminal_id: i32,
    command: &str,
    timeout_seconds: u32,
    limit: usize,
) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    if command.trim().is_empty() {
        return Err("command must not be empty".to_string());
    }
    let session_id = resolve_actual_terminal_session_id(session_handle)?;
    let nonce = TERMINAL_EXEC_NONCE.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default();
    let start_marker = format!("__RDMCP_S_{ts}_{nonce}__");
    let end_marker = format!("__RDMCP_E_{ts}_{nonce}__");

    clear_terminal_output(session_id, terminal_id);
    flutter_ffi::session_send_terminal_input(
        session_id,
        terminal_id,
        format!("echo {start_marker}\r"),
    );
    std::thread::sleep(Duration::from_millis(80));
    flutter_ffi::session_send_terminal_input(
        session_id,
        terminal_id,
        format!("{}\r", command.trim_end_matches(['\r', '\n'])),
    );
    std::thread::sleep(Duration::from_millis(80));
    flutter_ffi::session_send_terminal_input(
        session_id,
        terminal_id,
        format!("echo {end_marker}\r"),
    );

    let deadline = Instant::now() + Duration::from_secs(timeout_seconds as u64);
    let mut last_clean = String::new();
    while Instant::now() < deadline {
        let raw = cached_terminal_output(session_id, terminal_id, limit.max(65536));
        let clean = strip_terminal_ansi(&raw);
        if let Some(extracted) = extract_marked_terminal_output(&clean, &start_marker, &end_marker) {
            let truncated = if extracted.chars().count() > limit {
                extracted
                    .chars()
                    .skip(extracted.chars().count().saturating_sub(limit))
                    .collect()
            } else {
                extracted
            };
            return Ok(json!({
                "success": true,
                "session": session_handle,
                "actualSession": session_id.to_string(),
                "terminalId": terminal_id,
                "command": command,
                "completed": true,
                "output": truncated
            }));
        }
        last_clean = clean;
        std::thread::sleep(Duration::from_millis(120));
    }

    let tail = if last_clean.chars().count() > limit {
        last_clean
            .chars()
            .skip(last_clean.chars().count().saturating_sub(limit))
            .collect()
    } else {
        last_clean
    };
    Ok(json!({
        "success": false,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "terminalId": terminal_id,
        "command": command,
        "completed": false,
        "timedOut": true,
        "output": tail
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
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = desktop_session(session_handle)?;
    if let (Some(px), Some(py)) = (x, y) {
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
    let job_id = next_mcp_file_job_id();
    register_file_transfer_job(
        session_id,
        FileTransferJobState {
            job_id,
            direction: FileTransferDirection::Delete,
            local_path: String::new(),
            remote_path: path.to_string(),
            is_dir: recursive,
            overwrite_existing: true,
            status: FileTransferStatus::Running,
            total_files: 0,
            total_size: 0,
            finished_size: 0,
            current_file_num: 0,
            speed: 0.0,
            error: None,
        },
    );

    if recursive {
        flutter_ffi::session_remove_all_empty_dirs(session_id, job_id, path.to_string(), true);
    } else {
        flutter_ffi::session_remove_file(session_id, job_id, path.to_string(), 0, true);
    }

    let state = wait_for_file_job(session_id, job_id, FILE_CREATE_DIR_WAIT_TIMEOUT).ok_or_else(
        || format!("timed out deleting remote path '{path}' (job {job_id})"),
    )?;
    match state.status {
        FileTransferStatus::Done => Ok(json!({
            "success": true,
            "session": session_handle,
            "actualSession": session_id.to_string(),
            "jobId": job_id,
            "path": path,
            "recursive": recursive
        })),
        FileTransferStatus::Error => Err(state
            .error
            .unwrap_or_else(|| format!("failed to delete remote path '{path}'"))),
        FileTransferStatus::Cancelled => Err(format!("delete job {job_id} was cancelled")),
        FileTransferStatus::Running => {
            Err(format!("timed out deleting remote path '{path}' (job {job_id})"))
        }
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
    let session_id = resolve_actual_file_transfer_session_id(session_handle)?;
    let job_id = next_mcp_file_job_id();
    register_file_transfer_job(
        session_id,
        FileTransferJobState {
            job_id,
            direction: FileTransferDirection::Rename,
            local_path: String::new(),
            remote_path: path.to_string(),
            is_dir: false,
            overwrite_existing: true,
            status: FileTransferStatus::Running,
            total_files: 0,
            total_size: 0,
            finished_size: 0,
            current_file_num: 0,
            speed: 0.0,
            error: None,
        },
    );

    flutter_ffi::session_rename_file(session_id, job_id, path.to_string(), new_name.to_string(), true);

    let state = wait_for_file_job(session_id, job_id, FILE_CREATE_DIR_WAIT_TIMEOUT).ok_or_else(
        || format!("timed out renaming remote path '{path}' to '{new_name}' (job {job_id})"),
    )?;
    match state.status {
        FileTransferStatus::Done => Ok(json!({
            "success": true,
            "session": session_handle,
            "actualSession": session_id.to_string(),
            "jobId": job_id,
            "path": path,
            "newName": new_name
        })),
        FileTransferStatus::Error => Err(state
            .error
            .unwrap_or_else(|| format!("failed to rename remote path '{path}'"))),
        FileTransferStatus::Cancelled => Err(format!("rename job {job_id} was cancelled")),
        FileTransferStatus::Running => Err(format!(
            "timed out renaming remote path '{path}' to '{new_name}' (job {job_id})"
        )),
    }
}

fn send_ctrl_alt_del(session_handle: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    flutter_ffi::session_ctrl_alt_del(session_id);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string()
    }))
}

fn lock_remote_screen(session_handle: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    flutter_ffi::session_lock_screen(session_id);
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
        _ => {
            flutter_ffi::session_elevate_direct(session_id);
            "direct"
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
    let mut cb = Clipboard::new();
    cb.content = text.as_bytes().to_vec().into();
    cb.format = ClipboardFormat::Text.into();
    let mut msg = Message::new();
    msg.set_clipboard(cb);
    session.send(Data::Message(msg));
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "chars": text.chars().count()
    }))
}

fn read_remote_clipboard(session_handle: &str) -> Result<Value, String> {
    ensure_mcp_enabled()?;
    let session_id = resolve_actual_session_id(session_handle)?;
    let session = desktop_session(session_handle)?;
    let peer_id = session.lc.read().unwrap().get_id().to_string();
    let cached = REMOTE_CLIPBOARD_CACHE
        .get()
        .and_then(|cache| cache.lock().ok())
        .and_then(|cache| cache.get(&peer_id).cloned());
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "peerId": peer_id,
        "hasContent": cached.is_some(),
        "text": cached.as_ref().map(|item| item.text.clone()).unwrap_or_default(),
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
    flutter_ffi::session_send2fa(session_id, code.to_string(), trust_this_device);
    let connected = wait_for_session_ready(session_id, SESSION_READY_TIMEOUT);
    Ok(json!({
        "success": true,
        "session": session_handle,
        "actualSession": session_id.to_string(),
        "connected": connected,
        "trustThisDevice": trust_this_device
    }))
}
