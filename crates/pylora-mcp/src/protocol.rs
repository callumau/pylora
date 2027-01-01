//! Newline-delimited JSON-RPC 2.0 / MCP stdio framing and tool schemas.
//!
//! Implemented directly with `serde_json` — no external MCP SDK dependency.
//! Only `tools/call` results and JSON-RPC errors are written to stdout.

use serde_json::{Value, json};

use crate::{McpError, McpServer};

/// JSON-RPC / MCP protocol version advertised by `initialize`.
pub const PROTOCOL_VERSION: &str = "2024-11-05";

impl McpServer {
    /// Handle one JSON-RPC request object. Returns `None` for notifications.
    pub fn handle_jsonrpc(&mut self, request: Value) -> Option<Value> {
        let Some(object) = request.as_object() else {
            return Some(error_response(
                Value::Null,
                -32600,
                "Invalid Request: expected a JSON object",
            ));
        };
        let id = object.get("id").cloned();
        let Some(method) = object.get("method").and_then(Value::as_str) else {
            return id.map(|id| error_response(id, -32600, "Invalid Request: missing method"));
        };
        let params = object.get("params").cloned().unwrap_or(Value::Null);
        let is_notification = id.is_none();

        let response = match method {
            "notifications/initialized" => None,
            "initialize" => Some(ok_response(
                id.clone().unwrap_or(Value::Null),
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "pylora-mcp",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
            )),
            "ping" => Some(ok_response(id.clone().unwrap_or(Value::Null), json!({}))),
            "tools/list" => Some(ok_response(
                id.clone().unwrap_or(Value::Null),
                json!({ "tools": tool_definitions() }),
            )),
            "tools/call" => Some(self.handle_tools_call(id.unwrap_or(Value::Null), &params)),
            other => id.map(|id| error_response(id, -32601, &format!("Method not found: {other}"))),
        };
        if is_notification { None } else { response }
    }

    /// Parse and handle one stdin line, returning one response line when needed.
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        let request: Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(error) => {
                let response =
                    error_response(Value::Null, -32700, &format!("Parse error: {error}"));
                return serde_json::to_string(&response).ok();
            }
        };
        self.handle_jsonrpc(request)
            .and_then(|response| serde_json::to_string(&response).ok())
    }

    fn handle_tools_call(&mut self, id: Value, params: &Value) -> Value {
        let Some(object) = params.as_object() else {
            return error_response(id, -32602, "Invalid params: params must be an object");
        };
        let Some(name) = object.get("name").and_then(Value::as_str) else {
            return error_response(id, -32602, "Invalid params: missing tool name");
        };
        let arguments = object
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if !arguments.is_object() {
            return error_response(
                id,
                -32602,
                "Invalid params: tool arguments must be an object",
            );
        }
        match self.call_tool(name, &arguments) {
            Ok(result) => ok_response(
                id,
                json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".to_owned()) }],
                    "isError": false
                }),
            ),
            Err(McpError::InvalidParams(message)) if message.starts_with("unknown tool") => {
                error_response(id, -32602, &format!("Invalid params: {message}"))
            }
            Err(error) => ok_response(
                id,
                json!({
                    "content": [{ "type": "text", "text": error.to_string() }],
                    "isError": true
                }),
            ),
        }
    }
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

/// MCP tool definitions advertised by `tools/list`.
pub fn tool_definitions() -> Vec<Value> {
    vec![
        tool(
            "mcp_help",
            "Return the concise Pylora MCP workflow guide and active policy flags.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
        ),
        tool(
            "vault_list",
            "List vaults discoverable in the local Pylora vaults directory plus the active vault.",
            object_schema(json!({})),
        ),
        tool(
            "vault_info",
            "Return active vault metadata (id, name, encryption, manifest signature status).",
            object_schema(json!({})),
        ),
        tool(
            "vault_status",
            "Return active vault and Git working-tree status.",
            object_schema(json!({})),
        ),
        tool(
            "vault_commit",
            "Stage vault-owned changes and commit them to Git (requires --allow-write).",
            object_schema(json!({
                "message": { "type": "string", "description": "Optional commit message." }
            })),
        ),
        tool(
            "folder_list",
            "List vault folders with paths and connection counts.",
            object_schema(json!({})),
        ),
        tool(
            "folder_create",
            "Create a folder and commit it (requires --allow-write).",
            object_schema(json!({
                "name": { "type": "string" },
                "parent_id": { "type": ["string", "null"], "description": "Parent folder UUID or name." },
                "defaults": { "type": "object", "additionalProperties": { "type": "string" } },
                "sort_order": { "type": "integer" }
            })),
        ),
        tool(
            "folder_update",
            "Update a folder's name, parent, sort order, or defaults (requires --allow-write).",
            object_schema(json!({
                "id": { "type": "string", "description": "Folder UUID." },
                "name": { "type": "string" },
                "parent_id": { "type": ["string", "null"] },
                "defaults": { "type": "object", "additionalProperties": { "type": "string" } },
                "sort_order": { "type": "integer" }
            })),
        ),
        tool(
            "folder_delete",
            "Delete an empty folder and commit the removal (requires --allow-write).",
            object_schema(json!({
                "id": { "type": "string", "description": "Folder UUID." }
            })),
        ),
        tool(
            "connection_list",
            "List connections, optionally filtered by folder, tag, protocol, host, security tier, or text query.",
            object_schema(json!({
                "folder_id": { "type": "string" },
                "folder": { "type": "string", "description": "Folder UUID or name." },
                "tag": { "type": "string" },
                "protocol": { "type": "string" },
                "host_contains": { "type": "string" },
                "security_tier": { "type": "string" },
                "query": { "type": "string" }
            })),
        ),
        tool(
            "connection_get",
            "Get one connection by UUID, exact name, or unique host.",
            object_schema(json!({
                "id": { "type": "string" },
                "query": { "type": "string" }
            })),
        ),
        tool(
            "connection_add",
            "Add one connection and commit it (requires --allow-write).",
            object_schema(connection_properties()),
        ),
        tool(
            "connection_bulk_add",
            "Validate and add multiple connections, returning per-item created/error results (requires --allow-write).",
            object_schema(json!({
                "connections": {
                    "type": "array",
                    "items": { "type": "object", "properties": connection_properties() }
                }
            })),
        ),
        tool(
            "connection_update",
            "Update fields on an existing connection and commit (requires --allow-write).",
            object_schema({
                let mut props = connection_properties();
                if let Some(map) = props.as_object_mut() {
                    map.insert("id".to_owned(), json!({ "type": "string" }));
                    map.insert(
                        "folder_id".to_owned(),
                        json!({ "type": ["string", "null"] }),
                    );
                }
                props
            }),
        ),
        tool(
            "connection_move",
            "Move one or more connections to a folder (or root when folder_id is null) (requires --allow-write).",
            object_schema(json!({
                "id": { "type": "string" },
                "ids": { "type": "array", "items": { "type": "string" } },
                "folder_id": { "type": ["string", "null"], "description": "Folder UUID/name, or null for root." }
            })),
        ),
        tool(
            "connection_delete",
            "Delete one or more connections and commit (requires --allow-write).",
            object_schema(json!({
                "id": { "type": "string" },
                "ids": { "type": "array", "items": { "type": "string" } }
            })),
        ),
        tool(
            "catalog_sort",
            "Sort connections by strategy (by_tier, by_protocol, by_subnet_24, by_tag, by_domain) and persist sort_order; use dry_run=true to preview.",
            object_schema(json!({
                "strategy": { "type": "string", "enum": ["by_tier", "by_protocol", "by_subnet_24", "by_tag", "by_domain"] },
                "dry_run": { "type": "boolean", "default": false }
            })),
        ),
        tool(
            "discover_ssh_config",
            "Parse ~/.ssh/config (or an explicit config path) into discovered host candidates.",
            object_schema(json!({
                "path": { "type": "string", "description": "Optional explicit SSH config path." }
            })),
        ),
        tool(
            "discover_serial",
            "Discover local serial/UART ports with metadata and probed line parameters.",
            object_schema(json!({
                "include_inactive": { "type": "boolean", "default": false }
            })),
        ),
        tool(
            "ssh_probe",
            "Probe SSH cipher/key-exchange tiers for a vault connection or raw host+port; optionally persist the winning profile.",
            object_schema(json!({
                "id": { "type": "string" },
                "connection_id": { "type": "string" },
                "query": { "type": "string" },
                "host": { "type": "string" },
                "port": { "type": "integer" },
                "persist": { "type": "boolean", "default": false }
            })),
        ),
        tool(
            "ssh_probe_bulk",
            "Probe multiple SSH connections (explicit IDs, folder, or all) and optionally persist results and sort output by tier.",
            object_schema(json!({
                "ids": { "type": "array", "items": { "type": "string" } },
                "connection_ids": { "type": "array", "items": { "type": "string" } },
                "folder_id": { "type": "string" },
                "folder": { "type": "string" },
                "persist": { "type": "boolean", "default": false },
                "sort_by_tier": { "type": "boolean", "default": false }
            })),
        ),
        tool(
            "ssh_exec",
            "Run a non-interactive remote command over SSH with timeout, cleaning, redaction, and local logging (requires --allow-ssh).",
            object_schema(json!({
                "id": { "type": "string" },
                "connection_id": { "type": "string" },
                "query": { "type": "string" },
                "command": {
                    "oneOf": [
                        { "type": "string" },
                        { "type": "array", "items": { "type": "string" } }
                    ]
                },
                "timeout_secs": { "type": "integer" }
            })),
        ),
        tool(
            "ssh_session_open",
            "Open a persistent interactive PTY SSH session (requires --allow-ssh).",
            object_schema(json!({
                "id": { "type": "string" },
                "connection_id": { "type": "string" },
                "query": { "type": "string" },
                "cols": { "type": "integer" },
                "rows": { "type": "integer" }
            })),
        ),
        tool(
            "ssh_session_send",
            "Write input to an open SSH PTY session and return newly arrived cleaned/redacted output.",
            object_schema(json!({
                "session_id": { "type": "string" },
                "input": { "type": "string" },
                "append_newline": { "type": "boolean", "default": true },
                "wait_ms": { "type": "integer", "default": 500 }
            })),
        ),
        tool(
            "ssh_session_read",
            "Read newly arrived cleaned/redacted output from an open SSH PTY session.",
            object_schema(json!({
                "session_id": { "type": "string" },
                "wait_ms": { "type": "integer" }
            })),
        ),
        tool(
            "ssh_session_list",
            "List active SSH PTY sessions.",
            object_schema(json!({})),
        ),
        tool(
            "ssh_session_close",
            "Terminate an SSH PTY session, close its PTY, and flush its local log.",
            object_schema(json!({
                "session_id": { "type": "string" }
            })),
        ),
        tool(
            "open_terminal",
            "Launch a vault connection in the user's configured/detected external terminal (requires --allow-ssh).",
            object_schema(json!({
                "id": { "type": "string" },
                "connection_id": { "type": "string" },
                "query": { "type": "string" }
            })),
        ),
        tool(
            "net_ping",
            "Run bounded ICMP ping probes against a validated hostname or IP and return summary statistics and samples.",
            object_schema(json!({
                "target": { "type": "string", "description": "Hostname or IP address to ping." },
                "count": { "type": "integer", "minimum": 1, "maximum": 20, "default": 4 },
                "timeout_ms": { "type": "integer", "minimum": 200, "maximum": 10000, "default": 2000 }
            })),
        ),
        tool(
            "net_traceroute",
            "Trace the network path to a validated hostname or IP with bounded hop count.",
            object_schema(json!({
                "target": { "type": "string", "description": "Hostname or IP address to trace." },
                "max_hops": { "type": "integer", "minimum": 1, "maximum": 30, "default": 15 },
                "timeout_ms": { "type": "integer", "minimum": 200, "maximum": 10000, "default": 2000 }
            })),
        ),
        tool(
            "net_tcp_port_check",
            "Attempt a bounded TCP connection to a validated host and port and report reachability and RTT.",
            object_schema(json!({
                "host": { "type": "string", "description": "Hostname or IP address." },
                "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 5000, "default": 1000 }
            })),
        ),
        tool(
            "net_dns_lookup",
            "Resolve a validated hostname to deduplicated sorted IP addresses.",
            object_schema(json!({
                "host": { "type": "string", "description": "Hostname or IP address to resolve." }
            })),
        ),
    ]
}

fn tool(name: &str, description: &str, input_schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema
    })
}

fn object_schema(properties: Value) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "additionalProperties": false
    })
}

fn connection_properties() -> Value {
    json!({
        "id": { "type": "string", "description": "Existing connection UUID (for updates)." },
        "name": { "type": "string" },
        "protocol": { "type": "string", "description": "ssh, rdp, vnc, serial, or custom:<name>." },
        "host": { "type": "string" },
        "port": { "type": ["integer", "null"] },
        "username": { "type": ["string", "null"] },
        "folder_id": { "type": ["string", "null"], "description": "Folder UUID or name." },
        "folder": { "type": ["string", "null"], "description": "Folder UUID or name." },
        "secret_ref": { "type": ["string", "null"], "description": "Opaque provider secret reference URI; never a plaintext secret." },
        "jump_host": { "type": ["string", "null"] },
        "identity_file": { "type": ["string", "null"] },
        "auth_method": { "type": ["string", "null"], "description": "ssh-agent, ssh-key, password, or shared-identity." },
        "identity_id": { "type": ["string", "null"] },
        "tags": {
            "oneOf": [
                { "type": "array", "items": { "type": "string" } },
                { "type": "string", "description": "Comma-separated tags." }
            ]
        },
        "logging_enabled": { "type": "boolean" },
        "serial": { "type": ["object", "null"] },
        "rdp_client": { "type": ["string", "null"] },
        "proxy_command": { "type": ["string", "null"] },
        "init_script": { "type": ["string", "null"] },
        "custom_command": {
            "oneOf": [
                { "type": "array", "items": { "type": "string" } },
                { "type": "null" }
            ]
        },
        "extra": { "type": "object" }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_tool_definitions_have_bounded_schemas() {
        let tools = tool_definitions();
        let find = |name: &str| {
            tools
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap_or_else(|| panic!("missing tool {name}"))
        };

        let ping = find("net_ping");
        assert_eq!(ping["inputSchema"]["properties"]["count"]["minimum"], 1);
        assert_eq!(ping["inputSchema"]["properties"]["count"]["maximum"], 20);
        assert_eq!(
            ping["inputSchema"]["properties"]["timeout_ms"]["minimum"],
            200
        );
        assert_eq!(
            ping["inputSchema"]["properties"]["timeout_ms"]["maximum"],
            10_000
        );

        let trace = find("net_traceroute");
        assert_eq!(trace["inputSchema"]["properties"]["max_hops"]["minimum"], 1);
        assert_eq!(
            trace["inputSchema"]["properties"]["max_hops"]["maximum"],
            30
        );

        let tcp = find("net_tcp_port_check");
        assert_eq!(tcp["inputSchema"]["properties"]["port"]["minimum"], 1);
        assert_eq!(tcp["inputSchema"]["properties"]["port"]["maximum"], 65535);

        let dns = find("net_dns_lookup");
        assert!(dns["inputSchema"]["properties"]["host"].is_object());
    }
}
