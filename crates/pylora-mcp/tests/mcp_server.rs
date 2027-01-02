use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pylora_core::Uuid;
use pylora_core::{ConnectionEntry, FolderEntry, ProtocolKind};
use pylora_git::GitRepo;
use pylora_mcp::{McpConfig, McpPolicy, McpServer};
use pylora_vault::VaultRepository;
use serde_json::{Value, json};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("pylora-mcp-{label}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn setup_vault(label: &str, policy: McpPolicy) -> (TempDir, McpServer, PathBuf) {
    let dir = TempDir::new(label);
    let vault = dir.0.join("vault");
    let _repository = VaultRepository::init_plaintext(&vault, "test-vault").expect("init vault");
    drop(_repository);
    GitRepo::init(&vault, Some("main")).expect("git init");
    let logs = dir.0.join("logs");
    let server = McpServer::open(McpConfig {
        vault: Some(vault.clone()),
        log_dir: Some(logs),
        policy,
        ..McpConfig::default()
    })
    .expect("open server");
    (dir, server, vault)
}

fn writable_policy() -> McpPolicy {
    McpPolicy {
        allow_write: true,
        ..McpPolicy::default()
    }
}

fn rpc(server: &mut McpServer, request: Value) -> Value {
    let line = serde_json::to_string(&request).expect("encode request");
    let response = server.handle_line(&line).expect("response");
    serde_json::from_str(&response).expect("decode response")
}

fn call_tool(server: &mut McpServer, id: u64, name: &str, arguments: Value) -> Value {
    rpc(
        server,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }),
    )
}

fn tool_ok(response: &Value) -> Value {
    assert_eq!(
        response["result"]["isError"], false,
        "unexpected error: {response}"
    );
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .expect("tool text");
    serde_json::from_str(text).expect("tool JSON payload")
}

fn tool_error_text(response: &Value) -> String {
    assert_eq!(
        response["result"]["isError"], true,
        "expected tool error: {response}"
    );
    response["result"]["content"][0]["text"]
        .as_str()
        .expect("error text")
        .to_owned()
}

fn commit_subjects(vault: &Path) -> Vec<String> {
    GitRepo::open(vault)
        .expect("git open")
        .log(50)
        .expect("git log")
        .into_iter()
        .map(|commit| commit.subject)
        .collect()
}

#[test]
fn jsonrpc_initialize_ping_tools_list_and_errors() {
    let (_dir, mut server, _vault) = setup_vault("rpc", McpPolicy::default());

    let init = rpc(
        &mut server,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }),
    );
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init["result"]["serverInfo"]["name"], "pylora-mcp");
    assert!(init["result"]["capabilities"]["tools"].is_object());

    assert!(
        server
            .handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .is_none(),
        "notification must not produce a response"
    );

    let ping = rpc(
        &mut server,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    );
    assert_eq!(ping["result"], json!({}));

    let list = rpc(
        &mut server,
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    );
    let tools = list["result"]["tools"].as_array().expect("tools array");
    let names: BTreeSet<&str> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for expected in [
        "mcp_help",
        "vault_list",
        "vault_info",
        "vault_status",
        "vault_commit",
        "folder_list",
        "folder_create",
        "folder_update",
        "folder_delete",
        "connection_list",
        "connection_get",
        "connection_add",
        "connection_bulk_add",
        "connection_update",
        "connection_move",
        "connection_delete",
        "catalog_sort",
        "discover_ssh_config",
        "discover_serial",
        "ssh_probe",
        "ssh_probe_bulk",
        "ssh_exec",
        "ssh_session_open",
        "ssh_session_send",
        "ssh_session_read",
        "ssh_session_list",
        "ssh_session_close",
        "open_terminal",
    ] {
        assert!(names.contains(expected), "missing tool {expected}");
    }

    let unknown = rpc(
        &mut server,
        json!({ "jsonrpc": "2.0", "id": 4, "method": "does/not/exist" }),
    );
    assert_eq!(unknown["error"]["code"], -32601);

    let invalid_params = rpc(
        &mut server,
        json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {} }),
    );
    assert_eq!(invalid_params["error"]["code"], -32602);

    let parse = server
        .handle_line("{not json")
        .expect("parse error response");
    let parse: Value = serde_json::from_str(&parse).expect("parse response");
    assert_eq!(parse["error"]["code"], -32700);
    assert_eq!(parse["id"], Value::Null);

    let help = tool_ok(&call_tool_ok(&mut server, 6, "mcp_help", json!({})));
    assert!(help["workflow"].is_array());
    assert_eq!(help["policy"]["allow_write"], false);
    assert_eq!(help["policy"]["allow_ssh"], false);
}

fn call_tool_ok(server: &mut McpServer, id: u64, name: &str, args: Value) -> Value {
    call_tool(server, id, name, args)
}

#[test]
fn policy_blocks_writes_and_ssh_by_default_and_enforces_scope() {
    let (_dir, mut server, _vault) = setup_vault("policy", McpPolicy::default());

    let denied_write = call_tool(
        &mut server,
        1,
        "connection_add",
        json!({ "name": "x", "protocol": "ssh", "host": "example.com" }),
    );
    assert!(tool_error_text(&denied_write).contains("--allow-write"));

    let denied_ssh = call_tool(
        &mut server,
        2,
        "ssh_exec",
        json!({ "id": Uuid::new_v4(), "command": "uptime" }),
    );
    assert!(tool_error_text(&denied_ssh).contains("--allow-ssh"));

    let (_dir2, mut writable, _vault2) = setup_vault("policy-write", writable_policy());
    tool_ok(&call_tool(
        &mut writable,
        3,
        "connection_add",
        json!({
            "name": "prod-box",
            "protocol": "ssh",
            "host": "10.1.0.5",
            "tags": ["prod"]
        }),
    ));

    let policy = McpPolicy {
        allow_ssh: true,
        allowed_tags: BTreeSet::from(["prod".to_owned()]),
        ..McpPolicy::default()
    };
    let prod = ConnectionEntry {
        id: Uuid::new_v4(),
        name: "prod-box".to_owned(),
        folder_id: None,
        protocol: ProtocolKind::Ssh,
        host: "10.1.0.5".to_owned(),
        port: Some(22),
        username: None,
        secret_ref: None,
        jump_host: None,
        identity_file: None,
        auth_method: None,
        identity_id: None,
        tags: vec!["prod".to_owned()],
        logging_enabled: false,
        serial: None,
        rdp_client: None,
        proxy_command: None,
        init_script: None,
        custom_command: None,
        command_signature: None,
        ssh_tunnels: Vec::new(),
        extra: BTreeMap::new(),
    };
    let mut lab = prod.clone();
    lab.tags = vec!["lab".to_owned()];
    assert!(policy.check_connection_scope(&prod, None).is_ok());
    assert!(policy.check_connection_scope(&lab, None).is_err());

    let folder_policy = McpPolicy {
        allow_ssh: true,
        allowed_folders: BTreeSet::from(["Production".to_owned()]),
        ..McpPolicy::default()
    };
    assert!(
        folder_policy
            .check_connection_scope(&lab, Some("Production"))
            .is_ok()
    );
    assert!(
        folder_policy
            .check_connection_scope(&lab, Some("Lab"))
            .is_err()
    );

    let dir3 = TempDir::new("policy-scope");
    let vault3 = dir3.0.join("vault");
    drop(VaultRepository::init_plaintext(&vault3, "scope").expect("init vault"));
    GitRepo::init(&vault3, Some("main")).expect("git init");
    let logs3 = dir3.0.join("logs");
    let mut writer3 = McpServer::open(McpConfig {
        vault: Some(vault3.clone()),
        log_dir: Some(logs3.clone()),
        policy: writable_policy(),
        ..McpConfig::default()
    })
    .expect("open writer");
    let lab = tool_ok(&call_tool(
        &mut writer3,
        4,
        "connection_add",
        json!({
            "name": "lab-box",
            "protocol": "ssh",
            "host": "10.2.0.5",
            "tags": ["lab"]
        }),
    ));
    drop(writer3);
    let mut scoped = McpServer::open(McpConfig {
        vault: Some(vault3),
        log_dir: Some(logs3),
        policy: McpPolicy {
            allow_write: true,
            allow_ssh: true,
            allowed_tags: BTreeSet::from(["prod".to_owned()]),
            ..McpPolicy::default()
        },
        ..McpConfig::default()
    })
    .expect("open scoped");
    let denied_scope = call_tool(
        &mut scoped,
        5,
        "ssh_exec",
        json!({ "id": lab["id"], "command": "uptime" }),
    );
    assert!(tool_error_text(&denied_scope).contains("scope"));
}

#[test]
fn catalog_crud_bulk_add_sort_and_vault_commit() {
    let (_dir, mut server, vault) = setup_vault("catalog", writable_policy());

    let folder = tool_ok(&call_tool(
        &mut server,
        1,
        "folder_create",
        json!({ "name": "Prod" }),
    ));
    let folder_id = folder["id"].as_str().expect("folder id").to_owned();

    let renamed = tool_ok(&call_tool(
        &mut server,
        2,
        "folder_update",
        json!({ "id": folder_id, "name": "Production" }),
    ));
    assert_eq!(renamed["name"], "Production");

    let web = tool_ok(&call_tool(
        &mut server,
        3,
        "connection_add",
        json!({
            "name": "web1",
            "protocol": "ssh",
            "host": "10.0.0.10",
            "port": 2222,
            "username": "ops",
            "folder_id": folder_id,
            "tags": ["web", "prod"],
            "secret_ref": "op://Infra/web1/password",
            "extra": { "ssh_security_tier": "Modern" }
        }),
    ));
    let web_id = web["id"].as_str().expect("web id").to_owned();
    assert_eq!(web["secret_ref"], "op://Infra/web1/password");
    assert_eq!(web["folder_name"], "Production");

    let bad_secret = call_tool(
        &mut server,
        4,
        "connection_add",
        json!({ "name": "bad", "protocol": "ssh", "host": "10.0.0.11", "secret_ref": "hunter2" }),
    );
    assert!(tool_error_text(&bad_secret).contains("secret reference"));

    // Deleting a non-empty folder is refused.
    let folder_blocked = call_tool(&mut server, 5, "folder_delete", json!({ "id": folder_id }));
    assert!(tool_error_text(&folder_blocked).contains("contains connections"));

    let got = tool_ok(&call_tool(
        &mut server,
        6,
        "connection_get",
        json!({ "query": "web1" }),
    ));
    assert_eq!(got["id"], web["id"]);
    assert_eq!(got["port"], 2222);
    assert!(got.get("password").is_none());

    let listed = tool_ok(&call_tool(
        &mut server,
        7,
        "connection_list",
        json!({ "tag": "prod", "protocol": "ssh", "host_contains": "10.0", "query": "ops" }),
    ));
    assert_eq!(listed["count"], 1);
    let tiered = tool_ok(&call_tool(
        &mut server,
        8,
        "connection_list",
        json!({ "security_tier": "modern" }),
    ));
    assert_eq!(tiered["count"], 1);

    let updated = tool_ok(&call_tool(
        &mut server,
        9,
        "connection_update",
        json!({
            "id": web_id,
            "port": 2200,
            "username": "admin",
            "tags": ["web", "prod", "edge"]
        }),
    ));
    assert_eq!(updated["port"], 2200);
    assert_eq!(updated["username"], "admin");
    assert_eq!(updated["tags"], json!(["edge", "prod", "web"]));

    let moved = tool_ok(&call_tool(
        &mut server,
        10,
        "connection_move",
        json!({ "id": web_id, "folder_id": null }),
    ));
    assert_eq!(moved["moved"], 1);

    let deleted_folder = tool_ok(&call_tool(
        &mut server,
        11,
        "folder_delete",
        json!({ "id": folder_id }),
    ));
    assert_eq!(deleted_folder["deleted"], true);

    let bulk = tool_ok(&call_tool(
        &mut server,
        12,
        "connection_bulk_add",
        json!({
            "connections": [
                { "name": "legacy-switch", "protocol": "ssh", "host": "10.0.1.5", "extra": { "ssh_security_tier": "Legacy" } },
                { "name": "pqc-gw", "protocol": "ssh", "host": "10.0.1.6", "extra": { "ssh_security_tier": "PostQuantum" } },
                { "name": "bad-host", "protocol": "ssh", "host": "-oProxyCommand=sh" }
            ]
        }),
    ));
    assert_eq!(bulk["created"], 2);
    assert_eq!(bulk["failed"], 1);
    assert_eq!(bulk["results"].as_array().expect("results").len(), 3);

    let dry_run = tool_ok(&call_tool(
        &mut server,
        13,
        "catalog_sort",
        json!({ "strategy": "by_tier", "dry_run": true }),
    ));
    assert_eq!(dry_run["dry_run"], true);
    assert_eq!(dry_run["committed"], false);
    let dry_order: Vec<&str> = dry_run["order"]
        .as_array()
        .expect("order")
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    let pqc_pos = dry_order.iter().position(|name| *name == "pqc-gw").unwrap();
    let legacy_pos = dry_order
        .iter()
        .position(|name| *name == "legacy-switch")
        .unwrap();
    assert!(pqc_pos < legacy_pos, "order was {dry_order:?}");

    let applied = tool_ok(&call_tool(
        &mut server,
        14,
        "catalog_sort",
        json!({ "strategy": "by_tier", "dry_run": false }),
    ));
    assert_eq!(applied["committed"], true);
    assert!(applied["updated"].as_u64().unwrap() >= 3);
    let subjects = commit_subjects(&vault);
    assert!(
        subjects
            .iter()
            .any(|subject| subject.contains("sort connections by by_tier")),
        "subjects: {subjects:?}"
    );
    let pqc = tool_ok(&call_tool(
        &mut server,
        15,
        "connection_get",
        json!({ "query": "pqc-gw" }),
    ));
    assert_eq!(pqc["extra"]["sort_order"], 0);

    // A manual vault write plus `vault_commit` stages and commits it.
    let repository = VaultRepository::open(&vault).expect("open repo");
    repository
        .save_folder(
            &FolderEntry {
                id: Uuid::new_v4(),
                name: "Manual".to_owned(),
                parent_id: None,
                sort_order: 0,
                defaults: BTreeMap::new(),
            },
            None,
        )
        .expect("save folder");
    let commit = tool_ok(&call_tool(
        &mut server,
        16,
        "vault_commit",
        json!({ "message": "vault: manual commit" }),
    ));
    assert_eq!(commit["committed"], true);
    assert!(commit["count"].as_u64().unwrap() >= 1);
    assert!(
        commit_subjects(&vault)
            .iter()
            .any(|subject| subject == "vault: manual commit")
    );

    let status = tool_ok(&call_tool(&mut server, 17, "vault_status", json!({})));
    assert_eq!(status["git"]["clean"], true);
    let info = tool_ok(&call_tool(&mut server, 18, "vault_info", json!({})));
    assert_eq!(info["name"], "test-vault");
    let vaults = tool_ok(&call_tool(&mut server, 19, "vault_list", json!({})));
    assert!(
        vaults["vaults"]
            .as_array()
            .expect("vaults")
            .iter()
            .any(|entry| entry["active"] == true)
    );

    let deleted = tool_ok(&call_tool(
        &mut server,
        20,
        "connection_delete",
        json!({ "id": web_id }),
    ));
    assert_eq!(deleted["deleted"], 1);
}

#[test]
fn output_cleaning_redaction_and_byte_cap() {
    let raw = b"\x1b[31mhello\x1b[0m password=supersecretvalue\n\
-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n\
known-literal-token-12345\n";
    let (clean, truncated) =
        pylora_mcp::ssh::clean_and_redact_output(raw, 10_000, Some("known-literal-token-12345"));
    assert!(!truncated);
    assert!(!clean.contains('\x1b'), "escape codes leaked: {clean:?}");
    assert!(clean.contains("hello"));
    assert!(!clean.contains("supersecretvalue"), "{clean}");
    assert!(clean.contains("[REDACTED]"), "{clean}");
    assert!(!clean.contains("AAAA"), "{clean}");
    assert!(clean.contains("[REDACTED_PRIVATE_KEY]"), "{clean}");
    assert!(!clean.contains("known-literal-token-12345"), "{clean}");

    let huge = "line of output\n".repeat(100);
    let (capped, truncated) = pylora_mcp::ssh::clean_and_redact_output(huge.as_bytes(), 32, None);
    assert!(truncated);
    assert!(capped.len() <= 32, "len {} > 32", capped.len());
}

#[test]
fn encrypted_vault_unlocks_with_config_passphrase() {
    use pylora_core::SecretString;
    use pylora_vault::crypto::{Argon2Params, VaultMasterKey};

    let dir = TempDir::new("encrypted");
    let vault = dir.0.join("vault");
    VaultRepository::init_encrypted_password(
        &vault,
        "secret-vault",
        &SecretString::from("correct horse".to_owned()),
        Argon2Params::default(),
    )
    .expect("init encrypted");
    GitRepo::init(&vault, Some("main")).expect("git init");
    let server = McpServer::open(McpConfig {
        vault: Some(vault.clone()),
        log_dir: Some(dir.0.join("logs")),
        passphrase: Some(SecretString::from("correct horse".to_owned())),
        policy: writable_policy(),
        ..McpConfig::default()
    });
    assert!(server.is_ok());
    let bad = McpServer::open(McpConfig {
        vault: Some(vault),
        log_dir: Some(dir.0.join("logs2")),
        passphrase: Some(SecretString::from("wrong".to_owned())),
        policy: writable_policy(),
        ..McpConfig::default()
    });
    assert!(bad.is_err());
    let _ = VaultMasterKey::from_bytes([0; 32]);
}

#[test]
fn ssh_session_tools_require_ssh_and_list_empty() {
    let (_dir, mut server, _vault) = setup_vault(
        "sessions",
        McpPolicy {
            allow_ssh: true,
            ..McpPolicy::default()
        },
    );
    let list = tool_ok(&call_tool(&mut server, 1, "ssh_session_list", json!({})));
    assert_eq!(list["count"], 0);
    let missing = call_tool(
        &mut server,
        2,
        "ssh_session_read",
        json!({ "session_id": "nope" }),
    );
    assert!(tool_error_text(&missing).contains("session not found"));
}

#[test]
fn granular_allowlists_enforce_vaults_and_connections() {
    let (_dir, mut server, _vault) = setup_vault("granular", writable_policy());
    let alpha = tool_ok(&call_tool(
        &mut server,
        1,
        "connection_add",
        json!({ "name": "alpha", "protocol": "ssh", "host": "10.9.0.1" }),
    ));
    let beta = tool_ok(&call_tool(
        &mut server,
        2,
        "connection_add",
        json!({ "name": "beta", "protocol": "ssh", "host": "10.9.0.2" }),
    ));
    let alpha_id = Uuid::parse_str(alpha["id"].as_str().unwrap()).unwrap();
    let beta_id = Uuid::parse_str(beta["id"].as_str().unwrap()).unwrap();
    let vault_id = server.vault_id();

    let mut policy = McpPolicy {
        allow_ssh: true,
        allowed_connections: BTreeSet::from([alpha_id]),
        allowed_vaults: BTreeSet::from([vault_id]),
        ..McpPolicy::default()
    };
    let conn_from = |id: Uuid, name: &str, host: &str| ConnectionEntry {
        id,
        name: name.to_owned(),
        folder_id: None,
        protocol: ProtocolKind::Ssh,
        host: host.to_owned(),
        port: Some(22),
        username: None,
        secret_ref: None,
        jump_host: None,
        identity_file: None,
        auth_method: None,
        identity_id: None,
        tags: Vec::new(),
        logging_enabled: false,
        serial: None,
        rdp_client: None,
        proxy_command: None,
        init_script: None,
        custom_command: None,
        command_signature: None,
        ssh_tunnels: Vec::new(),
        extra: BTreeMap::new(),
    };
    let alpha_conn = conn_from(alpha_id, "alpha", "10.9.0.1");
    let beta_conn = conn_from(beta_id, "beta", "10.9.0.2");

    assert!(policy.check_vault_scope(vault_id).is_ok());
    assert!(policy.check_vault_scope(Uuid::new_v4()).is_err());
    assert!(policy.check_connection_scope(&alpha_conn, None).is_ok());
    assert!(policy.check_connection_scope(&beta_conn, None).is_err());

    policy.allowed_connections.clear();
    policy.allowed_tags.insert("prod".to_owned());
    let mut tagged = beta_conn.clone();
    tagged.tags = vec!["prod".to_owned()];
    assert!(policy.check_connection_scope(&tagged, None).is_ok());
    assert!(policy.check_connection_scope(&alpha_conn, None).is_err());

    let dir2 = TempDir::new("vault-scope");
    let vault2 = dir2.0.join("vault");
    drop(VaultRepository::init_plaintext(&vault2, "denied").expect("init vault"));
    let denied = McpServer::open(McpConfig {
        vault: Some(vault2),
        log_dir: Some(dir2.0.join("logs")),
        policy: McpPolicy {
            allowed_vaults: BTreeSet::from([Uuid::new_v4()]),
            ..McpPolicy::default()
        },
        ..McpConfig::default()
    });
    assert!(
        denied
            .expect_err("disallowed vault must be rejected at open")
            .to_string()
            .contains("--allow-vault")
    );
}

#[test]
fn catalog_tools_enforce_granular_scope_allowlists() {
    let dir = TempDir::new("scope-tools");
    let vault = dir.0.join("vault");
    drop(VaultRepository::init_plaintext(&vault, "scope").expect("init vault"));
    GitRepo::init(&vault, Some("main")).expect("git init");
    let logs = dir.0.join("logs");
    let mut writer = McpServer::open(McpConfig {
        vault: Some(vault.clone()),
        log_dir: Some(logs.clone()),
        policy: writable_policy(),
        ..McpConfig::default()
    })
    .expect("open writer");
    let vault_id = writer.vault_id();
    let folder = tool_ok(&call_tool(
        &mut writer,
        1,
        "folder_create",
        json!({ "name": "Production" }),
    ));
    let folder_id = folder["id"].as_str().unwrap().to_owned();
    let add = |server: &mut McpServer,
               id: u64,
               name: &str,
               host: &str,
               tags: Value,
               folder_id: Option<&str>| {
        call_tool(
            server,
            id,
            "connection_add",
            json!({
                "name": name,
                "protocol": "ssh",
                "host": host,
                "tags": tags,
                "folder_id": folder_id,
            }),
        )
    };
    let a = tool_ok(&add(
        &mut writer,
        2,
        "alpha",
        "10.9.0.1",
        json!(["prod"]),
        None,
    ));
    let b = tool_ok(&add(
        &mut writer,
        3,
        "bravo",
        "10.9.0.2",
        json!(["lab"]),
        Some(&folder_id),
    ));
    let c = tool_ok(&add(
        &mut writer,
        4,
        "charlie",
        "10.9.0.3",
        json!(["lab"]),
        None,
    ));
    let d = tool_ok(&add(
        &mut writer,
        5,
        "delta",
        "10.9.0.4",
        json!(["lab"]),
        None,
    ));
    let a_id = a["id"].as_str().unwrap().to_owned();
    let b_id = b["id"].as_str().unwrap().to_owned();
    let c_id = c["id"].as_str().unwrap().to_owned();
    let d_id = d["id"].as_str().unwrap().to_owned();
    drop(writer);

    let policy = McpPolicy {
        allow_write: true,
        allowed_vaults: BTreeSet::from([vault_id]),
        allowed_tags: BTreeSet::from(["prod".to_owned()]),
        allowed_folders: BTreeSet::from([folder_id.clone()]),
        allowed_connections: BTreeSet::from([Uuid::parse_str(&c_id).unwrap()]),
        ..McpPolicy::default()
    };
    let mut server = McpServer::open(McpConfig {
        vault: Some(vault.clone()),
        log_dir: Some(logs.clone()),
        policy: policy.clone(),
        ..McpConfig::default()
    })
    .expect("open scoped server");

    let list = tool_ok(&call_tool(&mut server, 10, "connection_list", json!({})));
    assert_eq!(list["count"], 3, "list was {list}");
    let names: BTreeSet<&str> = list["connections"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    assert_eq!(names, BTreeSet::from(["alpha", "bravo", "charlie"]));

    for id in [&a_id, &b_id, &c_id] {
        let got = call_tool(&mut server, 11, "connection_get", json!({ "id": id }));
        assert_eq!(got["result"]["isError"], false, "unexpected: {got}");
    }
    let denied_get = call_tool(&mut server, 12, "connection_get", json!({ "id": d_id }));
    assert!(tool_error_text(&denied_get).contains("scope"));

    let denied_update = call_tool(
        &mut server,
        13,
        "connection_update",
        json!({ "id": d_id, "tags": ["prod"] }),
    );
    assert!(tool_error_text(&denied_update).contains("scope"));

    let denied_retag = call_tool(
        &mut server,
        14,
        "connection_update",
        json!({ "id": a_id, "tags": [] }),
    );
    assert!(tool_error_text(&denied_retag).contains("scope"));

    let denied_move = call_tool(
        &mut server,
        15,
        "connection_move",
        json!({ "id": d_id, "folder_id": folder_id }),
    );
    assert!(tool_error_text(&denied_move).contains("scope"));

    let denied_delete = call_tool(&mut server, 16, "connection_delete", json!({ "id": d_id }));
    assert!(tool_error_text(&denied_delete).contains("scope"));

    let denied_add = add(&mut server, 17, "echo", "10.9.0.5", json!(["prod"]), None);
    assert!(tool_error_text(&denied_add).contains("connection allowlist"));

    let vaults = tool_ok(&call_tool(&mut server, 18, "vault_list", json!({})));
    for row in vaults["vaults"].as_array().unwrap() {
        assert_eq!(row["vault_id"], json!(vault_id));
    }
    drop(server);

    // With only tag/folder allowlists, new connections must also be in scope.
    let add_policy = McpPolicy {
        allow_write: true,
        allowed_vaults: BTreeSet::from([vault_id]),
        allowed_tags: BTreeSet::from(["prod".to_owned()]),
        ..McpPolicy::default()
    };
    let mut add_server = McpServer::open(McpConfig {
        vault: Some(vault.clone()),
        log_dir: Some(logs.clone()),
        policy: add_policy,
        ..McpConfig::default()
    })
    .expect("open add server");
    let added_ok = add(
        &mut add_server,
        20,
        "foxtrot",
        "10.9.0.6",
        json!(["prod"]),
        None,
    );
    assert_eq!(added_ok["result"]["isError"], false, "{added_ok}");
    let added_bad = add(
        &mut add_server,
        21,
        "golf",
        "10.9.0.7",
        json!(["lab"]),
        None,
    );
    assert!(tool_error_text(&added_bad).contains("scope"));
    let bulk = tool_ok(&call_tool(
        &mut add_server,
        22,
        "connection_bulk_add",
        json!({
            "connections": [
                { "name": "hotel", "protocol": "ssh", "host": "10.9.0.8", "tags": ["prod"] },
                { "name": "india", "protocol": "ssh", "host": "10.9.0.9", "tags": ["lab"] }
            ]
        }),
    ));
    assert_eq!(bulk["created"], 1);
    assert_eq!(bulk["failed"], 1);
    drop(add_server);

    let rejected = McpServer::open(McpConfig {
        vault: Some(vault),
        log_dir: Some(dir.0.join("logs-denied")),
        policy: McpPolicy {
            allowed_vaults: BTreeSet::from([Uuid::new_v4()]),
            ..McpPolicy::default()
        },
        ..McpConfig::default()
    });
    assert!(
        rejected
            .expect_err("disallowed vault must be rejected at open")
            .to_string()
            .contains("--allow-vault")
    );
}

#[test]
fn network_utility_tools_available_read_only_and_validate_inputs() {
    let (_dir, mut server, _vault) = setup_vault("net-tools", McpPolicy::default());

    let list = rpc(
        &mut server,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    );
    let tools = list["result"]["tools"].as_array().expect("tools array");
    for name in [
        "net_ping",
        "net_traceroute",
        "net_tcp_port_check",
        "net_dns_lookup",
    ] {
        assert!(
            tools.iter().any(|tool| tool["name"] == name),
            "missing tool {name}"
        );
    }

    // Available even with the default read-only, SSH-disabled policy.
    let lookup = call_tool(
        &mut server,
        2,
        "net_dns_lookup",
        json!({ "host": "localhost" }),
    );
    let payload = tool_ok(&lookup);
    assert!(
        !payload["addresses"]
            .as_array()
            .expect("addresses")
            .is_empty()
    );

    for (id, name, arguments) in [
        (3, "net_ping", json!({})),
        (4, "net_ping", json!({ "target": "127.0.0.1", "count": 0 })),
        (5, "net_ping", json!({ "target": "127.0.0.1", "count": 21 })),
        (6, "net_ping", json!({ "target": "-oProxyCommand=sh" })),
        (
            7,
            "net_traceroute",
            json!({ "target": "127.0.0.1", "max_hops": 0 }),
        ),
        (
            8,
            "net_traceroute",
            json!({ "target": "127.0.0.1", "max_hops": 31 }),
        ),
        (
            9,
            "net_tcp_port_check",
            json!({ "host": "127.0.0.1", "port": 0 }),
        ),
        (10, "net_tcp_port_check", json!({ "host": "127.0.0.1" })),
        (
            11,
            "net_tcp_port_check",
            json!({ "host": "bad host", "port": 80 }),
        ),
        (12, "net_dns_lookup", json!({ "host": "evil;id" })),
        (
            13,
            "net_ping",
            json!({ "target": "127.0.0.1", "timeout_ms": 0 }),
        ),
    ] {
        let response = call_tool(&mut server, id, name, arguments);
        let text = tool_error_text(&response);
        assert!(
            !text.contains("--allow-"),
            "{name} must not be gated by write/ssh policy: {text}"
        );
    }
}

#[test]
fn security_audit_remediations_block_scope_escapes_and_secret_smuggling() {
    let (_dir, mut server, _vault) = setup_vault("sec-remediations", writable_policy());

    // 1. Plaintext secret keys in connection.extra or folder.defaults are rejected.
    let bad_conn = call_tool(
        &mut server,
        1,
        "connection_add",
        json!({
            "name": "bad-extra",
            "protocol": "ssh",
            "host": "10.0.0.1",
            "extra": { "api_token": "super-secret-plaintext" }
        }),
    );
    assert_eq!(bad_conn["result"]["isError"], true);

    let bad_folder = call_tool(
        &mut server,
        2,
        "folder_create",
        json!({
            "name": "bad-defaults",
            "defaults": { "db_password": "plaintext-password" }
        }),
    );
    assert_eq!(bad_folder["result"]["isError"], true);

    // 2. Explicit discover_ssh_config path outside ~/.ssh is refused.
    let outside = call_tool(
        &mut server,
        3,
        "discover_ssh_config",
        json!({ "path": "/etc/hosts" }),
    );
    assert_eq!(outside["result"]["isError"], true);
    let outside_err = tool_error_text(&outside);
    assert!(
        outside_err.contains("policy denied") && outside_err.contains("outside ~/.ssh"),
        "expected outside ~/.ssh policy denial, got: {outside_err}"
    );

    // 3. Scope allowlist blocks net_* against out-of-scope targets and folder mutations.
    let scoped_policy = McpPolicy {
        allow_write: true,
        allowed_tags: BTreeSet::from(["allowed".to_owned()]),
        ..McpPolicy::default()
    };
    let (_dir2, mut scoped, _vault2) = setup_vault("sec-scoped", scoped_policy);
    let net_denied = call_tool(
        &mut scoped,
        4,
        "net_dns_lookup",
        json!({ "host": "169.254.169.254" }),
    );
    assert_eq!(net_denied["result"]["isError"], true);
    assert!(tool_error_text(&net_denied).contains("scope allowlist"));

    let folder_denied = call_tool(&mut scoped, 5, "folder_create", json!({ "name": "escape" }));
    assert_eq!(folder_denied["result"]["isError"], true);
    assert!(tool_error_text(&folder_denied).contains("policy denied"));
}
