//! End-to-end CLI parity tests: encrypted vault unlock, vault management,
//! runtime overrides, serial/RDP launch selection, command approval, and
//! recorded CLI sessions.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use ml_kem::{KeyExport as _, Seed as MlKemSeed, ml_kem_1024::DecapsulationKey};
use pylora_core::{
    ConnectionEntry, FolderEntry, ProtocolKind, SecretRef, SerialConfig, SerialFlowControl,
    SerialParity,
};
use pylora_git::GitRepo;
use pylora_vault::VaultRepository;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    root: PathBuf,
    home: PathBuf,
    config: PathBuf,
    data: PathBuf,
    state: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "pylora-cli-it-{label}-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let home = root.join("home");
        let config = root.join("config");
        let data = root.join("data");
        let state = root.join("state");
        for dir in [&home, &config, &data, &state] {
            std::fs::create_dir_all(dir).expect("create temp dir");
        }
        Self {
            root,
            home,
            config,
            data,
            state,
        }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn run_cli(
    temp: &TempDir,
    args: &[String],
    stdin: Option<&str>,
    extra_env: &[(&str, String)],
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pylora"));
    command
        .args(args)
        .current_dir(&temp.root)
        .env("HOME", &temp.home)
        .env("XDG_CONFIG_HOME", &temp.config)
        .env("XDG_DATA_HOME", &temp.data)
        .env("XDG_STATE_HOME", &temp.state)
        .env("PYLORA_DISABLE_HOST_FOCUS", "1")
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .env_remove("PYLORA_ASKPASS_HELPER")
        .env_remove("PYLORA_ASKPASS_SOCK")
        .env_remove("PYLORA_ASKPASS_TOKEN")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    for (key, value) in extra_env {
        command.env(key, value);
    }
    let mut child = command.spawn().expect("spawn pylora CLI");
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .expect("stdin pipe")
            .write_all(input.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait for pylora CLI")
}

fn s(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_success(output: &Output, context: &str) {
    assert!(
        output.status.success(),
        "{context} failed: stdout={} stderr={}",
        stdout(output),
        stderr(output)
    );
}

fn write_executable(path: &Path, contents: &str) {
    std::fs::write(path, contents).expect("write executable");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .expect("chmod executable");
}

fn connection(name: &str, host: &str) -> ConnectionEntry {
    ConnectionEntry {
        id: Uuid::new_v4(),
        name: name.to_owned(),
        folder_id: None,
        protocol: ProtocolKind::Ssh,
        host: host.to_owned(),
        port: None,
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
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn recipient_key_material() -> (String, String, String) {
    let ml_kem_seed = [0x11u8; 64];
    let x25519_secret = [0x22u8; 32];

    let seed = MlKemSeed::from(ml_kem_seed);
    let decapsulation_key = DecapsulationKey::from_seed(seed);
    let encapsulation_key = decapsulation_key.encapsulation_key();
    let ek_b64 = b64(encapsulation_key.to_bytes().as_ref());

    let static_secret = StaticSecret::from(x25519_secret);
    let public_key = PublicKey::from(&static_secret);
    let pk_b64 = b64(public_key.as_bytes());

    let secret_json = serde_json::json!({
        "recipient_id": "bob",
        "ml_kem_1024_seed_b64": b64(&ml_kem_seed),
        "x25519_secret_b64": b64(&x25519_secret),
    });
    let public_json = serde_json::json!({
        "recipient_id": "bob",
        "ml_kem_1024_ek_b64": ek_b64,
        "x25519_pk_b64": pk_b64,
    });
    (
        secret_json.to_string(),
        public_json.to_string(),
        "bob".to_owned(),
    )
}

#[test]
fn encrypted_vault_passphrase_and_recipient_unlock_round_trip() {
    let temp = TempDir::new("encrypted");
    let vault = temp.path("vault");
    let pass = "correct horse battery staple\n";

    let output = run_cli(
        &temp,
        &s(&[
            "vault",
            "init",
            vault.to_str().expect("vault path"),
            "--name",
            "team",
            "--encrypted",
            "--passphrase-stdin",
        ]),
        Some(pass),
        &[],
    );
    assert_success(&output, "vault init encrypted");
    let manifest = std::fs::read_to_string(vault.join("vault.json")).expect("manifest");
    assert!(manifest.contains("\"encrypted\": true"), "{manifest}");

    let (secret_key_json, public_key_json, recipient_id) = recipient_key_material();
    assert_eq!(recipient_id, "bob");
    let secret_key_path = temp.path("bob.json");
    let public_key_path = temp.path("bob.pub.json");
    std::fs::write(&secret_key_path, secret_key_json).expect("write secret key");
    std::fs::set_permissions(&secret_key_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod secret key");
    std::fs::write(&public_key_path, public_key_json).expect("write public key");

    let output = run_cli(
        &temp,
        &s(&[
            "vault",
            "recipients",
            "add",
            vault.to_str().expect("vault path"),
            "--id",
            "bob",
            "--pubkey",
            public_key_path.to_str().expect("pubkey path"),
            "--passphrase-stdin",
        ]),
        Some(pass),
        &[],
    );
    assert_success(&output, "recipients add");
    assert!(stdout(&output).contains("bob"), "{}", stdout(&output));

    let output = run_cli(
        &temp,
        &s(&[
            "vault",
            "recipients",
            "list",
            vault.to_str().expect("vault path"),
            "--recipient-key",
            secret_key_path.to_str().expect("secret key path"),
        ]),
        None,
        &[],
    );
    assert_success(&output, "recipients list via recipient key");
    assert!(stdout(&output).contains("bob"), "{}", stdout(&output));

    let bundle_path = temp.path("bundle.json");
    std::fs::write(
        &bundle_path,
        r#"{
            "schema_version": 1,
            "folders": [{"name": "prod"}],
            "connections": [{
                "name": "prod-web",
                "protocol": "ssh",
                "host": "web.example.com",
                "username": "alice",
                "folder": "prod"
            }]
        }"#,
    )
    .expect("write bundle");

    let output = run_cli(
        &temp,
        &s(&[
            "import",
            "--format",
            "json",
            "--vault",
            vault.to_str().expect("vault path"),
            "--recipient-key",
            secret_key_path.to_str().expect("secret key path"),
            bundle_path.to_str().expect("bundle path"),
        ]),
        None,
        &[],
    );
    assert_success(&output, "import via recipient key");
    assert!(
        stdout(&output).contains("Imported 1 connections"),
        "{}",
        stdout(&output)
    );

    // Passphrase unlock works for connect/dry-run.
    let output = run_cli(
        &temp,
        &s(&[
            "connect",
            "--vault",
            vault.to_str().expect("vault path"),
            "--dry-run",
            "--passphrase-stdin",
            "prod-web",
        ]),
        Some(pass),
        &[],
    );
    assert_success(&output, "connect via passphrase");
    assert!(
        stdout(&output).contains("alice@web.example.com"),
        "{}",
        stdout(&output)
    );

    // Recipient-key unlock works for connect/export.
    let output = run_cli(
        &temp,
        &s(&[
            "connect",
            "--vault",
            vault.to_str().expect("vault path"),
            "--dry-run",
            "--recipient-key",
            secret_key_path.to_str().expect("secret key path"),
            "prod-web",
        ]),
        None,
        &[],
    );
    assert_success(&output, "connect via recipient key");
    assert!(
        stdout(&output).contains("alice@web.example.com"),
        "{}",
        stdout(&output)
    );

    let output = run_cli(
        &temp,
        &s(&[
            "export",
            "--format",
            "json",
            "--vault",
            vault.to_str().expect("vault path"),
            "--recipient-key",
            secret_key_path.to_str().expect("secret key path"),
        ]),
        None,
        &[],
    );
    assert_success(&output, "export via recipient key");
    assert!(stdout(&output).contains("prod-web"), "{}", stdout(&output));

    // A wrong passphrase fails cleanly without leaking anything.
    let output = run_cli(
        &temp,
        &s(&[
            "connect",
            "--vault",
            vault.to_str().expect("vault path"),
            "--dry-run",
            "--passphrase-stdin",
            "prod-web",
        ]),
        Some("wrong\n"),
        &[],
    );
    assert!(!output.status.success());
    assert!(!stdout(&output).contains("alice@web.example.com"));

    // Removing a recipient requires unlocking; rotation with a password works.
    let output = run_cli(
        &temp,
        &s(&[
            "vault",
            "recipients",
            "remove",
            vault.to_str().expect("vault path"),
            "--id",
            "bob",
            "--recipient-key",
            secret_key_path.to_str().expect("secret key path"),
        ]),
        None,
        &[],
    );
    assert_success(&output, "recipients remove via recipient key");

    let output = run_cli(
        &temp,
        &s(&[
            "vault",
            "recipients",
            "list",
            vault.to_str().expect("vault path"),
            "--passphrase-stdin",
        ]),
        Some(pass),
        &[],
    );
    assert_success(&output, "recipients list after remove");
    assert!(!stdout(&output).contains("bob"), "{}", stdout(&output));

    // Re-add and remove with VMK rotation under the password.
    let output = run_cli(
        &temp,
        &s(&[
            "vault",
            "recipients",
            "add",
            vault.to_str().expect("vault path"),
            "--id",
            "bob",
            "--pubkey",
            public_key_path.to_str().expect("pubkey path"),
            "--passphrase-stdin",
        ]),
        Some(pass),
        &[],
    );
    assert_success(&output, "recipients re-add");

    let output = run_cli(
        &temp,
        &s(&[
            "vault",
            "recipients",
            "remove",
            vault.to_str().expect("vault path"),
            "--id",
            "bob",
            "--rotate",
            "--passphrase-stdin",
        ]),
        Some(pass),
        &[],
    );
    assert_success(&output, "recipients remove with rotation");
    assert!(stdout(&output).contains("rotated"), "{}", stdout(&output));

    let output = run_cli(
        &temp,
        &s(&[
            "connect",
            "--vault",
            vault.to_str().expect("vault path"),
            "--dry-run",
            "--passphrase-stdin",
            "prod-web",
        ]),
        Some(pass),
        &[],
    );
    assert_success(&output, "connect after rotation");
}

#[test]
fn plaintext_vault_verify_and_sign_round_trip() {
    let temp = TempDir::new("signed");
    let vault = temp.path("vault");
    let vault_arg = vault.to_str().expect("vault path");

    let output = run_cli(
        &temp,
        &s(&["vault", "init", vault_arg, "--name", "signed"]),
        None,
        &[],
    );
    assert_success(&output, "vault init plaintext");

    let output = run_cli(&temp, &s(&["vault", "verify", vault_arg]), None, &[]);
    assert_success(&output, "verify unsigned");
    assert!(stdout(&output).contains("unsigned"), "{}", stdout(&output));

    let signer_path = temp.path("signer.json");
    std::fs::write(
        &signer_path,
        serde_json::json!({
            "key_id": "alice",
            "ml_dsa_87_seed_b64": b64(&[0x33u8; 32]),
            "ed25519_seed_b64": b64(&[0x44u8; 32]),
        })
        .to_string(),
    )
    .expect("write signer key");
    std::fs::set_permissions(&signer_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod signer key");

    let output = run_cli(
        &temp,
        &s(&[
            "vault",
            "sign",
            vault_arg,
            "--signer-id",
            "alice",
            "--key",
            signer_path.to_str().expect("signer path"),
        ]),
        None,
        &[],
    );
    assert_success(&output, "vault sign");
    assert!(vault.join("vault.manifest.sig").is_file());

    let output = run_cli(&temp, &s(&["vault", "verify", vault_arg]), None, &[]);
    assert_success(&output, "verify signed");
    let text = stdout(&output);
    assert!(
        text.contains("verified") && text.contains("alice"),
        "{text}"
    );

    let manifest_path = vault.join("vault.json");
    let raw = std::fs::read_to_string(&manifest_path).expect("manifest");
    std::fs::write(&manifest_path, raw.replace("\"signed\"", "\"tampered\""))
        .expect("tamper manifest");
    let output = run_cli(&temp, &s(&["vault", "verify", vault_arg]), None, &[]);
    assert!(
        !output.status.success(),
        "tampered manifest must fail verification"
    );
}

#[test]
fn plaintext_vault_verify_pins_signer_and_rejects_replacement() {
    use pylora_vault::crypto::HybridSigningKeypair;

    let temp = TempDir::new("pinned");
    let vault = temp.path("vault");
    let vault_arg = vault.to_str().expect("vault path");

    let output = run_cli(
        &temp,
        &s(&["vault", "init", vault_arg, "--name", "pinned"]),
        None,
        &[],
    );
    assert_success(&output, "vault init plaintext");

    let signer_a = HybridSigningKeypair::generate("alice").expect("generate signer A");
    let repository = VaultRepository::open(&vault).expect("open vault");
    repository
        .sign_manifest("alice", &signer_a)
        .expect("sign with signer A");

    let output = run_cli(&temp, &s(&["vault", "verify", vault_arg]), None, &[]);
    assert_success(&output, "verify with unpinned signer pins it");
    let text = stdout(&output);
    assert!(
        text.contains("pinned") && text.contains("alice"),
        "expected explicit pin confirmation, got: {text}"
    );

    let signer_b = HybridSigningKeypair::generate("bob").expect("generate signer B");
    repository
        .sign_manifest("bob", &signer_b)
        .expect("replace signature with signer B");

    let output = run_cli(&temp, &s(&["vault", "verify", vault_arg]), None, &[]);
    assert!(
        !output.status.success(),
        "replacing the pinned signer must fail closed: stdout={} stderr={}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("pinned signer"),
        "expected pinned-signer rejection, got: {}",
        stderr(&output)
    );
}

#[test]
fn serial_rdp_runtime_vars_and_command_approval_launch_specs() {
    let temp = TempDir::new("launch");
    let vault = temp.path("vault");
    let repository = VaultRepository::init_plaintext(&vault, "team").expect("init vault");

    let folder = FolderEntry {
        id: Uuid::new_v4(),
        name: "prod".to_owned(),
        parent_id: None,
        sort_order: 0,
        defaults: BTreeMap::from([("user".to_owned(), "shared".to_owned())]),
    };
    repository.save_folder(&folder, None).expect("save folder");

    let mut ssh = connection("runtime-web", "web.example.com");
    ssh.folder_id = Some(folder.id);
    ssh.username = Some("{{ user }}".to_owned());
    repository.save_connection(&ssh, None).expect("save ssh");

    let mut serial = connection("console", "");
    serial.protocol = ProtocolKind::Serial;
    serial.serial = Some(SerialConfig {
        device: "/dev/ttyUSB0".to_owned(),
        baud_rate: 115_200,
        data_bits: 8,
        parity: SerialParity::None,
        stop_bits: 1,
        flow_control: SerialFlowControl::None,
    });
    repository
        .save_connection(&serial, None)
        .expect("save serial");

    let mut rdp = connection("desktop", "rdp.example.com");
    rdp.protocol = ProtocolKind::Rdp;
    rdp.port = Some(3389);
    rdp.username = Some("alice".to_owned());
    repository.save_connection(&rdp, None).expect("save rdp");

    let mut proxy = connection("proxy-host", "proxy.example.com");
    proxy.proxy_command = Some("nc %h %p".to_owned());
    repository
        .save_connection(&proxy, None)
        .expect("save proxy");

    let fake_bin = temp.path("bin");
    std::fs::create_dir_all(&fake_bin).expect("fake bin dir");
    write_executable(&fake_bin.join("tio"), "#!/bin/sh\nexit 0\n");
    let mut path = fake_bin.display().to_string();
    if let Ok(existing) = std::env::var("PATH") {
        path.push(':');
        path.push_str(&existing);
    }
    let env = [("PATH", path)];

    let vault_arg = vault.to_str().expect("vault path");

    let output = run_cli(
        &temp,
        &s(&[
            "connect",
            "--vault",
            vault_arg,
            "--dry-run",
            "--baud",
            "57600",
            "--device",
            "/dev/ttyUSB7",
            "console",
        ]),
        None,
        &env,
    );
    assert_success(&output, "serial dry-run");
    let text = stdout(&output);
    assert!(
        text.contains("tio") && text.contains("--baudrate 57600") && text.contains("/dev/ttyUSB7"),
        "{text}"
    );

    let output = run_cli(
        &temp,
        &s(&[
            "connect",
            "--vault",
            vault_arg,
            "--dry-run",
            "--rdp-client",
            "mstsc",
            "desktop",
        ]),
        None,
        &env,
    );
    assert_success(&output, "rdp dry-run");
    let text = stdout(&output);
    assert!(
        text.contains("mstsc.exe") && text.contains("/v:rdp.example.com:3389"),
        "{text}"
    );

    let output = run_cli(
        &temp,
        &s(&[
            "connect",
            "--vault",
            vault_arg,
            "--dry-run",
            "--var",
            "user=cli-user",
            "runtime-web",
        ]),
        None,
        &env,
    );
    assert_success(&output, "runtime var dry-run");
    assert!(
        stdout(&output).contains("cli-user@web.example.com"),
        "{}",
        stdout(&output)
    );

    let output = run_cli(
        &temp,
        &s(&["connect", "--vault", vault_arg, "--dry-run", "proxy-host"]),
        None,
        &env,
    );
    assert!(
        !output.status.success(),
        "unapproved proxy command must be refused"
    );
    assert!(
        stderr(&output).contains("untrusted proxy-command requires explicit approval"),
        "{}",
        stderr(&output)
    );

    let output = run_cli(
        &temp,
        &s(&[
            "connect",
            "--vault",
            vault_arg,
            "--dry-run",
            "--approve-command",
            "proxy-host",
        ]),
        None,
        &env,
    );
    assert_success(&output, "approved proxy dry-run");
    assert!(
        stdout(&output).contains("ProxyCommand=nc %h %p"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn recorded_ssh_cli_launch_writes_raw_clean_and_cast_logs() {
    let temp = TempDir::new("record");
    let vault = temp.path("vault");
    let repository = VaultRepository::init_plaintext(&vault, "team").expect("init vault");
    let mut ssh = connection("logger", "log.example.com");
    ssh.username = Some("alice".to_owned());
    repository.save_connection(&ssh, None).expect("save ssh");

    let fake_bin = temp.path("bin");
    std::fs::create_dir_all(&fake_bin).expect("fake bin dir");
    write_executable(
        &fake_bin.join("ssh"),
        "#!/bin/sh\nif [ \"$1\" = \"-Q\" ]; then exit 1; fi\nprintf 'recorded-output\\n'\nexit 0\n",
    );
    let mut path = fake_bin.display().to_string();
    if let Ok(existing) = std::env::var("PATH") {
        path.push(':');
        path.push_str(&existing);
    }
    let logs = temp.path("logs");

    let output = run_cli(
        &temp,
        &s(&[
            "connect",
            "--vault",
            vault.to_str().expect("vault path"),
            "--record",
            "--log-dir",
            logs.to_str().expect("log dir"),
            "logger",
        ]),
        None,
        &[("PATH", path)],
    );
    assert_success(&output, "recorded connect");
    assert!(
        stdout(&output).contains("recorded-output"),
        "{}",
        stdout(&output)
    );

    let mut artifacts = Vec::new();
    collect_files(&logs, &mut artifacts);
    let extensions: Vec<String> = artifacts
        .iter()
        .filter_map(|path| path.extension().and_then(|ext| ext.to_str()))
        .map(str::to_owned)
        .collect();
    for expected in ["raw", "log", "cast"] {
        assert!(
            extensions.iter().any(|ext| ext == expected),
            "missing .{expected} artifact in {artifacts:?}"
        );
    }
    let raw_path = artifacts
        .iter()
        .find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("raw"))
        .expect("raw path");
    let clean_path = artifacts
        .iter()
        .find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("log"))
        .expect("log path");
    assert!(
        std::fs::read_to_string(raw_path)
            .expect("read raw")
            .contains("recorded-output")
    );
    assert!(
        std::fs::read_to_string(clean_path)
            .expect("read clean")
            .contains("recorded-output")
    );
}

fn collect_files(root: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, files);
        } else {
            files.push(path);
        }
    }
}

#[test]
fn shared_vault_auto_login_requires_explicit_secret_host_approval() {
    let temp = TempDir::new("shared");
    let vault = temp.path("vault");
    let repository = VaultRepository::init_plaintext(&vault, "team").expect("init vault");
    let mut connection = connection("shared-host", "shared.example.com");
    connection.secret_ref = Some(SecretRef::SshAgent("id_ed25519".to_owned()));
    repository
        .save_connection(&connection, None)
        .expect("save connection");

    let git = GitRepo::init(&vault, Some("main")).expect("init git");
    git.set_remote("origin", "https://example.invalid/team.git")
        .expect("set remote");

    let vault_arg = vault.to_str().expect("vault path");
    let output = run_cli(
        &temp,
        &s(&[
            "connect",
            "--vault",
            vault_arg,
            "--dry-run",
            "--auto-login",
            "shared-host",
        ]),
        None,
        &[],
    );
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("--approve-secret-host"),
        "{}",
        stderr(&output)
    );

    let output = run_cli(
        &temp,
        &s(&[
            "connect",
            "--vault",
            vault_arg,
            "--dry-run",
            "--auto-login",
            "--approve-secret-host",
            "shared-host",
        ]),
        None,
        &[],
    );
    assert_success(&output, "approved shared-vault auto-login");
    assert!(
        stdout(&output).contains("shared.example.com"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn discover_serial_flag_runs_cleanly() {
    let temp = TempDir::new("discover");
    let output = run_cli(&temp, &s(&["discover", "--serial"]), None, &[]);
    assert_success(&output, "discover --serial");
}
