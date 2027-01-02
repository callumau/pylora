//! Container, Kubernetes, and WSL discovery plus shell-free launch specs.
//!
//! Discovered identifiers come from external tools output and are treated as
//! untrusted input: every container, pod, namespace, and WSL distribution name
//! is validated before it becomes an argv element or a `DiscoveredDevice`.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::process::{Command, Stdio};

use pylora_core::{
    CoreError, DeviceDiscovery, DiscoveredDevice, LaunchSpec, ProtocolKind, ValidationError,
};

/// Discovery source name for Docker.
pub const DOCKER_SOURCE: &str = "docker";
/// Discovery source name for Podman.
pub const PODMAN_SOURCE: &str = "podman";
/// Discovery source name for Kubernetes.
pub const KUBERNETES_SOURCE: &str = "kubernetes";
/// Discovery source name for WSL.
pub const WSL_SOURCE: &str = "wsl";

const MAX_CONTAINER_ID_LEN: usize = 128;
const MAX_K8S_NAME_LEN: usize = 253;
const MAX_WSL_DISTRO_LEN: usize = 128;
const MAX_SHELL_PATH_LEN: usize = 1024;
const DEFAULT_SHELL: &str = "/bin/sh";

/// Validate a `docker`/`podman` container ID or name.
///
/// Allows `[A-Za-z0-9_.-]` up to 128 characters and rejects empty values,
/// leading `-`, whitespace, control characters, and shell metacharacters.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an unsafe identifier.
pub fn validate_container_id(id: &str) -> Result<(), CoreError> {
    validate_identifier("container_id", id, MAX_CONTAINER_ID_LEN)
}

/// Validate a Kubernetes namespace, pod, or container name.
///
/// Allows `[A-Za-z0-9_.-]` up to 253 characters and rejects empty values,
/// leading `-`, whitespace, control characters, and shell metacharacters.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an unsafe identifier.
pub fn validate_k8s_name(name: &str) -> Result<(), CoreError> {
    validate_identifier("k8s_name", name, MAX_K8S_NAME_LEN)
}

/// Validate a WSL distribution name.
///
/// Allows `[A-Za-z0-9_.-]` up to 128 characters and rejects empty values,
/// leading `-`, whitespace, control characters, and shell metacharacters.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an unsafe identifier.
pub fn validate_wsl_distro(name: &str) -> Result<(), CoreError> {
    validate_identifier("wsl_distro", name, MAX_WSL_DISTRO_LEN)
}

/// Validate a shell path or name passed after `--`.
fn validate_shell(shell: &str) -> Result<(), CoreError> {
    let field = "shell";
    if shell.is_empty() {
        return Err(ValidationError::Empty { field }.into());
    }
    if shell.chars().count() > MAX_SHELL_PATH_LEN {
        return Err(ValidationError::TooLong {
            field,
            max: MAX_SHELL_PATH_LEN,
        }
        .into());
    }
    if shell.starts_with('-') {
        return Err(ValidationError::LeadingDash { field }.into());
    }
    for character in shell.chars() {
        if character.is_control() {
            return Err(ValidationError::ControlCharacter { field }.into());
        }
        if character.is_whitespace() {
            return Err(ValidationError::Whitespace { field }.into());
        }
        if !(character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '-' | '/' | '+'))
        {
            return Err(ValidationError::ShellMetacharacter { field, character }.into());
        }
    }
    Ok(())
}

fn validate_identifier(field: &'static str, value: &str, max_len: usize) -> Result<(), CoreError> {
    if value.is_empty() {
        return Err(ValidationError::Empty { field }.into());
    }
    if value.chars().count() > max_len {
        return Err(ValidationError::TooLong {
            field,
            max: max_len,
        }
        .into());
    }
    if value.starts_with('-') {
        return Err(ValidationError::LeadingDash { field }.into());
    }
    for character in value.chars() {
        if character.is_control() {
            return Err(ValidationError::ControlCharacter { field }.into());
        }
        if character.is_whitespace() {
            return Err(ValidationError::Whitespace { field }.into());
        }
        if !(character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '-')) {
            return Err(ValidationError::ShellMetacharacter { field, character }.into());
        }
    }
    Ok(())
}

fn shell_or_default(shell: Option<&str>) -> Result<&str, CoreError> {
    match shell {
        Some(shell) => {
            validate_shell(shell)?;
            Ok(shell)
        }
        None => Ok(DEFAULT_SHELL),
    }
}

/// Run a discovery command, treating a missing binary as an empty result.
fn run_discovery_command(program: &str, args: &[&str], source: &str) -> Result<Vec<u8>, CoreError> {
    let output = match Command::new(program)
        .args(args)
        .env_remove("PYLORA_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(CoreError::Adapter(format!(
                "failed to run {source} discovery: {error}"
            )));
        }
    };
    if !output.status.success() {
        return Err(CoreError::Adapter(format!(
            "{source} discovery command exited with {}",
            output.status
        )));
    }
    Ok(output.stdout)
}

/// Discover local Docker containers via `docker ps`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DockerDiscovery;

impl DockerDiscovery {
    /// Create a Docker discovery source.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl DeviceDiscovery for DockerDiscovery {
    fn name(&self) -> &'static str {
        DOCKER_SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredDevice>, CoreError> {
        let stdout = run_discovery_command(
            "docker",
            &[
                "ps",
                "--format",
                "{{.ID}}\\t{{.Names}}\\t{{.Image}}\\t{{.Status}}",
            ],
            DOCKER_SOURCE,
        )?;
        if stdout.is_empty() {
            return Ok(Vec::new());
        }
        Ok(parse_container_ps(
            &String::from_utf8_lossy(&stdout),
            DOCKER_SOURCE,
        ))
    }
}

/// Discover local Podman containers via `podman ps`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PodmanDiscovery;

impl PodmanDiscovery {
    /// Create a Podman discovery source.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl DeviceDiscovery for PodmanDiscovery {
    fn name(&self) -> &'static str {
        PODMAN_SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredDevice>, CoreError> {
        let stdout = run_discovery_command(
            "podman",
            &[
                "ps",
                "--format",
                "{{.ID}}\\t{{.Names}}\\t{{.Image}}\\t{{.Status}}",
            ],
            PODMAN_SOURCE,
        )?;
        if stdout.is_empty() {
            return Ok(Vec::new());
        }
        Ok(parse_container_ps(
            &String::from_utf8_lossy(&stdout),
            PODMAN_SOURCE,
        ))
    }
}

/// Discover Kubernetes pods via `kubectl get pods --all-namespaces`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KubernetesDiscovery;

impl KubernetesDiscovery {
    /// Create a Kubernetes discovery source.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl DeviceDiscovery for KubernetesDiscovery {
    fn name(&self) -> &'static str {
        KUBERNETES_SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredDevice>, CoreError> {
        let stdout = run_discovery_command(
            "kubectl",
            &[
                "get",
                "pods",
                "--all-namespaces",
                "-o",
                r#"jsonpath={range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.status.phase}{"\n"}{end}"#,
            ],
            KUBERNETES_SOURCE,
        )?;
        if stdout.is_empty() {
            return Ok(Vec::new());
        }
        Ok(parse_kubectl_pods(&String::from_utf8_lossy(&stdout)))
    }
}

/// Discover WSL distributions via `wsl.exe -l -q`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WslDiscovery;

impl WslDiscovery {
    /// Create a WSL discovery source.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl DeviceDiscovery for WslDiscovery {
    fn name(&self) -> &'static str {
        WSL_SOURCE
    }

    fn discover(&self) -> Result<Vec<DiscoveredDevice>, CoreError> {
        let stdout = run_discovery_command("wsl.exe", &["-l", "-q"], WSL_SOURCE)?;
        if stdout.is_empty() {
            return Ok(Vec::new());
        }
        Ok(parse_wsl_list(&stdout))
    }
}

/// Parse `docker ps` / `podman ps` tab-separated output into devices.
///
/// Columns are `ID`, `Names`, `Image`, `Status`. Malformed lines and entries
/// with invalid identifiers are skipped silently.
#[must_use]
pub fn parse_container_ps(output: &str, source: &str) -> Vec<DiscoveredDevice> {
    let mut devices = Vec::new();
    for line in output.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let mut fields = line.splitn(4, '\t');
        let (Some(id), Some(name), Some(image), Some(status)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let id = id.trim();
        let name = name.trim();
        let image = image.trim();
        let status = status.trim();
        if id.is_empty() || name.is_empty() || image.is_empty() || status.is_empty() {
            continue;
        }
        if validate_container_id(id).is_err()
            || validate_container_id(name).is_err()
            || id.chars().any(char::is_whitespace)
            || name.chars().any(char::is_whitespace)
        {
            continue;
        }
        devices.push(DiscoveredDevice {
            id: format!("{source}:{name}"),
            label: name.to_owned(),
            protocol: ProtocolKind::Custom(source.to_owned()),
            endpoint: name.to_owned(),
            source: source.to_owned(),
        });
    }
    devices
}

/// Parse `kubectl get pods` tab-separated `namespace\tname\tphase` output.
///
/// Malformed lines and invalid identifiers are skipped silently.
#[must_use]
pub fn parse_kubectl_pods(output: &str) -> Vec<DiscoveredDevice> {
    let mut devices = Vec::new();
    for line in output.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let mut fields = line.splitn(3, '\t');
        let (Some(namespace), Some(name), Some(phase)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let namespace = namespace.trim();
        let name = name.trim();
        let phase = phase.trim();
        if namespace.is_empty() || name.is_empty() || phase.is_empty() {
            continue;
        }
        if validate_k8s_name(namespace).is_err() || validate_k8s_name(name).is_err() {
            continue;
        }
        let endpoint = format!("{namespace}/{name}");
        devices.push(DiscoveredDevice {
            id: format!("{KUBERNETES_SOURCE}:{endpoint}"),
            label: endpoint.clone(),
            protocol: ProtocolKind::Custom(KUBERNETES_SOURCE.to_owned()),
            endpoint,
            source: KUBERNETES_SOURCE.to_owned(),
        });
    }
    devices
}

/// Parse `wsl.exe -l -q` output, tolerating UTF-16LE NUL bytes and CRLF.
///
/// Invalid distribution names are skipped silently.
#[must_use]
pub fn parse_wsl_list(bytes: &[u8]) -> Vec<DiscoveredDevice> {
    let text = decode_wsl_output(bytes);

    let mut devices = Vec::new();
    for line in text.lines() {
        let distro = line.trim();
        if distro.is_empty() || validate_wsl_distro(distro).is_err() {
            continue;
        }
        devices.push(DiscoveredDevice {
            id: format!("{WSL_SOURCE}:{distro}"),
            label: distro.to_owned(),
            protocol: ProtocolKind::Custom(WSL_SOURCE.to_owned()),
            endpoint: distro.to_owned(),
            source: WSL_SOURCE.to_owned(),
        });
    }
    devices
}

fn decode_wsl_output(bytes: &[u8]) -> String {
    let has_utf16_bom = bytes.starts_with(&[0xFF, 0xFE]);
    let has_nul_pattern = bytes.contains(&0);
    if has_utf16_bom || has_nul_pattern {
        let payload = if has_utf16_bom { &bytes[2..] } else { bytes };
        let units: Vec<u16> = payload
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[low, high]| u16::from_le_bytes([*low, *high]))
            .collect();
        let decoded = String::from_utf16_lossy(&units);
        decoded
            .strip_prefix('\u{FEFF}')
            .unwrap_or(&decoded)
            .to_owned()
    } else {
        let decoded = String::from_utf8_lossy(bytes);
        decoded
            .strip_prefix('\u{FEFF}')
            .unwrap_or(&decoded)
            .to_owned()
    }
}

/// Build a `docker exec` launch spec.
///
/// Produces `docker exec -it -- <container> <shell>` without shell
/// interpolation.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an unsafe container or shell.
pub fn build_docker_exec_spec(
    container: &str,
    shell: Option<&str>,
) -> Result<LaunchSpec, CoreError> {
    validate_container_id(container)?;
    let shell = shell_or_default(shell)?;
    Ok(LaunchSpec {
        program: "docker".to_owned(),
        args: vec![
            "exec".to_owned(),
            "-it".to_owned(),
            "--".to_owned(),
            container.to_owned(),
            shell.to_owned(),
        ],
        env: BTreeMap::new(),
    })
}

/// Build a `podman exec` launch spec.
///
/// Produces `podman exec -it -- <container> <shell>` without shell
/// interpolation.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an unsafe container or shell.
pub fn build_podman_exec_spec(
    container: &str,
    shell: Option<&str>,
) -> Result<LaunchSpec, CoreError> {
    validate_container_id(container)?;
    let shell = shell_or_default(shell)?;
    Ok(LaunchSpec {
        program: "podman".to_owned(),
        args: vec![
            "exec".to_owned(),
            "-it".to_owned(),
            "--".to_owned(),
            container.to_owned(),
            shell.to_owned(),
        ],
        env: BTreeMap::new(),
    })
}

/// Build a `kubectl exec` launch spec.
///
/// Produces `kubectl exec -it -n <namespace> [-c <container>] <pod> -- <shell>`
/// without shell interpolation.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an unsafe namespace, pod, container,
/// or shell.
pub fn build_kubectl_exec_spec(
    namespace: &str,
    pod: &str,
    container: Option<&str>,
    shell: Option<&str>,
) -> Result<LaunchSpec, CoreError> {
    validate_k8s_name(namespace)?;
    validate_k8s_name(pod)?;
    if let Some(container) = container {
        validate_container_id(container)?;
    }
    let shell = shell_or_default(shell)?;

    let mut args = vec![
        "exec".to_owned(),
        "-it".to_owned(),
        "-n".to_owned(),
        namespace.to_owned(),
    ];
    if let Some(container) = container {
        args.push("-c".to_owned());
        args.push(container.to_owned());
    }
    args.push(pod.to_owned());
    args.push("--".to_owned());
    args.push(shell.to_owned());

    Ok(LaunchSpec {
        program: "kubectl".to_owned(),
        args,
        env: BTreeMap::new(),
    })
}

/// Build a `wsl.exe -d <distro>` launch spec.
///
/// # Errors
///
/// Returns [`CoreError::Validation`] for an unsafe distribution name.
pub fn build_wsl_launch_spec(distro: &str) -> Result<LaunchSpec, CoreError> {
    validate_wsl_distro(distro)?;
    Ok(LaunchSpec {
        program: "wsl.exe".to_owned(),
        args: vec!["-d".to_owned(), distro.to_owned()],
        env: BTreeMap::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_ids_accept_safe_names_and_reject_injection() {
        for id in ["abc123", "my-app_1.2", "A".repeat(128).as_str()] {
            assert!(validate_container_id(id).is_ok(), "id {id:?}");
        }
        for id in [
            "",
            "-it",
            "my app",
            "a\tb",
            "a\nb",
            "a;rm -rf /",
            "a$(id)",
            "a`id`",
            "a|b",
            "a&b",
            "a/b",
            "a:b",
            "a'b",
            "a\"b",
        ] {
            assert!(validate_container_id(id).is_err(), "id {id:?}");
        }
        assert!(validate_container_id(&"a".repeat(129)).is_err());
    }

    #[test]
    fn k8s_names_and_wsl_distros_reject_unsafe_values() {
        for name in ["default", "kube-system", "pod-1.2_3", &"a".repeat(253)] {
            assert!(validate_k8s_name(name).is_ok(), "name {name:?}");
        }
        assert!(validate_k8s_name(&"a".repeat(254)).is_err());
        for name in ["", "-n", "has space", "a\tb", "a;b", "a$(id)", "ns/pod"] {
            assert!(validate_k8s_name(name).is_err(), "name {name:?}");
        }

        for distro in [
            "Ubuntu",
            "Ubuntu-22.04",
            "Debian_Bookworm",
            "a".repeat(128).as_str(),
        ] {
            assert!(validate_wsl_distro(distro).is_ok(), "distro {distro:?}");
        }
        assert!(validate_wsl_distro(&"a".repeat(129)).is_err());
        for distro in ["", "-d", "Ubuntu 22", "Ubuntu\n", "Ubuntu;id"] {
            assert!(validate_wsl_distro(distro).is_err(), "distro {distro:?}");
        }
    }

    #[test]
    fn parses_docker_ps_output_and_skips_malformed_lines() {
        let output = "\
abc123\tweb\tnginx:latest\tUp 2 hours\r
def456\tworker-1\tmyapp:1.0\tExited (0) 3 minutes ago\r
malformed-line\n\
bad id\tother\timg\tUp\n\
-id\tother\timg\tUp\n\
\tmissing-id\timg\tUp\n\
onlythree\tfields\there\n\
inject\tname;rm\timg\tUp\n\
";
        let devices = parse_container_ps(output, DOCKER_SOURCE);
        assert_eq!(devices.len(), 2);

        assert_eq!(devices[0].id, "docker:web");
        assert_eq!(devices[0].label, "web");
        assert_eq!(devices[0].endpoint, "web");
        assert_eq!(devices[0].source, "docker");
        assert_eq!(
            devices[0].protocol,
            ProtocolKind::Custom("docker".to_owned())
        );

        assert_eq!(devices[1].endpoint, "worker-1");
        assert_eq!(devices[1].id, "docker:worker-1");
    }

    #[test]
    fn parses_podman_ps_output_with_podman_source() {
        let devices = parse_container_ps(
            "111aaa\tapi\tregistry.local/api:dev\tUp 5 minutes\n",
            PODMAN_SOURCE,
        );
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id, "podman:api");
        assert_eq!(devices[0].source, "podman");
        assert_eq!(
            devices[0].protocol,
            ProtocolKind::Custom("podman".to_owned())
        );
    }

    #[test]
    fn parses_kubectl_pods_and_skips_malformed_lines() {
        let output = "\
default\tweb-0\tRunning\r
kube-system\tcoredns-abc\tPending\r
malformed\n\
bad ns\tpod\tRunning\n\
default\tpod;evil\tRunning\n\
default\t\tRunning\n\
default\tpod\t\n\
";
        let devices = parse_kubectl_pods(output);
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].id, "kubernetes:default/web-0");
        assert_eq!(devices[0].label, "default/web-0");
        assert_eq!(devices[0].endpoint, "default/web-0");
        assert_eq!(devices[0].source, "kubernetes");
        assert_eq!(
            devices[0].protocol,
            ProtocolKind::Custom("kubernetes".to_owned())
        );
        assert_eq!(devices[1].endpoint, "kube-system/coredns-abc");
    }

    #[test]
    fn parses_utf16le_wsl_output() {
        let text = "Ubuntu-22.04\r\nDebian\r\n-disto\r\nBad Name\r\n\r\n";
        let mut bytes = Vec::new();
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let devices = parse_wsl_list(&bytes);
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].id, "wsl:Ubuntu-22.04");
        assert_eq!(devices[0].label, "Ubuntu-22.04");
        assert_eq!(devices[0].endpoint, "Ubuntu-22.04");
        assert_eq!(devices[0].source, "wsl");
        assert_eq!(devices[0].protocol, ProtocolKind::Custom("wsl".to_owned()));
        assert_eq!(devices[1].endpoint, "Debian");

        // Plain UTF-8 output is accepted as well, with or without a UTF-8 BOM.
        let plain = parse_wsl_list(b"Alpine\n");
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].endpoint, "Alpine");

        let utf8_bom = parse_wsl_list(b"\xEF\xBB\xBFUbuntu\r\n");
        assert_eq!(utf8_bom.len(), 1);
        assert_eq!(utf8_bom[0].endpoint, "Ubuntu");
    }

    #[test]
    fn parses_utf16le_wsl_output_with_bom() {
        let text = "Ubuntu-24.04\r\n";
        let mut bytes = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let devices = parse_wsl_list(&bytes);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].endpoint, "Ubuntu-24.04");
        assert_eq!(devices[0].id, "wsl:Ubuntu-24.04");
        assert!(!devices[0].endpoint.contains('\u{FEFF}'));
    }

    #[test]
    fn builds_docker_and_podman_exec_specs() {
        let docker = build_docker_exec_spec("web", None).expect("docker spec");
        assert_eq!(docker.program, "docker");
        assert_eq!(docker.args, ["exec", "-it", "--", "web", "/bin/sh"]);
        assert!(docker.env.is_empty());

        let docker = build_docker_exec_spec("web", Some("/bin/bash")).expect("docker spec");
        assert_eq!(docker.args, ["exec", "-it", "--", "web", "/bin/bash"]);

        let podman = build_podman_exec_spec("api", Some("sh")).expect("podman spec");
        assert_eq!(podman.program, "podman");
        assert_eq!(podman.args, ["exec", "-it", "--", "api", "sh"]);
    }

    #[test]
    fn rejects_bad_container_or_shell_in_exec_specs() {
        for container in ["-it", "web;rm", "web app", "web$(id)", ""] {
            assert!(build_docker_exec_spec(container, None).is_err());
            assert!(build_podman_exec_spec(container, None).is_err());
        }
        for shell in ["-c", "sh -c id", "/bin/sh\n", "/bin/sh;id", ""] {
            assert!(build_docker_exec_spec("web", Some(shell)).is_err());
            assert!(build_podman_exec_spec("web", Some(shell)).is_err());
        }
        let overlong = format!("/{}", "a".repeat(MAX_SHELL_PATH_LEN));
        assert!(matches!(
            build_docker_exec_spec("web", Some(&overlong)),
            Err(CoreError::Validation(ValidationError::TooLong {
                field: "shell",
                max: MAX_SHELL_PATH_LEN
            }))
        ));
        assert!(build_podman_exec_spec("web", Some(&overlong)).is_err());
    }

    #[test]
    fn builds_kubectl_exec_specs_with_and_without_container() {
        let spec = build_kubectl_exec_spec("default", "web-0", None, None).expect("kubectl spec");
        assert_eq!(spec.program, "kubectl");
        assert_eq!(
            spec.args,
            ["exec", "-it", "-n", "default", "web-0", "--", "/bin/sh"]
        );

        let spec = build_kubectl_exec_spec("prod", "web-0", Some("app"), Some("/bin/bash"))
            .expect("kubectl spec");
        assert_eq!(
            spec.args,
            [
                "exec",
                "-it",
                "-n",
                "prod",
                "-c",
                "app",
                "web-0",
                "--",
                "/bin/bash",
            ]
        );
    }

    #[test]
    fn rejects_bad_kubectl_identifiers_and_shell() {
        assert!(build_kubectl_exec_spec("-n", "web", None, None).is_err());
        assert!(build_kubectl_exec_spec("default", "-n", None, None).is_err());
        assert!(build_kubectl_exec_spec("default", "web", Some("-c"), None).is_err());
        assert!(build_kubectl_exec_spec("default", "web", None, Some("-c")).is_err());
        assert!(build_kubectl_exec_spec("default", "web;id", None, None).is_err());
    }

    #[test]
    fn builds_wsl_launch_spec_and_rejects_bad_distro() {
        let spec = build_wsl_launch_spec("Ubuntu-22.04").expect("wsl spec");
        assert_eq!(spec.program, "wsl.exe");
        assert_eq!(spec.args, ["-d", "Ubuntu-22.04"]);
        assert!(spec.env.is_empty());

        for distro in ["", "-d", "Ubuntu 22", "Ubuntu;id", "Ubuntu\n"] {
            assert!(build_wsl_launch_spec(distro).is_err(), "distro {distro:?}");
        }
    }
}
