use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::process::{Child, Command};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use url::Url;

use crate::config::{normalize_agent_command_identity, Config};

pub(crate) const NODE_STATE_DIR_ENV: &str = "BUZZ_ACP_OPENCLAW_NODE_STATE_DIR";

const IDENTITY_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const IDENTITY_POLL_INTERVAL: Duration = Duration::from_millis(100);
const IDENTITY_COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
const INITIAL_RESTART_DELAY: Duration = Duration::from_secs(1);
const MAX_RESTART_DELAY: Duration = Duration::from_secs(30);
const STABLE_RUN_WINDOW: Duration = Duration::from_secs(60);
const TERMINATE_GRACE: Duration = Duration::from_secs(5);

pub(crate) fn is_openclaw_agent_command(command: &str) -> bool {
    normalize_agent_command_identity(command) == "openclaw"
}

pub(crate) struct OpenClawNodeCompanion {
    device_id: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl OpenClawNodeCompanion {
    pub(crate) async fn start_if_configured(config: &Config) -> Result<Option<Self>> {
        if !is_openclaw_agent_command(&config.agent_command) {
            return Ok(None);
        }
        let Some(state_dir) =
            std::env::var_os(NODE_STATE_DIR_ENV).filter(|value| !value.is_empty())
        else {
            tracing::warn!(
                target: "openclaw_node",
                "OpenClaw ACP has no Buzz-managed node state directory; Buzz CLI execution remains Gateway-local"
            );
            return Ok(None);
        };
        let display_name = config
            .session_title
            .clone()
            .unwrap_or_else(|| format!("Buzz agent {}", &config.keys.public_key().to_hex()[..12]));
        let buzz_env = inherited_buzz_env();
        Self::start(
            config.agent_command.clone(),
            PathBuf::from(state_dir),
            display_name,
            buzz_env,
        )
        .await
        .map(Some)
    }

    async fn start(
        command: String,
        state_dir: PathBuf,
        display_name: String,
        buzz_env: Vec<(OsString, OsString)>,
    ) -> Result<Self> {
        create_private_state_dir(&state_dir)?;

        // Resolve this before setting the private node state directory. The ACP
        // bridge and node must read the same Gateway config while keeping node
        // identity, pairing token, and approvals in the node-owned state DB.
        let config_path = resolve_config_path(&command).await?;
        let gateway = resolve_gateway_endpoint(&command).await?;
        let mut child = spawn_node(
            &command,
            &state_dir,
            &config_path,
            &gateway,
            &display_name,
            &buzz_env,
        )?;
        let device_id = wait_for_identity(
            &command,
            &state_dir,
            &config_path,
            &mut child,
            IDENTITY_STARTUP_TIMEOUT,
        )
        .await?;

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let expected_device_id = device_id.clone();
        let task = tokio::spawn(supervise_node(SupervisorSpec {
            command,
            state_dir,
            config_path,
            gateway,
            display_name,
            buzz_env,
            expected_device_id,
            child,
            shutdown_rx,
        }));

        tracing::info!(
            target: "openclaw_node",
            node = %device_id,
            "Buzz-managed OpenClaw node companion started"
        );
        Ok(Self {
            device_id,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub(crate) fn device_id(&self) -> &str {
        &self.device_id
    }

    pub(crate) async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

fn create_private_state_dir(state_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(state_dir).with_context(|| {
        format!(
            "failed to create OpenClaw node state directory {}",
            state_dir.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        // This directory owns the node identity, pairing token, and approvals.
        // Do not let a permissive process umask expose that authentication state.
        let mut permissions = std::fs::metadata(state_dir)
            .with_context(|| {
                format!(
                    "failed to inspect OpenClaw node state directory {}",
                    state_dir.display()
                )
            })?
            .permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(state_dir, permissions).with_context(|| {
            format!(
                "failed to secure OpenClaw node state directory {}",
                state_dir.display()
            )
        })?;
    }

    Ok(())
}

impl Drop for OpenClawNodeCompanion {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

struct SupervisorSpec {
    command: String,
    state_dir: PathBuf,
    config_path: PathBuf,
    gateway: NodeGatewayEndpoint,
    display_name: String,
    buzz_env: Vec<(OsString, OsString)>,
    expected_device_id: String,
    child: Child,
    shutdown_rx: oneshot::Receiver<()>,
}

async fn supervise_node(mut spec: SupervisorSpec) {
    let mut restart_delay = INITIAL_RESTART_DELAY;
    let mut started_at = tokio::time::Instant::now();
    loop {
        tokio::select! {
            _ = &mut spec.shutdown_rx => {
                terminate_child(&mut spec.child).await;
                tracing::info!(target: "openclaw_node", "OpenClaw node companion stopped");
                return;
            }
            status = spec.child.wait() => {
                match status {
                    Ok(status) => tracing::warn!(target: "openclaw_node", %status, "OpenClaw node companion exited; restarting"),
                    Err(error) => tracing::warn!(target: "openclaw_node", %error, "failed waiting for OpenClaw node companion; restarting"),
                }
            }
        }

        if started_at.elapsed() >= STABLE_RUN_WINDOW {
            restart_delay = INITIAL_RESTART_DELAY;
            started_at = tokio::time::Instant::now();
        }

        tokio::select! {
            _ = &mut spec.shutdown_rx => return,
            _ = tokio::time::sleep(restart_delay) => {}
        }
        restart_delay = std::cmp::min(restart_delay.saturating_mul(2), MAX_RESTART_DELAY);

        let mut child = match spawn_node(
            &spec.command,
            &spec.state_dir,
            &spec.config_path,
            &spec.gateway,
            &spec.display_name,
            &spec.buzz_env,
        ) {
            Ok(child) => child,
            Err(error) => {
                tracing::error!(target: "openclaw_node", %error, "failed to restart OpenClaw node companion");
                continue;
            }
        };
        match wait_for_identity(
            &spec.command,
            &spec.state_dir,
            &spec.config_path,
            &mut child,
            IDENTITY_STARTUP_TIMEOUT,
        )
        .await
        {
            Ok(device_id) if device_id == spec.expected_device_id => {
                tracing::info!(target: "openclaw_node", node = %device_id, "OpenClaw node companion restarted");
                spec.child = child;
                started_at = tokio::time::Instant::now();
            }
            Ok(device_id) => {
                tracing::error!(
                    target: "openclaw_node",
                    expected = %spec.expected_device_id,
                    actual = %device_id,
                    "OpenClaw node identity changed; refusing to route existing sessions to a different node"
                );
                terminate_child(&mut child).await;
            }
            Err(error) => {
                tracing::error!(target: "openclaw_node", %error, "restarted OpenClaw node did not become identifiable");
                terminate_child(&mut child).await;
            }
        }
    }
}

fn inherited_buzz_env() -> Vec<(OsString, OsString)> {
    [
        "BUZZ_PRIVATE_KEY",
        "BUZZ_RELAY_URL",
        "BUZZ_AUTH_TAG",
        "BUZZ_API_TOKEN",
    ]
    .into_iter()
    .filter_map(|name| std::env::var_os(name).map(|value| (OsString::from(name), value)))
    .collect()
}

async fn resolve_config_path(command: &str) -> Result<PathBuf> {
    let output = Command::new(command)
        .args(["config", "file"])
        .kill_on_drop(true)
        .output()
        .await
        .context("failed to run `openclaw config file`")?;
    if !output.status.success() {
        bail!("`openclaw config file` failed with {}", output.status);
    }
    let raw = String::from_utf8(output.stdout).context("OpenClaw config path was not UTF-8")?;
    let path = PathBuf::from(raw.trim());
    if !path.is_absolute() {
        bail!("`openclaw config file` did not return an absolute path");
    }
    Ok(path)
}

#[derive(Clone)]
struct NodeGatewayEndpoint {
    host: String,
    port: u16,
    tls: bool,
    context_path: Option<String>,
}

impl NodeGatewayEndpoint {
    fn local_default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 18_789,
            tls: false,
            context_path: None,
        }
    }

    fn from_url(raw: &str) -> Result<Self> {
        let url = Url::parse(raw).context("invalid OpenClaw Gateway URL")?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            bail!("OpenClaw Gateway URL cannot contain credentials, query, or fragment");
        }
        let tls = match url.scheme() {
            "ws" => false,
            "wss" => true,
            _ => bail!("OpenClaw Gateway URL must use ws:// or wss://"),
        };
        let host = url
            .host_str()
            .context("OpenClaw Gateway URL is missing a host")?;
        let port = url
            .port_or_known_default()
            .context("OpenClaw Gateway URL is missing a port")?;
        let context_path =
            (url.path() != "/" && !url.path().is_empty()).then(|| url.path().to_string());
        Ok(Self {
            host: host.to_string(),
            port,
            tls,
            context_path,
        })
    }

    fn append_args(&self, command: &mut Command) {
        command.args(["--host", &self.host, "--port", &self.port.to_string()]);
        if self.tls {
            command.arg("--tls");
        } else {
            command.arg("--no-tls");
        }
        if let Some(context_path) = &self.context_path {
            command.args(["--context-path", context_path]);
        }
    }
}

async fn resolve_gateway_endpoint(command: &str) -> Result<NodeGatewayEndpoint> {
    if let Some(raw) = std::env::var_os("OPENCLAW_GATEWAY_URL").filter(|value| !value.is_empty()) {
        return NodeGatewayEndpoint::from_url(&raw.to_string_lossy());
    }

    let output = Command::new(command)
        .args(["config", "get", "gateway", "--json"])
        .kill_on_drop(true)
        .output()
        .await
        .context("failed to read OpenClaw Gateway config")?;
    if !output.status.success() {
        return Ok(NodeGatewayEndpoint::local_default());
    }
    let gateway: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("invalid OpenClaw Gateway config JSON")?;
    if gateway.get("mode").and_then(serde_json::Value::as_str) == Some("remote") {
        if let Some(raw) = gateway
            .pointer("/remote/url")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.trim().is_empty())
        {
            return NodeGatewayEndpoint::from_url(raw);
        }
    }

    let mut endpoint = NodeGatewayEndpoint::local_default();
    if let Some(port) = std::env::var_os("OPENCLAW_GATEWAY_PORT")
        .as_deref()
        .and_then(parse_gateway_port_env)
    {
        endpoint.port = port;
    } else if let Some(port) = gateway.get("port").and_then(serde_json::Value::as_u64) {
        endpoint.port = u16::try_from(port)
            .ok()
            .filter(|port| *port > 0)
            .context("OpenClaw gateway.port must be between 1 and 65535")?;
    }
    endpoint.tls = gateway
        .pointer("/tls/enabled")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    Ok(endpoint)
}

/// Match OpenClaw's Gateway port environment contract: a bare port or the
/// host-publish forms commonly loaded from Compose `.env` files.
fn parse_gateway_port_env(raw: &OsStr) -> Option<u16> {
    let value = raw.to_str()?.trim();
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        return parse_tcp_port(value);
    }
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        if host.is_empty() || port.contains(':') {
            return None;
        }
        return parse_tcp_port(port);
    }
    let (host, port) = value.split_once(':')?;
    if host.is_empty() || port.contains(':') {
        return None;
    }
    parse_tcp_port(port)
}

fn parse_tcp_port(raw: &str) -> Option<u16> {
    raw.parse::<u16>().ok().filter(|port| *port > 0)
}

fn spawn_node(
    command: &str,
    state_dir: &Path,
    config_path: &Path,
    gateway: &NodeGatewayEndpoint,
    display_name: &str,
    buzz_env: &[(OsString, OsString)],
) -> Result<Child> {
    let mut process = Command::new(command);
    process
        .args([
            OsStr::new("node"),
            OsStr::new("run"),
            OsStr::new("--display-name"),
            OsStr::new(display_name),
            OsStr::new("--no-share-installed-apps"),
        ])
        .arg("--state-dir")
        .arg(state_dir)
        .env("OPENCLAW_CONFIG_PATH", config_path)
        .kill_on_drop(true);
    gateway.append_args(&mut process);
    for (name, value) in buzz_env {
        process.env(name, value);
    }
    process
        .spawn()
        .context("failed to start `openclaw node run`")
}

async fn wait_for_identity(
    command: &str,
    state_dir: &Path,
    config_path: &Path,
    child: &mut Child,
    timeout: Duration,
) -> Result<String> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(status) = child
            .try_wait()
            .context("failed checking OpenClaw node process")?
        {
            bail!("`openclaw node run` exited before identity was ready: {status}");
        }
        let identity = Command::new(command)
            .args(["node", "identity", "--json"])
            .arg("--state-dir")
            .arg(state_dir)
            .env("OPENCLAW_CONFIG_PATH", config_path)
            .kill_on_drop(true)
            .output();
        if let Ok(output) = tokio::time::timeout(IDENTITY_COMMAND_TIMEOUT, identity).await {
            let output = output.context("failed to run `openclaw node identity --json`")?;
            if output.status.success() {
                if let Ok(device_id) = parse_device_id(&output.stdout) {
                    return Ok(device_id);
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("timed out waiting for OpenClaw node identity");
        }
        tokio::time::sleep(IDENTITY_POLL_INTERVAL).await;
    }
}

fn parse_device_id(stdout: &[u8]) -> Result<String> {
    let value: serde_json::Value =
        serde_json::from_slice(stdout).context("invalid `openclaw node identity --json` output")?;
    let device_id = value
        .get("deviceId")
        .and_then(serde_json::Value::as_str)
        .context("node identity output is missing deviceId")?;
    if device_id.len() != 64
        || !device_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("node identity deviceId must be 64 lowercase hexadecimal characters");
    }
    Ok(device_id.to_string())
}

async fn terminate_child(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id().and_then(|pid| i32::try_from(pid).ok()) {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), nix::sys::signal::SIGTERM);
    }
    #[cfg(not(unix))]
    let _ = child.start_kill();

    if tokio::time::timeout(TERMINATE_GRACE, child.wait())
        .await
        .is_err()
    {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        is_openclaw_agent_command, parse_device_id, parse_gateway_port_env, OpenClawNodeCompanion,
    };
    use std::ffi::{OsStr, OsString};
    use std::path::Path;
    use std::time::Duration;

    #[test]
    fn companion_activation_matches_openclaw_paths_and_shims_only() {
        assert!(is_openclaw_agent_command("openclaw"));
        assert!(is_openclaw_agent_command("/usr/local/bin/openclaw"));
        assert!(is_openclaw_agent_command(
            r"C:\Users\test\AppData\Roaming\npm\openclaw.cmd"
        ));
        assert!(is_openclaw_agent_command("OPENCLAW.EXE"));

        assert!(!is_openclaw_agent_command("codex-acp"));
        assert!(!is_openclaw_agent_command("/usr/local/bin/goose"));
        assert!(!is_openclaw_agent_command("openclaw-helper"));
    }

    #[test]
    fn identity_json_requires_the_exact_openclaw_device_id_shape() {
        let id = "a".repeat(64);
        assert_eq!(
            parse_device_id(format!(r#"{{"deviceId":"{id}","publicKey":"ignored"}}"#).as_bytes())
                .unwrap(),
            id
        );

        let invalid = [
            br#"{}"#.to_vec(),
            br#"{"deviceId":"abc"}"#.to_vec(),
            format!(r#"{{"deviceId":"{}"}}"#, "A".repeat(64)).into_bytes(),
            format!(r#"{{"deviceId":"{}"}}"#, "g".repeat(64)).into_bytes(),
        ];
        for value in invalid {
            assert!(parse_device_id(&value).is_err());
        }
    }

    #[test]
    fn gateway_port_env_matches_openclaw_numeric_and_compose_forms() {
        for (raw, expected) in [
            ("19001", Some(19001)),
            ("127.0.0.1:18789", Some(18789)),
            ("[::1]:28789", Some(28789)),
            ("0", None),
            ("65536", None),
            ("127.0.0.1:not-a-port", None),
            ("::1", None),
        ] {
            assert_eq!(parse_gateway_port_env(OsStr::new(raw)), expected, "{raw}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn companion_uses_private_state_shared_config_local_buzz_env_and_restarts() {
        use std::os::unix::fs::PermissionsExt as _;

        let root =
            std::env::temp_dir().join(format!("buzz-openclaw-node-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let command = root.join("openclaw");
        let config_path = root.join("gateway-openclaw.json");
        let state_dir = root.join("node-state");
        let marker = root.join("node-env.txt");
        let runs = root.join("runs.txt");
        let stopped = root.join("stopped.txt");
        let device_id = "b".repeat(64);
        let script = format!(
            r#"#!/bin/sh
case "$1 $2" in
  "config file")
    printf '%s\n' {config}
    ;;
  "config get")
    printf '%s\n' '{{"mode":"remote","remote":{{"url":"wss://gateway.example:9443/ws"}}}}'
    ;;
  "node identity")
    printf '%s\n' '{{"deviceId":"{device_id}","publicKey":"ignored"}}'
    ;;
  "node run")
    count=0
    if [ -f {runs} ]; then count=$(wc -l < {runs}); fi
    printf 'run\n' >> {runs}
    {{
      printf 'state=%s\n' "$OPENCLAW_STATE_DIR"
      printf 'config=%s\n' "$OPENCLAW_CONFIG_PATH"
      printf 'display=%s\n' "$4"
      printf 'args=%s\n' "$*"
      if [ -n "$BUZZ_PRIVATE_KEY" ]; then printf 'private_key=set\n'; else printf 'private_key=missing\n'; fi
      if [ -n "$BUZZ_RELAY_URL" ]; then printf 'relay_url=set\n'; else printf 'relay_url=missing\n'; fi
    }} > {marker}
    if [ "$count" -eq 0 ]; then sleep 1; exit 17; fi
    trap 'printf stopped > {stopped}; exit 0' TERM INT
    while :; do sleep 1; done
    ;;
  *) exit 2 ;;
esac
"#,
            config = shell_quote(&config_path),
            runs = shell_quote(&runs),
            marker = shell_quote(&marker),
            stopped = shell_quote(&stopped),
        );
        std::fs::write(&command, script).unwrap();
        let mut permissions = std::fs::metadata(&command).unwrap().permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&command, permissions).unwrap();

        let companion = OpenClawNodeCompanion::start(
            command.to_string_lossy().into_owned(),
            state_dir.clone(),
            "Buzz Agent Alpha".to_string(),
            vec![
                (
                    OsString::from("BUZZ_PRIVATE_KEY"),
                    OsString::from("never-print-this"),
                ),
                (
                    OsString::from("BUZZ_RELAY_URL"),
                    OsString::from("wss://relay.invalid"),
                ),
            ],
        )
        .await
        .unwrap();
        assert_eq!(companion.device_id(), device_id);
        assert_eq!(
            std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        wait_until(Duration::from_secs(5), || line_count(&runs) >= 2).await;
        let observed = std::fs::read_to_string(&marker).unwrap();
        assert!(observed.contains(&format!("config={}", config_path.display())));
        assert!(observed.contains("display=Buzz Agent Alpha"));
        assert!(observed.contains(&format!("--state-dir {}", state_dir.display())));
        assert!(observed.contains("--host gateway.example --port 9443 --tls --context-path /ws"));
        assert!(observed.contains("private_key=set"));
        assert!(observed.contains("relay_url=set"));
        assert!(!observed.contains("never-print-this"));

        companion.shutdown().await;
        wait_until(Duration::from_secs(5), || stopped.exists()).await;
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    fn shell_quote(path: &Path) -> String {
        format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
    }

    #[cfg(unix)]
    fn line_count(path: &Path) -> usize {
        std::fs::read_to_string(path)
            .map(|value| value.lines().count())
            .unwrap_or(0)
    }

    #[cfg(unix)]
    async fn wait_until(timeout: Duration, predicate: impl Fn() -> bool) {
        let deadline = tokio::time::Instant::now() + timeout;
        while !predicate() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "condition timed out"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
