//! A validator named in the genesis registers its own machine identity once it
//! runs, and the ballot of its machine root then counts: the node and the
//! client are started as an operator starts them, on this machine's hardware
//! key.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn node_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tenzro-node"))
}

/// The client built beside the node (`cargo build -p tenzro-cli`).
fn client_binary() -> PathBuf {
    node_binary().with_file_name(if cfg!(windows) {
        "tenzro.exe"
    } else {
        "tenzro"
    })
}

/// A port nothing listens on now.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The node's log so far, for a failure message.
fn log_tail(log: &Path) -> String {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let from = text.len().saturating_sub(6000);
    text.get(from..).unwrap_or(&text).to_string()
}

/// Stops the node when the test ends, passing or not.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[derive(serde::Deserialize)]
struct Entries {
    validators: Vec<tenzro_node::config::GenesisValidator>,
}

/// This machine's own `[[validators]]` entry, as `tenzro-node validator-entry` prints it.
fn own_entry(home: &Path, data: &Path) -> tenzro_node::config::GenesisValidator {
    let out = Command::new(node_binary())
        .arg("validator-entry")
        .arg("--data-dir")
        .arg(data)
        .args(["--stake", "50000"])
        .env("TENZRO_HOME", home)
        .output()
        .expect("validator-entry runs");
    assert!(
        out.status.success(),
        "validator-entry failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("the entry is text");
    let mut entries: Entries = toml::from_str(&text).expect("the entry is a genesis table");
    assert_eq!(entries.validators.len(), 1);
    entries.validators.remove(0)
}

/// A genesis on chain 1337 whose only validator is this machine, with its
/// account funded for fees.
fn genesis_file(dir: &Path, validator: tenzro_node::config::GenesisValidator) -> PathBuf {
    let account = tenzro_node::config::GenesisAccount {
        address: validator.address.clone(),
        balance: 1_000_000,
    };
    let genesis = tenzro_node::config::GenesisConfig {
        protocol: None,
        consensus: Default::default(),
        validator_registry: Default::default(),
        version: tenzro_node::config::GENESIS_SCHEMA_VERSION,
        chain_id: 1337,
        timestamp: 0,
        validators: vec![validator],
        accounts: vec![account],
        weak_subjectivity: None,
        time: tenzro_consensus::TimeRules::default(),
        network_params: Default::default(),
        economy: Default::default(),
        role_stakes: Vec::new(),
    };
    let path = dir.join("genesis.toml");
    std::fs::write(&path, toml::to_string(&genesis).expect("genesis as TOML")).unwrap();
    path
}

async fn call(http: &reqwest::Client, url: &str, method: &str) -> Option<serde_json::Value> {
    let answer: serde_json::Value = http
        .post(url)
        .json(&serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": []}))
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    answer.get("result").cloned()
}

/// Runs the client against the node, as the node's own account; its output.
fn client(home: &Path, url: &str, args: &[&str]) -> String {
    let out = Command::new(client_binary())
        .args(args)
        .args(["--node-account", "--rpc", url])
        .env("TENZRO_HOME", home)
        .stdin(Stdio::null())
        .output()
        .expect("the client runs: build it with `cargo build -p tenzro-cli`");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success(),
        "`tenzro {}` failed:\n{text}",
        args.join(" ")
    );
    text
}

/// Runs the client with `args` as given; whether it succeeded, and its output.
fn run(home: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(client_binary())
        .args(args)
        .env("TENZRO_HOME", home)
        .stdin(Stdio::null())
        .output()
        .expect("the client runs: build it with `cargo build -p tenzro-cli`");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

/// The proposals the node lists, as the client prints them.
fn proposals(home: &Path, url: &str) -> String {
    let out = Command::new(client_binary())
        .args(["governance", "list", "--rpc", url])
        .env("TENZRO_HOME", home)
        .output()
        .expect("the client runs");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The value of the line `name   value` in the client's output.
fn field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix(name))
        .map(str::trim)
        .next()
}

/// A one-validator chain: the node, started as a process, with its machine
/// identity registered.
struct Chain {
    dir: tempfile::TempDir,
    _node: Running,
    url: String,
    log: PathBuf,
    /// The validator's account.
    address: String,
}

/// Starts the chain and waits until the node has registered its machine
/// identity by itself, which it does once the chain finalizes.
async fn chain() -> Chain {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let validator = own_entry(dir.path(), &data);
    let address = validator.address.clone();
    let genesis = genesis_file(dir.path(), validator);
    let config = dir.path().join("node.toml");
    std::fs::write(&config, "[iroh]\nbind_addr = \"127.0.0.1:0\"\n").unwrap();
    let log = dir.path().join("node.log");
    let rpc = format!("127.0.0.1:{}", free_port());
    let node = Command::new(node_binary())
        .arg("--config")
        .arg(&config)
        .arg("--genesis")
        .arg(&genesis)
        .arg("--data-dir")
        .arg(&data)
        .args(["--roles", "validator"])
        .args(["--rpc-addr", &rpc])
        .args(["--web-addr", &format!("127.0.0.1:{}", free_port())])
        .args(["--mcp-addr", &format!("127.0.0.1:{}", free_port())])
        .args(["--a2a-addr", &format!("127.0.0.1:{}", free_port())])
        .env("TENZRO_HOME", dir.path())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    let mut node = Running(node);
    let url = format!("http://{rpc}");
    let http = reqwest::Client::new();
    let started = Instant::now();
    loop {
        if let Some(status) = node.0.try_wait().unwrap() {
            panic!("the node exited ({status}):\n{}", log_tail(&log));
        }
        let set = call(&http, &url, "tenzro_listActiveValidators").await;
        let registered = set.as_ref().is_some_and(|s| {
            s["count"] == 1
                && s["operators"]["machines"] == 1
                && s["operators"]["without_identity"] == 0
        });
        if registered {
            break;
        }
        if started.elapsed() > Duration::from_secs(420) {
            panic!(
                "the validator had no registered identity after 420 s ({set:?}):\n{}",
                log_tail(&log)
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Chain {
        dir,
        _node: node,
        url,
        log,
        address,
    }
}

#[tokio::test]
#[cfg_attr(
    not(windows),
    ignore = "starts a node: needs this machine's hardware key (TPM 2.0); run under a TPM emulator with --ignored"
)]
async fn a_genesis_validator_registers_its_identity_and_its_machine_root_votes() {
    let Chain {
        dir,
        _node,
        url,
        log,
        address,
    } = chain().await;

    // Its machine root's ballot is accepted and carries the validator's bond.
    client(
        dir.path(),
        &url,
        &[
            "governance",
            "propose-param",
            "--key",
            "agent.remote_grant_budget_divisor",
            "--value",
            "4",
            "--memo",
            "a ballot to cast",
        ],
    );
    let started = Instant::now();
    let id = loop {
        let listed = proposals(dir.path(), &url);
        if let Some(id) = field(&listed, "Id") {
            break id.to_string();
        }
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "the proposal was not opened within 120 s:\n{listed}\n{}",
            log_tail(&log)
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    };
    client(
        dir.path(),
        &url,
        &[
            "governance",
            "vote",
            &id,
            "--validator",
            &address,
            "--machine-root",
            "--yes",
        ],
    );
    let started = Instant::now();
    loop {
        let listed = proposals(dir.path(), &url);
        let tally = field(&listed, "Tally").unwrap_or_default().to_string();
        if tally.starts_with("yes ") && !tally.starts_with("yes 0 ") {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "the machine root's ballot was not counted within 120 s (tally `{tally}`):\n{}",
            log_tail(&log)
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// A client account in a key namespace of its own, new to the chain: it is
/// funded, registers its identity with its first transaction, bonds the
/// catalog role and publishes a catalog entry, which the node then serves.
/// The registration is what enrols the account's SLH-DSA key, so it goes out
/// under the ML-DSA-65 signature alone, and what the account sends after it
/// carries both legs.
#[tokio::test]
#[cfg_attr(
    not(windows),
    ignore = "starts a node: needs this machine's hardware key (TPM 2.0); run under a TPM emulator with --ignored"
)]
async fn a_new_client_account_registers_bonds_and_publishes_to_the_catalog() {
    const NAMESPACE: &str = "publisher";
    let chain = chain().await;
    let (home, url) = (chain.dir.path(), chain.url.as_str());

    let (ok, shown) = run(
        home,
        &["wallet", "create-local", "--key-namespace", NAMESPACE],
    );
    assert!(ok, "`tenzro wallet create-local` failed:\n{shown}");
    let account = field(&shown, "Account")
        .unwrap_or_else(|| panic!("no account in:\n{shown}"))
        .to_string();
    assert_ne!(
        account.trim_start_matches("0x"),
        chain.address.trim_start_matches("0x")
    );

    // Fees and the catalog bond, from the validator's node account.
    client(
        home,
        url,
        &[
            "wallet",
            "send",
            &account,
            "1100",
            "--confirm-address",
            &account,
            "--confirm-amount",
            "1100",
        ],
    );

    // Each step is sent until the chain takes it: the one before it has to
    // be in a block first.
    let until_taken = |what: &str, args: &[&str]| {
        let started = Instant::now();
        loop {
            let (ok, text) = run(home, args);
            if ok {
                return text;
            }
            assert!(
                started.elapsed() < Duration::from_secs(180),
                "{what} was not taken within 180 s:\n{text}\n{}",
                log_tail(&chain.log)
            );
            std::thread::sleep(Duration::from_secs(5));
        }
    };
    let registered = until_taken(
        "the account's identity registration",
        &[
            "identity",
            "register-account",
            "--key-namespace",
            NAMESPACE,
            "--rpc",
            url,
        ],
    );
    assert!(
        registered.contains("account identity registered")
            || registered.contains("already registered"),
        "{registered}"
    );
    until_taken(
        "the catalog bond",
        &[
            "stake",
            "bond",
            "--role",
            "catalog",
            "--amount",
            "1000",
            "--key-namespace",
            NAMESPACE,
            "--rpc",
            url,
        ],
    );

    let entries: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../tenzro-catalog/seed/embed.json")).unwrap();
    let entry = entries.first().expect("a seed entry");
    let file = home.join("entry.json");
    std::fs::write(&file, serde_json::to_vec(entry).unwrap()).unwrap();
    let label = format!("client/{NAMESPACE}");
    let published = until_taken(
        "the catalog entry",
        &[
            "catalog",
            "publish",
            file.to_str().unwrap(),
            "--key-label",
            &label,
            "--rpc",
            url,
        ],
    );

    // The node serves the entry under its publisher.
    let started = Instant::now();
    loop {
        let (_, listed) = run(home, &["catalog", "list", "--rpc", url]);
        let served = entry["model"]["spec"]["id"]
            .as_str()
            .is_some_and(|id| listed.contains(id));
        if served {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(180),
            "the published entry was not served within 180 s:\n{published}\n{listed}\n{}",
            log_tail(&chain.log)
        );
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
