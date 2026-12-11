use std::collections::HashMap;
use std::fs;
use std::io::{self, IsTerminal};
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read;
#[cfg(unix)]
use std::os::fd::FromRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use xcoin_wallet_core::{
    AccountIndex, AuthFileStore, CardAuthRecord, CardKeyStore, CardTransport, CoreError,
    ExplorerRpc, FeeRate, Network, NodeRpc, PcscTransport, PrevOut, RpcBackend, Satoshis, Seed,
    Utxo, Wallet, WalletFormat, address_to_script_pubkey, build_unsigned_transaction, derive_address,
    classify_maturity, decode_mmm4, decode_mmm5_cards, detect_wallet_format, encode_mmm1,
    encode_mmm5, factory_reset_card, family_of, make_card_permanent, mmm5_parts, plan_payment,
    plan_payment_fixed, provision_card, random_card_factor, read_card_factor, read_seed,
    transaction_txid, write_wallet_atomic, xid_to_satoshis,
};

const DEFAULT_MAX_FEE: &str = "0.10000000";

/// Backend used when the user names none: the public explorer, so that a bare
/// `xcoin-wallet-cli balance` works with no node and no configuration.
const DEFAULT_EXPLORER: &str = "https://superknet.com";

#[derive(Clone, Copy, Debug, ValueEnum)]
enum NetworkArg {
    Mainnet,
    Testnet,
}

#[derive(Parser, Debug)]
#[command(
    name = "xcoin-wallet-cli",
    version,
    about = "Post-quantum xCoin self-custodial wallet",
    long_about = "Post-quantum xCoin self-custodial wallet CLI. Wallet keys and signing stay on your machine.",
    disable_help_subcommand = true
)]
struct Cli {
    #[arg(long, global = true, value_name = "PATH", help = "Wallet file")]
    file: Option<PathBuf>,

    #[arg(long, global = true, value_name = "PATH", help = "Node nex.conf file")]
    config: Option<PathBuf>,

    #[arg(long, global = true, value_name = "HOST", help = "Node RPC host")]
    rpc_host: Option<String>,

    #[arg(long, global = true, value_name = "PORT", help = "Node RPC port")]
    rpc_port: Option<u16>,

    #[arg(long, global = true, value_name = "USER", help = "Node RPC user")]
    rpc_user: Option<String>,

    #[arg(
        long,
        global = true,
        value_name = "PASSWORD",
        help = "Node RPC password"
    )]
    rpc_password: Option<String>,

    #[arg(
        long,
        global = true,
        value_name = "URL",
        help = "Explorer base URL (default: https://superknet.com when no local node is configured)"
    )]
    explorer: Option<String>,

    #[arg(
        long,
        global = true,
        value_name = "HRP",
        help = "Address HRP: xpa or txa"
    )]
    hrp: Option<String>,

    #[arg(long, global = true, value_enum, help = "Select mainnet or testnet")]
    network: Option<NetworkArg>,

    #[arg(long, global = true, help = "Use testnet A")]
    testnet: bool,

    #[arg(long, global = true, help = "Use mainnet")]
    mainnet: bool,

    #[arg(
        long,
        global = true,
        help = "Read wallet passphrase from a file descriptor"
    )]
    passphrase_fd: Option<i32>,

    #[arg(
        long,
        global = true,
        help = "Read the NEW wallet passphrase from a file descriptor (encrypt)"
    )]
    new_passphrase_fd: Option<i32>,

    #[arg(long, global = true, help = "Machine-readable JSON output")]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    #[command(
        alias = "new",
        about = "Generate a new seed: prints the seed and address"
    )]
    Create(CreateArgs),

    #[command(alias = "import", about = "Restore a wallet from a seed")]
    Restore(RestoreArgs),

    #[command(alias = "receive", alias = "show", about = "Show a receiving address")]
    Address(AddressArgs),

    #[command(about = "List derived addresses")]
    Addresses(AddressesArgs),

    #[command(alias = "status", about = "Show wallet balance")]
    Balance(BalanceArgs),

    #[command(about = "List wallet UTXOs")]
    Utxos(BalanceArgs),

    #[command(about = "Send XID")]
    Send(SendArgs),

    #[command(about = "Show node and chain status")]
    Info,

    #[command(about = "Copy an encrypted wallet file to a backup destination")]
    Backup(DestinationArgs),

    #[command(about = "Encrypt or re-key a wallet file")]
    Encrypt,

    #[command(about = "List wallet files")]
    Wallets,

    #[command(about = "Do not reveal the seed; verify that a wallet exists")]
    Seed,

    #[command(about = "Move a plaintext or wallet backup aside")]
    Reset(ResetArgs),

    #[command(about = "Manage hardware card wallets")]
    Card(CardArgs),

    #[command(name = "card-detect", about = "Detect a PC/SC reader and card")]
    CardDetect(CardTimeoutArgs),

    #[command(name = "card-init", about = "Initialize a card-bound wallet")]
    CardInit(CardInitArgs),

    #[command(
        name = "card-unlock",
        about = "Unlock a card wallet and verify the seed"
    )]
    CardUnlock(CardUnlockArgs),

    #[command(name = "card-info", about = "Read card UID and family")]
    CardInfo(CardTimeoutArgs),

    #[command(name = "card-status", about = "Show card wallet status")]
    CardStatus,

    #[command(name = "card-reset", about = "Factory-reset a resettable card")]
    CardReset(CardResetArgs),

    #[command(name = "card-list", about = "List provisioned cards")]
    CardList,

    #[command(name = "card-backup", about = "Provision a duplicate backup card")]
    CardBackup(CardBackupArgs),

    #[command(name = "card-test", about = "Read-only card authentication test")]
    CardInfoAlias(CardTimeoutArgs),
}

#[derive(Args, Debug)]
struct CreateArgs {
    #[arg(long, help = "Deprecated; create no longer writes a wallet file, so it must print the seed")]
    no_reveal: bool,

    #[arg(long, help = "Deprecated; create is always offline and accepted for compatibility")]
    offline: bool,
}

#[derive(Args, Debug)]
struct RestoreArgs {
    #[arg(value_name = "SEED")]
    seed: Option<String>,

    #[arg(long, value_name = "PATH", help = "Read seed from a file")]
    from_file: Option<PathBuf>,

    #[arg(long, help = "Read seed from an interactive hidden prompt")]
    prompt: bool,
}

#[derive(Args, Debug)]
struct AddressArgs {
    #[arg(
        long,
        default_value = "0",
        value_name = "INDEX",
        allow_hyphen_values = true
    )]
    index: String,

    #[arg(long, help = "Show the forum identity instead")]
    identity: bool,

    #[arg(long, help = "Show the carried single-leaf address")]
    carried: bool,
}

#[derive(Args, Debug)]
struct AddressesArgs {
    #[arg(long, default_value = "0", value_name = "INDEX")]
    start: u32,

    #[arg(long, default_value = "5", value_name = "COUNT")]
    count: u32,

    #[arg(long, help = "Include forum identities")]
    identity: bool,

    #[arg(long, help = "Include carried addresses")]
    carried: bool,
}

#[derive(Args, Debug)]
struct BalanceArgs {
    #[arg(
        long,
        default_value = "0",
        value_name = "INDEX",
        allow_hyphen_values = true
    )]
    index: String,
}

#[derive(Args, Debug)]
struct SendArgs {
    #[arg(value_name = "ADDRESS")]
    destination: Option<String>,

    #[arg(value_name = "AMOUNT")]
    amount: Option<String>,

    #[arg(long, value_name = "ADDRESS", help = "Destination address")]
    to: Option<String>,

    #[arg(long = "amount", value_name = "XID", help = "Amount in XID")]
    amount_option: Option<String>,

    #[arg(long, help = "Absolute fee in XID")]
    fee: Option<String>,

    #[arg(long, help = "Fee rate in XID per kvB")]
    feerate: Option<String>,

    #[arg(long, default_value = DEFAULT_MAX_FEE, help = "Maximum total fee in XID")]
    max_fee: String,

    #[arg(long, help = "Split a large payment across transactions")]
    split: bool,

    #[arg(
        long,
        default_value = "0",
        value_name = "INDEX",
        allow_hyphen_values = true
    )]
    index: String,

    #[arg(long, help = "Do not prompt")]
    yes: bool,

    #[arg(
        long,
        value_name = "ADDRESS",
        help = "Programmatic confirmation: must equal the destination address"
    )]
    confirm: Option<String>,

    #[arg(long, help = "Sign and preview without broadcasting")]
    dry_run: bool,
}

#[derive(Args, Debug)]
struct DestinationArgs {
    destination: PathBuf,
}

#[derive(Args, Debug)]
struct ResetArgs {
    #[arg(long, required = true, value_name = "PATH")]
    backup: PathBuf,

    #[arg(long, help = "Confirm moving the wallet seed")]
    yes: bool,
}

#[derive(Args, Debug)]
struct CardArgs {
    #[command(subcommand)]
    command: CardCommand,
}

#[derive(Subcommand, Debug)]
enum CardCommand {
    Detect(CardTimeoutArgs),
    Init(CardInitArgs),
    Unlock(CardUnlockArgs),
    Info(CardTimeoutArgs),
    Status,
    Reset(CardResetArgs),
    List,
    Backup(CardBackupArgs),
    Test(CardTimeoutArgs),
}

#[derive(Args, Debug, Clone)]
struct CardTimeoutArgs {
    #[arg(long, default_value = "60", value_name = "SECONDS")]
    timeout: u64,
}

#[derive(Args, Debug)]
struct CardInitArgs {
    #[arg(long, help = "Keep the card factory-resettable")]
    resettable: bool,

    #[arg(long, help = "Skip network address lookup")]
    offline: bool,

    #[arg(long, help = "Card label")]
    label: Option<String>,
}

#[derive(Args, Debug)]
struct CardUnlockArgs {
    #[arg(long, default_value = "60", value_name = "SECONDS")]
    timeout: u64,
}

#[derive(Args, Debug)]
struct CardResetArgs {
    #[arg(long, help = "Confirm the irreversible card erase")]
    yes: bool,

    #[arg(long, default_value = "60", value_name = "SECONDS")]
    timeout: u64,
}

#[derive(Args, Debug)]
struct CardBackupArgs {
    #[arg(long, help = "Keep the backup card resettable")]
    resettable: bool,

    #[arg(long, help = "Card label")]
    label: Option<String>,

    #[arg(long, default_value = "60", value_name = "SECONDS")]
    timeout: u64,
}

enum Backend {
    Node(NodeRpc),
    Explorer(ExplorerRpc),
}

impl Backend {
    fn call(&self, method: &str, params: &[Value], timeout: Duration) -> Result<Value, CoreError> {
        match self {
            Backend::Node(rpc) => rpc.call(method, params, timeout),
            Backend::Explorer(rpc) => rpc.call(method, params, timeout),
        }
    }
}

fn default_wallet() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let dir = home.join(".xcoin");
    let preferred = dir.join("wallet.mmm");
    if preferred.exists() {
        return preferred;
    }
    if let Ok(entries) = fs::read_dir(&dir) {
        let mut wallets: Vec<_> = entries
            .flatten()
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "mmm"))
            .map(|entry| entry.path())
            .collect();
        wallets.sort();
        if let Some(path) = wallets.first() {
            return path.clone();
        }
    }
    let legacy = dir.join("wallet.seed");
    if legacy.exists() { legacy } else { preferred }
}

fn default_config() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".xcoin")
        .join("nex.conf")
}

fn wallet_path(cli: &Cli) -> PathBuf {
    cli.file.clone().unwrap_or_else(default_wallet)
}

fn config_path(cli: &Cli) -> PathBuf {
    cli.config.clone().unwrap_or_else(default_config)
}

fn auth_directory() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".xcoin")
}

fn resolve_network(cli: &Cli) -> Result<Network, String> {
    let explicit = if cli.mainnet && cli.testnet {
        return Err("--mainnet and --testnet cannot be used together".to_string());
    } else if cli.mainnet {
        Some(Network::Mainnet)
    } else if cli.testnet {
        Some(Network::TestnetA)
    } else {
        match cli.network {
            Some(NetworkArg::Mainnet) => Some(Network::Mainnet),
            Some(NetworkArg::Testnet) => Some(Network::TestnetA),
            None => None,
        }
    };
    if explicit.is_some() {
        return Ok(explicit.unwrap());
    }
    if let Some(hrp) = cli.hrp.as_deref() {
        return match hrp {
            "xpa" => Ok(Network::Mainnet),
            "txa" => Ok(Network::TestnetA),
            _ => Err("--hrp must be xpa (mainnet) or txa (testnet A)".to_string()),
        };
    }
    if let Some(hrp) = std::env::var("XCOIN_HRP").ok().as_deref() {
        return match hrp {
            "xpa" => Ok(Network::Mainnet),
            "txa" => Ok(Network::TestnetA),
            _ => Err("XCOIN_HRP must be xpa or txa".to_string()),
        };
    }
    Ok(Network::Mainnet)
}

#[cfg(unix)]
fn read_passphrase_fd(fd: i32) -> Result<String, String> {
    let mut file = unsafe { std::mem::ManuallyDrop::new(File::from_raw_fd(fd)) };
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|error| format!("cannot read passphrase file descriptor {fd}: {error}"))?;
    Ok(text.trim_end_matches(&['\r', '\n'][..]).to_string())
}

#[cfg(not(unix))]
fn read_passphrase_fd(fd: i32) -> Result<String, String> {
    Err(format!(
        "--passphrase-fd is not supported on this platform (descriptor {fd})"
    ))
}

fn read_passphrase(cli: &Cli, prompt: &str) -> Result<String, String> {
    if let Some(fd) = cli.passphrase_fd {
        return read_passphrase_fd(fd);
    }
    if io::stdin().is_terminal() {
        rpassword::prompt_password(prompt)
            .map_err(|error| format!("cannot read passphrase: {error}"))
    } else {
        Ok(String::new())
    }
}

fn new_passphrase(cli: &Cli) -> Result<String, String> {
    if cli.passphrase_fd.is_some() {
        return read_passphrase(cli, "Wallet passphrase: ");
    }
    if !io::stdin().is_terminal() {
        return Ok(String::new());
    }
    let first = rpassword::prompt_password("New wallet passphrase (enter for no passphrase): ")
        .map_err(|error| format!("cannot read passphrase: {error}"))?;
    if first.is_empty() {
        return Ok(first);
    }
    let second = rpassword::prompt_password("Repeat wallet passphrase: ")
        .map_err(|error| format!("cannot read passphrase: {error}"))?;
    if first != second {
        return Err("passphrases do not match".to_string());
    }
    Ok(first)
}

/// The NEW passphrase for `encrypt`. Unlike `new_passphrase`, a silent empty
/// passphrase is never chosen by default here: encrypting is a deliberate act,
/// so a non-interactive run must name a source (--new-passphrase-fd) or run on
/// a terminal. `--passphrase-fd` alone cannot serve both roles (the current
/// passphrase and the new one may differ), so a dedicated fd is required.
fn new_encrypt_passphrase(cli: &Cli) -> Result<String, String> {
    if let Some(fd) = cli.new_passphrase_fd {
        return read_passphrase_fd(fd);
    }
    if !io::stdin().is_terminal() {
        return Err(
            "encrypt needs the new wallet passphrase explicitly: pass --new-passphrase-fd N \
             (a file descriptor holding it) or run on an interactive terminal"
                .to_string(),
        );
    }
    let first = rpassword::prompt_password("New wallet passphrase (enter for no passphrase): ")
        .map_err(|error| format!("cannot read passphrase: {error}"))?;
    if first.is_empty() {
        return Ok(first);
    }
    let second = rpassword::prompt_password("Repeat wallet passphrase: ")
        .map_err(|error| format!("cannot read passphrase: {error}"))?;
    if first != second {
        return Err("passphrases do not match".to_string());
    }
    Ok(first)
}

fn parse_index(text: &str) -> Result<AccountIndex, String> {
    AccountIndex::parse(text).map_err(|error| error.to_string())
}

fn print_json(value: &Value) -> Result<(), String> {
    serde_json::to_writer_pretty(io::stdout(), value)
        .map_err(|error| format!("cannot write JSON: {error}"))?;
    println!();
    Ok(())
}

fn open_plain_or_mmm1(cli: &Cli, path: &Path, network: Network) -> Result<Wallet, String> {
    let format = detect_wallet_format(path).map_err(|error| error.to_string())?;
    match format {
        WalletFormat::Mmm1 => {
            let passphrase = read_passphrase(cli, "Wallet passphrase: ")?;
            Wallet::open(path, &passphrase, network).map_err(|error| error.to_string())
        }
        WalletFormat::PlainSeed => {
            Wallet::open(path, "", network).map_err(|error| error.to_string())
        }
        _ => Err(format!(
            "{} is a card-bound wallet; use `card unlock`",
            path.display()
        )),
    }
}

struct Mmm5CardStore {
    path: PathBuf,
    passphrase: String,
}

impl Mmm5CardStore {
    fn new(path: PathBuf, passphrase: String) -> Self {
        Mmm5CardStore { path, passphrase }
    }

    fn load_records(&self) -> Result<Vec<CardAuthRecord>, CoreError> {
        let blob = fs::read(&self.path)?;
        let values = decode_mmm5_cards(&blob, &self.passphrase)?;
        values
            .into_iter()
            .map(|value| serde_json::from_value(value).map_err(CoreError::Json))
            .collect()
    }

    fn rewrite(&mut self, records: &[CardAuthRecord]) -> Result<(), CoreError> {
        let blob = fs::read(&self.path)?;
        let (family, _a, b) = mmm5_parts(&blob)?;
        let values = records
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()?;
        let cards = serde_json::to_vec(&values)?;
        let next = encode_mmm5(&family, &cards, &self.passphrase, None, None, Some(&b))?;
        write_wallet_atomic(&self.path, &next)
    }
}

impl CardKeyStore for Mmm5CardStore {
    fn exists(&self, uid: &str) -> bool {
        self.load_records()
            .map(|records| records.iter().any(|record| record.uid == uid))
            .unwrap_or(false)
    }

    fn load(&self, uid: &str) -> Result<CardAuthRecord, CoreError> {
        self.load_records()?
            .into_iter()
            .find(|record| record.uid == uid)
            .ok_or_else(|| CoreError::Card(format!("card {uid} is not in this wallet")))
    }

    fn save(&mut self, record: &CardAuthRecord) -> Result<(), CoreError> {
        let mut records = self.load_records()?;
        if records.iter().any(|existing| existing.uid == record.uid) {
            return Err(CoreError::Card(format!(
                "card {} is already provisioned",
                record.uid
            )));
        }
        records.push(record.clone());
        self.rewrite(&records)
    }

    fn update(
        &mut self,
        uid: &str,
        updates: &HashMap<String, Option<String>>,
    ) -> Result<CardAuthRecord, CoreError> {
        let mut records = self.load_records()?;
        let record = records
            .iter_mut()
            .find(|record| record.uid == uid)
            .ok_or_else(|| CoreError::Card(format!("card {uid} is not in this wallet")))?;
        if let Some(value) = updates.get("permanent") {
            record.permanent = value.as_deref() == Some("true");
        }
        if let Some(value) = updates.get("state") {
            record.state = value.clone().unwrap_or_default();
        }
        if let Some(value) = updates.get("master_key") {
            record.master_key = value.clone().map(zeroize::Zeroizing::new);
        }
        if let Some(value) = updates.get("write_key") {
            record.write_key = value.clone().map(zeroize::Zeroizing::new);
        }
        let updated = record.clone();
        self.rewrite(&records)?;
        Ok(updated)
    }
}

fn open_wallet(cli: &Cli, path: &Path, network: Network) -> Result<Wallet, String> {
    let format = detect_wallet_format(path).map_err(|error| error.to_string())?;
    match format {
        WalletFormat::PlainSeed => {
            Wallet::open(path, "", network).map_err(|error| error.to_string())
        }
        WalletFormat::Mmm1 => open_plain_or_mmm1(cli, path, network),
        WalletFormat::Mmm2 => {
            let passphrase = read_passphrase(cli, "Card wallet passphrase: ")?;
            let mut store = AuthFileStore::new(auth_directory());
            let transport = Box::new(PcscTransport::new().map_err(|error| error.to_string())?);
            let (factor, _record) =
                read_card_factor(transport, &mut store).map_err(|error| error.to_string())?;
            Wallet::open_mmm2(path, factor.as_bytes(), &passphrase, network)
                .map_err(|error| error.to_string())
        }
        WalletFormat::Mmm5Card => {
            let passphrase = read_passphrase(cli, "Card wallet passphrase: ")?;
            let mut store = Mmm5CardStore::new(path.to_path_buf(), passphrase.clone());
            let transport = Box::new(PcscTransport::new().map_err(|error| error.to_string())?);
            let (factor, _record) =
                read_card_factor(transport, &mut store).map_err(|error| error.to_string())?;
            Wallet::open_mmm5(path, factor.as_bytes(), &passphrase, network)
                .map_err(|error| error.to_string())
        }
        WalletFormat::Mmm4 => {
            let passphrase = read_passphrase(cli, "Wallet passphrase: ")?;
            Wallet::open_mmm4(path, &passphrase, network).map_err(|error| error.to_string())
        }
        WalletFormat::Mmm3 | WalletFormat::Unknown => {
            Err(format!("unsupported wallet format at {}", path.display()))
        }
    }
}

fn open_seed(cli: &Cli, path: &Path, network: Network) -> Result<Seed, String> {
    let format = detect_wallet_format(path).map_err(|error| error.to_string())?;
    match format {
        WalletFormat::PlainSeed => {
            let seed = read_seed(path).map_err(|error| error.to_string())?;
            Ok(Seed::from_hex(seed.to_hex().as_str()).map_err(|error| error.to_string())?)
        }
        WalletFormat::Mmm1 => {
            let passphrase = read_passphrase(cli, "Wallet passphrase: ")?;
            let wallet =
                Wallet::open(path, &passphrase, network).map_err(|error| error.to_string())?;
            Ok(Seed::from_hex(&wallet.seed_hex()).map_err(|error| error.to_string())?)
        }
        WalletFormat::Mmm4 => {
            let passphrase = read_passphrase(cli, "Wallet passphrase: ")?;
            let blob = fs::read(path).map_err(|error| error.to_string())?;
            let seed =
                decode_mmm4(&blob, passphrase.as_bytes()).map_err(|error| error.to_string())?;
            Ok(Seed::from_hex(seed.to_hex().as_str()).map_err(|error| error.to_string())?)
        }
        _ => Err(format!("{} is a card-bound wallet", path.display())),
    }
}

fn build_backend(cli: &Cli, network: Network) -> Result<Backend, String> {
    let explorer = match cli
        .explorer
        .clone()
        .or_else(|| std::env::var("XCOIN_EXPLORER").ok())
    {
        // An explicit --explorer / XCOIN_EXPLORER always wins.
        Some(base) => Some(base),
        // Nothing named: keep the local node only when one is actually configured
        // (a nex.conf on disk, or --config/--rpc-*); otherwise fall back to the
        // public explorer, so `xcoin-wallet-cli balance` behaves exactly like
        // `xcoin-wallet-cli balance --explorer https://superknet.com`.
        None => {
            if cli.config.is_some()
                || cli.rpc_host.is_some()
                || cli.rpc_port.is_some()
                || cli.rpc_user.is_some()
                || std::env::var_os("XCOIN_RPC_PASSWORD").is_some()
                || config_path(cli).exists()
            {
                None
            } else {
                Some(DEFAULT_EXPLORER.to_string())
            }
        }
    };
    if let Some(base) = explorer {
        let hrp = cli.hrp.clone().or_else(|| std::env::var("XCOIN_HRP").ok());
        let hrp = hrp.or_else(|| Some(network.human_readable_part().to_string()));
        let rpc = ExplorerRpc::new(&base, hrp.as_deref()).map_err(|error| error.to_string())?;
        return Ok(Backend::Explorer(rpc));
    }

    let password = cli
        .rpc_password
        .clone()
        .or_else(|| std::env::var("XCOIN_RPC_PASSWORD").ok());
    let rpc = NodeRpc::from_config(
        &config_path(cli),
        cli.rpc_host.as_deref(),
        cli.rpc_port,
        cli.rpc_user.as_deref(),
        password.as_deref(),
    )
    .map_err(|error| error.to_string())?;
    Ok(Backend::Node(rpc))
}

fn parse_json_u32(value: Option<&Value>) -> Option<u32> {
    value.and_then(|value| value.as_u64().map(|value| value as u32))
}

fn parse_utxo_amount(value: &Value) -> Result<Satoshis, String> {
    if let Some(text) = value.as_str() {
        return xid_to_satoshis(text).map_err(|error| error.to_string());
    }
    if let Some(number) = value.as_f64() {
        let satoshis = (number * 100_000_000.0).round();
        if satoshis >= 0.0 && satoshis <= u64::MAX as f64 {
            return Ok(Satoshis(satoshis as u64));
        }
    }
    if let Some(number) = value.as_u64() {
        return Ok(Satoshis(number));
    }
    Err("UTXO amount is not a valid XID value".to_string())
}

/// A UTXO seen in the mempool: either a payment to us that has not confirmed
/// yet, or one of our confirmed UTXOs that a pending transaction is spending.
struct PendingUtxo {
    txid: String,
    vout: u32,
    amount: Satoshis,
    spent: bool,
}

/// Everything a scan learned: confirmed UTXOs, scan height, and (explorer only)
/// the mempool view.
struct ScanOutcome {
    utxos: Vec<Utxo>,
    height: u32,
    pending: Vec<PendingUtxo>,
}

fn scan_wallet(
    cli: &Cli,
    wallet: &Wallet,
    index: &AccountIndex,
    backend: &Backend,
) -> Result<ScanOutcome, String> {
    let derived = wallet
        .derive_address(index)
        .map_err(|error| error.to_string())?;
    let mut utxos = Vec::new();
    let mut height = 0u32;
    let mut pending = Vec::new();

    match backend {
        Backend::Node(rpc) => {
            let descriptors = [
                format!("raw({})", hex::encode(&derived.two_leaf_script_pubkey)),
                format!("raw({})", hex::encode(&derived.carried_script_pubkey)),
            ];
            let result = rpc
                .call(
                    "scantxoutset",
                    &[json!("start"), json!(descriptors)],
                    Duration::from_secs(300),
                )
                .map_err(|error| error.to_string())?;
            height = parse_json_u32(result.get("height")).unwrap_or(0);
            let rows = result
                .get("unspents")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for row in rows {
                let txid = row
                    .get("txid")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let vout = row.get("vout").and_then(Value::as_u64).unwrap_or(0) as u32;
                let amount = parse_utxo_amount(
                    row.get("amount").unwrap_or(&Value::String("0".to_string())),
                )?;
                let spk = row
                    .get("scriptPubKey")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let kind = if spk == hex::encode(&derived.carried_script_pubkey) {
                    "carried"
                } else {
                    "two_leaf"
                };
                let coinbase = row
                    .get("coinbase")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                utxos.push(Utxo {
                    txid,
                    vout,
                    amount,
                    script_pubkey: spk.to_string(),
                    height: parse_json_u32(row.get("height")),
                    confirmations: parse_json_u32(row.get("confirmations")),
                    coinbase,
                    kind: Some(kind.to_string()),
                });
            }
        }
        Backend::Explorer(rpc) => {
            for (address, kind, script) in [
                (
                    derived.two_leaf_address.as_str(),
                    "two_leaf",
                    derived.two_leaf_script_pubkey.as_slice(),
                ),
                (
                    derived.carried_address.as_str(),
                    "carried",
                    derived.carried_script_pubkey.as_slice(),
                ),
            ] {
                let result = rpc
                    .scan_address(address)
                    .map_err(|error| error.to_string())?;
                height = height.max(parse_json_u32(result.get("height")).unwrap_or(0));
                let rows = result
                    .get("unspents")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for row in rows {
                    let txid = row
                        .get("txid")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let vout = row.get("vout").and_then(Value::as_u64).unwrap_or(0) as u32;
                    let amount = parse_utxo_amount(
                        row.get("amount").unwrap_or(&Value::String("0".to_string())),
                    )?;
                    let confirmations = parse_json_u32(row.get("confirmations"));
                    let coinbase = row
                        .get("coinbase")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    utxos.push(Utxo {
                        txid,
                        vout,
                        amount,
                        script_pubkey: hex::encode(script),
                        height: parse_json_u32(row.get("height")),
                        confirmations,
                        coinbase,
                        kind: Some(kind.to_string()),
                    });
                }
                // Mempool view: payments to us that have not confirmed yet, and
                // confirmed UTXOs that a pending transaction is already spending.
                for (key, spent) in [("pending_received", false), ("pending_spent", true)] {
                    if let Some(rows) = result.get(key).and_then(Value::as_array) {
                        for row in rows {
                            pending.push(PendingUtxo {
                                txid: row
                                    .get("txid")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_string(),
                                vout: row.get("vout").and_then(Value::as_u64).unwrap_or(0) as u32,
                                amount: Satoshis(
                                    row.get("amount_sats").and_then(Value::as_u64).unwrap_or(0),
                                ),
                                spent,
                            });
                        }
                    }
                }
            }
        }
    }
    let _ = cli;
    Ok(ScanOutcome {
        utxos,
        height,
        pending,
    })
}

fn feerate_for(backend: &Backend) -> Result<FeeRate, String> {
    match backend.call("estimatesmartfee", &[json!(6)], Duration::from_secs(60)) {
        Ok(result) => {
            if let Some(text) = result.get("feerate").and_then(Value::as_str) {
                if let Ok(satoshis) = xid_to_satoshis(text) {
                    if satoshis.0 > 0 {
                        let sat_per_kvb = satoshis.0;
                        return Ok(FeeRate {
                            satoshis_per_kvb: sat_per_kvb,
                        });
                    }
                }
            }
        }
        Err(_) => {}
    }
    Ok(FeeRate::sat_per_vb(1))
}

const RESET: &str = "\u{1b}[0m";
const RED: &str = "\u{1b}[31m";
const BOLD_RED: &str = "\u{1b}[1;31m";
const BOLD: &str = "\u{1b}[1m";
const DIM: &str = "\u{1b}[2m";
const BOLD_YELLOW: &str = "\u{1b}[1;33m";

/// True when ANSI colour should be emitted: a colour-capable terminal, minus the
/// usual opt-outs. `NO_COLOR` (any non-empty value) and `TERM=dumb` win over everything;
/// otherwise `XCOIN_COLOR=1` forces colour on for pipes and logs.
fn colors_enabled() -> bool {
    if std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty()) {
        return false;
    }
    if std::env::var("TERM").map(|term| term == "dumb").unwrap_or(false) {
        return false;
    }
    if let Ok(force) = std::env::var("XCOIN_COLOR") {
        return !force.is_empty() && force != "0";
    }
    io::stdout().is_terminal()
}

/// Paint `text` in `code` when colour is on, otherwise hand back the plain text.
fn paint(code: &str, text: &str) -> String {
    if colors_enabled() {
        format!("{code}{text}{RESET}")
    } else {
        text.to_string()
    }
}

/// Emphasised text when colour is on.
fn bold(text: &str) -> String {
    paint(BOLD, text)
}

/// Quiet supporting text when colour is on.
fn dim(text: &str) -> String {
    paint(DIM, text)
}

fn run_create(cli: &Cli, args: &CreateArgs) -> Result<(), String> {
    if args.no_reveal {
        return Err(paint(
            RED,
            "create no longer writes a wallet file, so --no-reveal is refused: the seed it prints is the only copy. Drop --no-reveal, or write the file yourself with `xcoin-wallet-cli restore <seed>`.",
        ));
    }
    if std::env::var_os("XCOIN_WALLET_PASSPHRASE").is_some() {
        return Err("XCOIN_WALLET_PASSPHRASE is not accepted; passphrases must be entered interactively or through --passphrase-fd".to_string());
    }
    let network = resolve_network(cli)?;
    let seed = Seed::generate();
    let seed_hex = seed.to_hex();
    let address = derive_address(&seed, &AccountIndex::new(0).map_err(|error| error.to_string())?, network)
        .map_err(|error| error.to_string())?;
    let wallet_file = wallet_path(cli);

    let data = json!({
        "network": network.human_readable_part(),
        "seed": seed_hex.as_str(),
        "address": address.two_leaf_address,
        "wallet_file_created": false,
        "create_wallet_file_with": format!("xcoin-wallet-cli --file {} restore", wallet_file.display()),
    });
    if cli.json {
        print_json(&data)?;
    } else {
        let restore_command = format!("xcoin-wallet-cli --file {} restore", wallet_file.display());
        println!(
            "  {} {}",
            paint(BOLD_RED, "⚠"),
            paint(
                BOLD_RED,
                "BACK UP YOUR SEED — this is the ONLY way to recover your coins:"
            )
        );
        println!("  {}", paint(BOLD_RED, seed_hex.as_str()));
        println!(
            "  {}",
            dim("This command wrote NO wallet file — the seed above is the only copy.")
        );
        println!(
            "  {}",
            dim("Lose this seed and your coins are lost forever - nobody can recover or reset it.")
        );
        println!(
            "  {}",
            dim(
                "Write the 64-hex seed on paper/metal and store it offline. Do not screenshot or upload it."
            )
        );
        println!();
        println!(
            "  {} (index 0, witness v3, {}):",
            bold("Your Xcoin receiving address"),
            network.human_readable_part()
        );
        println!("  {}", paint(BOLD_YELLOW, address.two_leaf_address.as_str()));
        println!();
        println!(
            "  {}  {}",
            dim("scriptPubKey"),
            dim(&hex::encode(&address.two_leaf_script_pubkey))
        );
        println!(
            "  {} {{ML-DSA-65 leaf 0xc0, SLH-DSA-SHA2-128s fallback leaf 0xc2}}",
            dim("tree         ")
        );
        println!();
        println!(
            "  {}",
            dim("Single-leaf (carried) form of the same key, still recognized and spendable:")
        );
        println!("  {}", dim(address.carried_address.as_str()));
        println!();
        println!(
            "  No wallet file was created. To create {} from this seed, run:",
            bold(&wallet_file.display().to_string())
        );
        println!(
            "  1) xcoin-wallet-cli restore            {}",
            dim("# paste the seed at the hidden prompt, then choose a passphrase")
        );
        println!("     {}", bold(&restore_command));
        println!(
            "  2) xcoin-wallet-cli restore --prompt    {}",
            dim("# same, explicit prompt")
        );
        println!(
            "  3) {}",
            bold(&format!(
                "xcoin-wallet-cli --file {} restore --from-file SEEDFILE",
                wallet_file.display()
            ))
        );
        println!(
            "     {}",
            dim("(only on an offline machine: printf '%s' '<seed>' > seed.txt && chmod 600 seed.txt)")
        );
        println!(
            "  {}",
            dim(
                "Each of those writes the encrypted .mmm wallet file; nothing else works until you do."
            )
        );
    }
    Ok(())
}

fn run_restore(cli: &Cli, args: &RestoreArgs) -> Result<(), String> {
    let path = wallet_path(cli);
    if path.exists() {
        return Err(format!(
            "refusing to overwrite existing wallet {}; use another --file",
            path.display()
        ));
    }
    let sources = args.seed.is_some() as u8 + args.from_file.is_some() as u8 + args.prompt as u8;
    if sources > 1 {
        return Err(
            "choose only one seed source: positional SEED, --from-file, or --prompt".to_string(),
        );
    }
    let seed_hex = if let Some(seed) = &args.seed {
        eprintln!(
            "warning: a seed passed on the command line can enter shell history and process listings"
        );
        seed.trim().to_string()
    } else if let Some(file) = &args.from_file {
        fs::read_to_string(file)
            .map_err(|error| format!("cannot read seed file {}: {error}", file.display()))?
            .trim()
            .to_string()
    } else {
        rpassword::prompt_password("Seed (hidden): ")
            .map_err(|error| format!("cannot read seed: {error}"))?
            .trim()
            .to_string()
    };
    let seed = Seed::from_hex(&seed_hex).map_err(|error| error.to_string())?;
    if std::env::var_os("XCOIN_WALLET_PASSPHRASE").is_some() {
        return Err("XCOIN_WALLET_PASSPHRASE is not accepted; passphrases must be entered interactively or through --passphrase-fd".to_string());
    }
    let passphrase = new_passphrase(cli)?;
    let network = resolve_network(cli)?;
    Wallet::restore(&path, seed, &passphrase, network).map_err(|error| error.to_string())?;
    let data = json!({"file": path, "restored": true, "seed_disclosed": false});
    if cli.json {
        print_json(&data)?;
    } else {
        println!("Wallet restored to {}", path.display());
        println!("The restored seed was not printed.");
    }
    Ok(())
}

fn run_address(cli: &Cli, args: &AddressArgs) -> Result<(), String> {
    let path = wallet_path(cli);
    let network = resolve_network(cli)?;
    let wallet = open_wallet(cli, &path, network)?;
    let index = parse_index(&args.index)?;
    let address = wallet
        .derive_address(&index)
        .map_err(|error| error.to_string())?;
    let selected = if args.identity {
        address.identity.clone()
    } else if args.carried {
        address.carried_address.clone()
    } else {
        address.two_leaf_address.clone()
    };
    if cli.json {
        print_json(&json!({
            "index": index.as_decimal(),
            "address": address.two_leaf_address,
            "carried_address": address.carried_address,
            "identity": address.identity,
        }))?;
    } else {
        println!("{selected}");
    }
    Ok(())
}

fn run_addresses(cli: &Cli, args: &AddressesArgs) -> Result<(), String> {
    let path = wallet_path(cli);
    let network = resolve_network(cli)?;
    let wallet = open_wallet(cli, &path, network)?;
    let mut rows = Vec::new();
    for value in args.start..args.start.saturating_add(args.count) {
        let index = AccountIndex::new(value as u128).map_err(|error| error.to_string())?;
        let address = wallet
            .derive_address(&index)
            .map_err(|error| error.to_string())?;
        let mut row = json!({
            "index": value,
            "address": address.two_leaf_address,
        });
        if args.carried {
            row["carried_address"] = json!(address.carried_address);
        }
        if args.identity {
            row["identity"] = json!(address.identity);
        }
        rows.push(row);
    }
    if cli.json {
        print_json(&json!(rows))?;
    } else {
        for row in rows {
            let index = row["index"].as_u64().unwrap_or(0);
            let address = row["address"].as_str().unwrap_or("");
            print!("{index:5}  {address}");
            if args.carried {
                print!("  {}", row["carried_address"].as_str().unwrap_or(""));
            }
            if args.identity {
                print!("  {}", row["identity"].as_str().unwrap_or(""));
            }
            println!();
        }
    }
    Ok(())
}

fn run_balance(cli: &Cli, args: &BalanceArgs) -> Result<(), String> {
    let path = wallet_path(cli);
    let network = resolve_network(cli)?;
    let wallet = open_wallet(cli, &path, network)?;
    let index = parse_index(&args.index)?;
    let backend = build_backend(cli, network)?;
    let scan = scan_wallet(cli, &wallet, &index, &backend)?;
    let (utxos, height) = (scan.utxos, scan.height);
    let (mature, immature) = classify_maturity(&utxos, height);
    let spendable: u64 = mature.iter().map(|utxo| utxo.amount.0).sum();
    let immature_total: u64 = immature.iter().map(|utxo| utxo.amount.0).sum();
    let pending_in: u64 = scan
        .pending
        .iter()
        .filter(|pending| !pending.spent)
        .map(|pending| pending.amount.0)
        .sum();
    let pending_out: u64 = scan
        .pending
        .iter()
        .filter(|pending| pending.spent)
        .map(|pending| pending.amount.0)
        .sum();
    let data = json!({
        "index": index.as_decimal(),
        "address": wallet.derive_address(&index).map_err(|error| error.to_string())?.two_leaf_address,
        "spendable": Satoshis(spendable).to_xid_string(),
        "immature": Satoshis(immature_total).to_xid_string(),
        "pending_in": Satoshis(pending_in).to_xid_string(),
        "pending_out": Satoshis(pending_out).to_xid_string(),
        "total": Satoshis(spendable + immature_total).to_xid_string(),
        "utxos": utxos.len(),
        "immature_utxos": immature.len(),
        "height": height,
    });
    if cli.json {
        print_json(&data)?;
    } else {
        println!("Spendable:     {}", Satoshis(spendable).to_xid_string());
        println!(
            "Immature:      {}",
            Satoshis(immature_total).to_xid_string()
        );
        if pending_in > 0 {
            println!(
                "Pending in:    {}  (mempool, unconfirmed)",
                Satoshis(pending_in).to_xid_string()
            );
        }
        if pending_out > 0 {
            println!(
                "Pending out:   {}  (being spent by a pending transaction)",
                Satoshis(pending_out).to_xid_string()
            );
        }
        println!(
            "Total:         {}",
            Satoshis(spendable + immature_total).to_xid_string()
        );
        println!("UTXOs:         {}", utxos.len());
        println!("Scan height:   {}", height);
    }
    Ok(())
}

fn run_utxos(cli: &Cli, args: &BalanceArgs) -> Result<(), String> {
    let path = wallet_path(cli);
    let network = resolve_network(cli)?;
    let wallet = open_wallet(cli, &path, network)?;
    let index = parse_index(&args.index)?;
    let backend = build_backend(cli, network)?;
    let scan = scan_wallet(cli, &wallet, &index, &backend)?;
    let (utxos, height) = (scan.utxos, scan.height);
    let (mature, immature) = classify_maturity(&utxos, height);
    let rows: Vec<Value> = mature
        .iter()
        .chain(immature.iter())
        .map(|utxo| {
            json!({
                "txid": utxo.txid,
                "vout": utxo.vout,
                "amount": utxo.amount.to_xid_string(),
                "kind": utxo.kind,
                "height": utxo.height,
                "confirmations": utxo.confirmations,
                "coinbase": utxo.coinbase,
                "status": "confirmed",
                "spendable": !immature.iter().any(|other| other.txid == utxo.txid && other.vout == utxo.vout),
            })
        })
        .chain(scan.pending.iter().map(|pending| {
            json!({
                "txid": pending.txid,
                "vout": pending.vout,
                "amount": pending.amount.to_xid_string(),
                "kind": null,
                "height": null,
                "confirmations": 0,
                "coinbase": false,
                "status": if pending.spent { "pending_spent" } else { "pending_received" },
                "spendable": false,
            })
        }))
        .collect();
    if cli.json {
        print_json(&json!(rows))?;
    } else if rows.is_empty() {
        println!("No unspent outputs.");
    } else {
        for row in rows {
            let txid = row["txid"].as_str().unwrap_or("");
            let vout = row["vout"].as_u64().unwrap_or(0);
            let amount = row["amount"].as_str().unwrap_or("");
            let status = row["status"].as_str().unwrap_or("confirmed");
            if status == "confirmed" {
                let kind = row["kind"].as_str().unwrap_or("?");
                let spendable = row["spendable"].as_bool().unwrap_or(false);
                println!("{txid}:{vout}  {amount}  kind={kind}  spendable={spendable}");
            } else {
                println!("{txid}:{vout}  {amount}  status={status}  (mempool, unconfirmed)");
            }
        }
    }
    Ok(())
}

fn run_send(cli: &Cli, args: &SendArgs) -> Result<(), String> {
    let destination = args
        .to
        .clone()
        .or_else(|| args.destination.clone())
        .ok_or_else(|| {
            "send requires a destination: positional ADDRESS or --to ADDRESS".to_string()
        })?;
    let amount_text = args
        .amount_option
        .clone()
        .or_else(|| args.amount.clone())
        .ok_or_else(|| "send requires an amount: positional AMOUNT or --amount XID".to_string())?;

    let path = wallet_path(cli);
    let network = resolve_network(cli)?;
    let wallet = open_wallet(cli, &path, network)?;
    address_to_script_pubkey(&destination, network)
        .map_err(|error| format!("destination is not a valid address: {error}"))?;
    let amount = xid_to_satoshis(&amount_text).map_err(|error| error.to_string())?;
    if amount.0 == 0 {
        return Err("amount must be positive".to_string());
    }
    if amount.0 < 10_000 {
        return Err("amount is below the 10,000-satoshi consensus output floor".to_string());
    }

    // Validate the programmatic confirmation before any network work: a typo'd
    // --confirm is a user error, and a non-interactive run without confirmation
    // must never reach the broadcast stage — both are caught here, before a
    // slow explorer scan.
    if let Some(expected) = &args.confirm
        && expected != &destination
    {
        return Err(
            "--confirm must equal the destination address exactly; it guards against \
             blind --yes mistakes"
                .to_string(),
        );
    }
    let programmatic = args.yes || args.confirm.is_some();
    if !programmatic && cli.json {
        return Err("--json send requires --yes or --confirm <destination>".to_string());
    }
    if !programmatic && !args.dry_run && !io::stdin().is_terminal() {
        // No terminal means no way to confirm: treat "cannot confirm" as
        // "not confirmed" instead of silently broadcasting.
        return Err(
            "refusing to broadcast without confirmation: stdin is not a terminal; \
             re-run with --yes to confirm programmatically, --confirm <destination> \
             for a checked confirmation, or --dry-run to preview"
                .to_string(),
        );
    }

    let index = parse_index(&args.index)?;
    let backend = build_backend(cli, network)?;
    let scan = scan_wallet(cli, &wallet, &index, &backend)?;
    let (utxos, height) = (scan.utxos, scan.height);
    let (mature, immature) = classify_maturity(&utxos, height);

    let (plan, fee_desc) = if let Some(fixed) = &args.fee {
        let fee = xid_to_satoshis(fixed).map_err(|error| error.to_string())?;
        // Check the fee cap before coin selection so an over-budget fixed fee
        // reports the real reason instead of "insufficient funds".
        let max_fee_early = xid_to_satoshis(&args.max_fee).map_err(|error| error.to_string())?;
        if fee.0 > max_fee_early.0 {
            return Err(format!(
                "fee {} exceeds --max-fee {}",
                Satoshis(fee.0).to_xid_string(),
                max_fee_early.to_xid_string()
            ));
        }
        (
            plan_payment_fixed(&mature, amount, fee).map_err(|error| error.to_string())?,
            "fixed via --fee",
        )
    } else {
        let feerate = if let Some(text) = &args.feerate {
            FeeRate::from_xid_per_kvb(text).map_err(|error| error.to_string())?
        } else {
            feerate_for(&backend)?
        };
        (
            plan_payment(&mature, amount, feerate).map_err(|error| error.to_string())?,
            "auto estimated",
        )
    };

    let total_fee: u64 = plan.iter().map(|part| part.fee.0).sum();
    let max_fee = xid_to_satoshis(&args.max_fee).map_err(|error| error.to_string())?;
    if total_fee > max_fee.0 {
        return Err(format!(
            "total fee {} exceeds --max-fee {}",
            Satoshis(total_fee).to_xid_string(),
            max_fee.to_xid_string()
        ));
    }

    let derived = wallet
        .derive_address(&index)
        .map_err(|error| error.to_string())?;
    if !programmatic && io::stdin().is_terminal() {
        let answer = rpassword::prompt_password(
            "Type SEND to sign and broadcast (leave blank to cancel): ",
        )
        .map_err(|error| format!("cannot read confirmation: {error}"))?;
        if answer != "SEND" {
            return Err("cancelled".to_string());
        }
    }

    let destination_script =
        address_to_script_pubkey(&destination, network).map_err(|error| error.to_string())?;
    let mut txids = Vec::new();
    for (position, part) in plan.iter().enumerate() {
        let mut inputs = Vec::new();
        let mut prevouts = Vec::new();
        for utxo in &part.inputs {
            inputs.push((utxo.txid.as_str(), utxo.vout));
            prevouts.push(PrevOut {
                txid: utxo.txid.clone(),
                vout: utxo.vout,
                script_pubkey: hex::decode(&utxo.script_pubkey)
                    .map_err(|_| "UTXO scriptPubKey is invalid hex".to_string())?,
                amount: utxo.amount.0,
                key_index: index.clone(),
            });
        }
        let mut outputs = Vec::new();
        outputs.push((destination_script.clone(), part.payment.0));
        if part.change.0 > 0 {
            outputs.push((derived.two_leaf_script_pubkey.clone(), part.change.0));
        }
        let raw =
            build_unsigned_transaction(&inputs, &outputs, 0).map_err(|error| error.to_string())?;
        let signed = wallet
            .sign_transaction(&raw, &prevouts)
            .map_err(|error| error.to_string())?;
        let txid = transaction_txid(&signed).map_err(|error| error.to_string())?;
        let txid_hex = txid
            .iter()
            .rev()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        if !args.dry_run {
            let response = backend.call(
                "sendrawtransaction",
                &[json!(hex::encode(&signed))],
                Duration::from_secs(60),
            );
            match response {
                Ok(result) => {
                    let returned = result.as_str().unwrap_or_default();
                    txids.push(if returned.is_empty() {
                        txid_hex.clone()
                    } else {
                        returned.to_string()
                    });
                }
                Err(error) => {
                    return Err(format!(
                        "transaction {} broadcast failed: {error}",
                        position + 1
                    ));
                }
            }
        } else {
            txids.push(txid_hex);
        }
    }

    let data = json!({
        "from": derived.two_leaf_address,
        "to": destination,
        "amount": amount.to_xid_string(),
        "fee": Satoshis(total_fee).to_xid_string(),
        "fee_source": fee_desc,
        "txids": txids,
        "broadcast": !args.dry_run,
        "dry_run": args.dry_run,
        "confirmed": programmatic,
        "transactions": plan.len(),
    });
    if cli.json {
        print_json(&data)?;
    } else {
        println!("Transaction preview");
        println!("  To:      {}", destination);
        println!("  Amount:  {}", amount.to_xid_string());
        println!(
            "  Fee:     {} ({fee_desc})",
            Satoshis(total_fee).to_xid_string()
        );
        if args.dry_run {
            println!("  NOT broadcast (dry run)");
        } else {
            println!("  Broadcast successful");
            println!(
                "  {}",
                dim("The transaction is in the mempool; balances update once it confirms.")
            );
        }
        if args.split {
            if plan.len() > 1 {
                println!(
                    "  {}",
                    dim(&format!("--split: payment divided across {} transactions", plan.len()))
                );
            } else {
                println!(
                    "  {}",
                    dim("--split: the payment fits in a single transaction")
                );
            }
        }
        for txid in txids {
            println!("  TxID: {}", txid);
        }
    }
    let _ = immature;
    Ok(())
}

fn run_card_detect(args: &CardTimeoutArgs) -> Result<(), String> {
    let mut transport = PcscTransport::new().map_err(|error| error.to_string())?;
    let timeout = Duration::from_secs(args.timeout.max(1));
    transport
        .wait_for_card(timeout)
        .map_err(|error| error.to_string())?;
    transport.close();
    println!("PC/SC reader and card detected.");
    Ok(())
}

fn run_card_init(cli: &Cli, args: &CardInitArgs) -> Result<(), String> {
    let path = wallet_path(cli);
    if path.exists() {
        return Err(format!(
            "refusing to overwrite existing wallet {}",
            path.display()
        ));
    }
    let passphrase = new_passphrase(cli)?;
    if passphrase.is_empty() {
        return Err("a one-file card wallet needs a passphrase".to_string());
    }
    let network = resolve_network(cli)?;
    let seed = Seed::generate();
    let factor = random_card_factor();
    let family = family_of(factor.as_bytes()).map_err(|error| error.to_string())?;
    let blob = encode_mmm5(
        &family,
        b"[]",
        &passphrase,
        Some(&seed),
        Some(factor.as_bytes()),
        None,
    )
    .map_err(|error| error.to_string())?;
    write_wallet_atomic(&path, &blob).map_err(|error| error.to_string())?;

    let mut store = Mmm5CardStore::new(path.clone(), passphrase.clone());
    let transport = Box::new(PcscTransport::new().map_err(|error| error.to_string())?);
    let record = provision_card(
        transport,
        &factor,
        family,
        args.label.as_deref().unwrap_or("primary"),
        &mut store,
    );
    let record = match record {
        Ok(record) => record,
        Err(error) => {
            let _ = fs::remove_file(&path);
            return Err(error.to_string());
        }
    };
    if !args.resettable {
        make_card_permanent(&mut store, &record.uid).map_err(|error| error.to_string())?;
    }
    let derived = derive_address_for_seed(&seed, &AccountIndex::new(0).unwrap(), network)?;
    let data = json!({
        "file": path,
        "format": "mmm5-card",
        "card_uid": record.uid,
        "permanent": !args.resettable,
        "seed_disclosed": false,
        "address": derived.two_leaf_address,
    });
    if cli.json {
        print_json(&data)?;
    } else {
        println!("One-file card wallet created: {}", path.display());
        println!("Card UID: {}", record.uid);
        println!("Primary address: {}", derived.two_leaf_address);
        println!("The seed was NOT displayed.");
    }
    let _ = args.offline;
    Ok(())
}

fn derive_address_for_seed(
    seed: &Seed,
    index: &AccountIndex,
    network: Network,
) -> Result<xcoin_wallet_core::DerivedAddress, String> {
    xcoin_wallet_core::derive_address(seed, index, network).map_err(|error| error.to_string())
}

fn run_card_unlock(cli: &Cli, args: &CardUnlockArgs) -> Result<(), String> {
    let path = wallet_path(cli);
    let network = resolve_network(cli)?;
    let passphrase = read_passphrase(cli, "Card wallet passphrase: ")?;
    let format = detect_wallet_format(&path).map_err(|error| error.to_string())?;
    let (factor, record) = match format {
        WalletFormat::Mmm2 => {
            let mut store = AuthFileStore::new(auth_directory());
            let transport = Box::new(PcscTransport::new().map_err(|error| error.to_string())?);
            read_card_factor(transport, &mut store).map_err(|error| error.to_string())?
        }
        WalletFormat::Mmm5Card => {
            let mut store = Mmm5CardStore::new(path.clone(), passphrase.clone());
            let transport = Box::new(PcscTransport::new().map_err(|error| error.to_string())?);
            read_card_factor(transport, &mut store).map_err(|error| error.to_string())?
        }
        _ => return Err(format!("{} is not a card-bound wallet", path.display())),
    };
    let wallet = match format {
        WalletFormat::Mmm2 => Wallet::open_mmm2(&path, factor.as_bytes(), &passphrase, network)
            .map_err(|error| error.to_string())?,
        WalletFormat::Mmm5Card => Wallet::open_mmm5(&path, factor.as_bytes(), &passphrase, network)
            .map_err(|error| error.to_string())?,
        _ => unreachable!(),
    };
    let address = wallet
        .derive_address(&AccountIndex::new(0).map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    let data = json!({
        "ok": true,
        "card_uid": record.uid,
        "address": address.two_leaf_address,
        "seed_disclosed": false,
    });
    if cli.json {
        print_json(&data)?;
    } else {
        println!("Card unlock succeeded.");
        println!("Card UID: {}", record.uid);
        println!("Primary address: {}", address.two_leaf_address);
    }
    let _ = args.timeout;
    Ok(())
}

fn run_card_info(cli: &Cli, args: &CardTimeoutArgs) -> Result<(), String> {
    let format = detect_wallet_format(&wallet_path(cli)).unwrap_or(WalletFormat::Unknown);
    let (factor, record) = if format == WalletFormat::Mmm5Card {
        let passphrase = read_passphrase(cli, "Card wallet passphrase: ")?;
        let mut mmm5 = Mmm5CardStore::new(wallet_path(cli), passphrase);
        let transport = Box::new(PcscTransport::new().map_err(|error| error.to_string())?);
        read_card_factor(transport, &mut mmm5).map_err(|error| error.to_string())?
    } else {
        let mut store = AuthFileStore::new(auth_directory());
        let transport = Box::new(PcscTransport::new().map_err(|error| error.to_string())?);
        read_card_factor(transport, &mut store).map_err(|error| error.to_string())?
    };
    let family = family_of(factor.as_bytes()).map_err(|error| error.to_string())?;
    let data = json!({
        "ok": true,
        "uid": record.uid,
        "family": hex::encode(family),
        "label": record.label,
    });
    if cli.json {
        print_json(&data)?;
    } else {
        println!("Card OK");
        println!("UID: {}", record.uid);
        println!("Family: {}", hex::encode(family));
    }
    let _ = args.timeout;
    Ok(())
}

fn run_card_status(cli: &Cli) -> Result<(), String> {
    let path = wallet_path(cli);
    let format = detect_wallet_format(&path).map_err(|error| error.to_string())?;
    let card = format.is_card_bound();
    let data = json!({
        "file": path,
        "card": card,
        "format": format!("{format:?}"),
        "backup_supported": matches!(format, WalletFormat::Mmm5Card),
    });
    if cli.json {
        print_json(&data)?;
    } else if card {
        println!("{}: card-bound wallet ({:?})", path.display(), format);
    } else {
        println!("{}: wallet has no card binding", path.display());
    }
    Ok(())
}

fn run_card_reset(cli: &Cli, args: &CardResetArgs) -> Result<(), String> {
    if !args.yes {
        return Err("card reset requires --yes to confirm".to_string());
    }
    let mut store = AuthFileStore::new(auth_directory());
    let transport = Box::new(PcscTransport::new().map_err(|error| error.to_string())?);
    let record = factory_reset_card(transport, &mut store).map_err(|error| error.to_string())?;
    let auth = auth_directory().join(format!("card-{}.auth", record.uid));
    let moved = auth.with_extension("auth.removed");
    if auth.exists() {
        fs::rename(&auth, &moved).map_err(|error| error.to_string())?;
    }
    let data = json!({
        "reset_uid": record.uid,
        "auth_moved_to": moved.exists().then(|| moved),
    });
    if cli.json {
        print_json(&data)?;
    } else {
        println!("Card {} returned to factory state.", record.uid);
    }
    let _ = args.timeout;
    Ok(())
}

fn run_card_list(cli: &Cli) -> Result<(), String> {
    let dir = auth_directory();
    let mut rows = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("card-") && name.ends_with(".auth"))
            {
                if let Ok(text) = fs::read_to_string(&path) {
                    if let Ok(record) = serde_json::from_str::<CardAuthRecord>(&text) {
                        rows.push(json!({
                            "uid": record.uid,
                            "family": record.family,
                            "label": record.label,
                            "created": record.created,
                        }));
                    }
                }
            }
        }
    }
    if cli.json {
        print_json(&json!(rows))?;
    } else if rows.is_empty() {
        println!("No provisioned cards on this Mac.");
    } else {
        for row in rows {
            println!(
                "{}  family={}  {}",
                row["uid"],
                row["family"],
                row["label"].as_str().unwrap_or("")
            );
        }
    }
    Ok(())
}

fn run_card_backup(cli: &Cli, args: &CardBackupArgs) -> Result<(), String> {
    let path = wallet_path(cli);
    let format = detect_wallet_format(&path).map_err(|error| error.to_string())?;
    if format != WalletFormat::Mmm5Card {
        return Err("card backup currently requires a one-file MMM5 card wallet".to_string());
    }
    let passphrase = read_passphrase(cli, "Card wallet passphrase: ")?;
    let mut store = Mmm5CardStore::new(path, passphrase);
    let transport = Box::new(PcscTransport::new().map_err(|error| error.to_string())?);
    let (factor, record) =
        read_card_factor(transport, &mut store).map_err(|error| error.to_string())?;
    let family = family_of(factor.as_bytes()).map_err(|error| error.to_string())?;
    let blank = Box::new(PcscTransport::new().map_err(|error| error.to_string())?);
    let backup = provision_card(
        blank,
        &factor,
        family,
        args.label.as_deref().unwrap_or("backup"),
        &mut store,
    )
    .map_err(|error| error.to_string())?;
    if !args.resettable {
        make_card_permanent(&mut store, &backup.uid).map_err(|error| error.to_string())?;
    }
    let data = json!({
        "ok": true,
        "primary_card_uid": record.uid,
        "backup_card_uid": backup.uid,
        "family": hex::encode(family),
        "permanent": !args.resettable,
    });
    if cli.json {
        print_json(&data)?;
    } else {
        println!("Backup card ready.");
        println!("Backup card UID: {}", backup.uid);
    }
    let _ = args.timeout;
    Ok(())
}

fn run_backup(cli: &Cli, destination: &DestinationArgs) -> Result<(), String> {
    let src = wallet_path(cli);
    if !src.exists() {
        return Err(format!("no wallet at {}", src.display()));
    }
    let mut dst = destination.destination.clone();
    if dst.is_dir() {
        dst = dst.join(format!(
            "xcoin-wallet-backup-{}.mmm",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        ));
    }
    if dst.exists() {
        return Err(format!("backup destination exists: {}", dst.display()));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    fs::copy(&src, &dst).map_err(|error| error.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o600))
            .map_err(|error| error.to_string())?;
    }
    let data = json!({"backup": dst, "source": src});
    if cli.json {
        print_json(&data)?;
    } else {
        println!("Backup created: {}", dst.display());
    }
    Ok(())
}

fn run_encrypt(cli: &Cli) -> Result<(), String> {
    let path = wallet_path(cli);
    let network = resolve_network(cli)?;
    let format = detect_wallet_format(&path).map_err(|error| error.to_string())?;
    if format.is_card_bound() {
        return Err("card-bound wallets cannot be converted to passphrase wallets".to_string());
    }
    let seed = open_seed(cli, &path, network)?;
    let passphrase = new_encrypt_passphrase(cli)?;
    let blob = encode_mmm1(&seed, &passphrase).map_err(|error| error.to_string())?;
    write_wallet_atomic(&path, &blob).map_err(|error| error.to_string())?;
    let data = json!({"file": path, "encrypted": true});
    if cli.json {
        print_json(&data)?;
    } else {
        println!("Wallet encrypted in place: {}", path.display());
    }
    Ok(())
}

fn run_wallets(cli: &Cli) -> Result<(), String> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(".").to_path_buf());
    let mut rows = Vec::new();
    for dir in [home.join(".xcoin"), home.join(".dex-wallet")] {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|ext| ext == "mmm") || path.ends_with("wallet.seed")
                {
                    let format = detect_wallet_format(&path).unwrap_or(WalletFormat::Unknown);
                    rows.push(json!({
                        "file": path,
                        "format": format!("{format:?}"),
                        "card": format.is_card_bound(),
                    }));
                }
            }
        }
    }
    // The wallet this invocation actually uses (--file or the default search)
    // belongs in the list even when it lives outside ~/.xcoin.
    let active = wallet_path(cli);
    if active.exists() {
        let listed = rows
            .iter()
            .any(|row| Path::new(row["file"].as_str().unwrap_or("")) == active);
        if !listed {
            let format = detect_wallet_format(&active).unwrap_or(WalletFormat::Unknown);
            rows.push(json!({
                "file": active,
                "format": format!("{format:?}"),
                "card": format.is_card_bound(),
            }));
        }
    }
    for row in rows.iter_mut() {
        let row_path = Path::new(row["file"].as_str().unwrap_or(""));
        row["active"] = json!(row_path == active);
    }
    if cli.json {
        print_json(&json!(rows))?;
    } else if rows.is_empty() {
        println!("No wallets found.");
    } else {
        for row in rows {
            let marker = if row["active"] == true { "  <- active wallet" } else { "" };
            println!(
                "{}  ({}){}{marker}",
                row["file"].as_str().unwrap_or(""),
                row["format"].as_str().unwrap_or("Unknown"),
                if row["card"] == true { ", card" } else { "" }
            );
        }
    }
    Ok(())
}

fn run_seed(cli: &Cli) -> Result<(), String> {
    let path = wallet_path(cli);
    if !path.exists() {
        return Err(format!("no wallet at {}", path.display()));
    }
    let format = detect_wallet_format(&path).map_err(|error| error.to_string())?;
    if format.is_card_bound() {
        return Err("this is a card-bound wallet: the seed is not directly revealable".to_string());
    }
    let data = json!({"ok": true, "seed_disclosed": false});
    if cli.json {
        print_json(&data)?;
    } else {
        println!("The seed is intentionally never displayed. Back up the wallet file securely.");
    }
    Ok(())
}

fn run_info(cli: &Cli) -> Result<(), String> {
    let network = resolve_network(cli)?;
    let backend = build_backend(cli, network)?;
    let chain = backend
        .call("getblockchaininfo", &[], Duration::from_secs(60))
        .map_err(|error| error.to_string())?;
    let mempool = backend
        .call("getmempoolinfo", &[], Duration::from_secs(60))
        .map_err(|error| error.to_string())?;
    let data = json!({
        "chain": chain.get("chain").and_then(Value::as_str).unwrap_or("unknown"),
        "blocks": chain.get("blocks"),
        "mempool_txs": mempool.get("size"),
        "mempool_bytes": mempool.get("bytes"),
    });
    if cli.json {
        print_json(&data)?;
    } else {
        println!("Chain: {}", data["chain"].as_str().unwrap_or("unknown"));
        match data["blocks"].as_u64() {
            Some(blocks) => println!("Height: {blocks}"),
            None => println!("Height: n/a"),
        }
        match data["mempool_txs"].as_u64() {
            Some(size) => println!("Mempool: {size} txs"),
            None => println!("Mempool: n/a"),
        }
    }
    Ok(())
}

fn execute(cli: &Cli) -> Result<(), String> {
    match &cli.command {
        Command::Create(args) => run_create(cli, args),
        Command::Restore(args) => run_restore(cli, args),
        Command::Address(args) => run_address(cli, args),
        Command::Addresses(args) => run_addresses(cli, args),
        Command::Balance(args) => run_balance(cli, args),
        Command::Utxos(args) => run_utxos(cli, args),
        Command::Send(args) => run_send(cli, args),
        Command::Info => run_info(cli),
        Command::Backup(args) => run_backup(cli, args),
        Command::Encrypt => run_encrypt(cli),
        Command::Wallets => run_wallets(cli),
        Command::Seed => run_seed(cli),
        Command::Reset(args) => run_reset(cli, args),
        Command::Card(args) => match &args.command {
            CardCommand::Detect(args) => run_card_detect(args),
            CardCommand::Init(args) => run_card_init(cli, args),
            CardCommand::Unlock(args) => run_card_unlock(cli, args),
            CardCommand::Info(args) => run_card_info(cli, args),
            CardCommand::Status => run_card_status(cli),
            CardCommand::Reset(args) => run_card_reset(cli, args),
            CardCommand::List => run_card_list(cli),
            CardCommand::Backup(args) => run_card_backup(cli, args),
            CardCommand::Test(args) => run_card_info(cli, args),
        },
        Command::CardDetect(args) => run_card_detect(args),
        Command::CardInit(args) => run_card_init(cli, args),
        Command::CardUnlock(args) => run_card_unlock(cli, args),
        Command::CardInfo(args) | Command::CardInfoAlias(args) => run_card_info(cli, args),
        Command::CardStatus => run_card_status(cli),
        Command::CardReset(args) => run_card_reset(cli, args),
        Command::CardList => run_card_list(cli),
        Command::CardBackup(args) => run_card_backup(cli, args),
    }
}

fn run_reset(cli: &Cli, args: &ResetArgs) -> Result<(), String> {
    if !args.yes {
        return Err("reset requires --yes and --backup <path>".to_string());
    }
    let src = wallet_path(cli);
    if !src.exists() {
        return Err(format!("no wallet at {}", src.display()));
    }
    let format = detect_wallet_format(&src).map_err(|error| error.to_string())?;
    if format.is_card_bound() {
        return Err("card-bound wallets cannot be reset as plaintext seeds".to_string());
    }
    if args.backup.exists() {
        return Err(format!(
            "backup destination exists: {}",
            args.backup.display()
        ));
    }
    if let Some(parent) = args.backup.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    fs::copy(&src, &args.backup).map_err(|error| error.to_string())?;
    fs::remove_file(&src).map_err(|error| error.to_string())?;
    let data = json!({"moved_from": src, "moved_to": args.backup});
    if cli.json {
        print_json(&data)?;
    } else {
        println!("Wallet seed moved to {}", args.backup.display());
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    if let Err(error) = execute(&cli) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
