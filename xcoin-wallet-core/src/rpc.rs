use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::blocking::Client;
use serde_json::{Value, json};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::address::Network;
use crate::address::address_to_script_pubkey;
use crate::coin::xid_to_satoshis;
use crate::error::CoreError;
use crate::transaction::build_unsigned_transaction;

#[derive(Debug, Clone)]
pub struct BroadcastRejected {
    pub reason: String,
    pub already_out: bool,
}

impl BroadcastRejected {
    pub fn new(reason: impl Into<String>) -> Self {
        let reason = reason.into();
        let lower = reason.to_lowercase();
        let already_out = [
            "txn-already-in-mempool",
            "txn-already-known",
            "transaction already in block chain",
            "transaction outputs already in utxo set",
            "txn-same-nonwitness-data-in-mempool",
        ]
        .iter()
        .any(|needle| lower.contains(needle));
        BroadcastRejected {
            reason,
            already_out,
        }
    }
}

impl std::fmt::Display for BroadcastRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "broadcast rejected: {}", self.reason)
    }
}

impl std::error::Error for BroadcastRejected {}

pub fn parse_nex_conf(path: &Path) -> HashMap<String, String> {
    let mut config = HashMap::new();
    let Ok(text) = fs::read_to_string(path) else {
        return config;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            config.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    config
}

pub trait RpcBackend: Send + Sync {
    fn call(&self, method: &str, params: &[Value], timeout: Duration) -> Result<Value, CoreError>;
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RpcPassword {
    bytes: Vec<u8>,
}

impl RpcPassword {
    pub fn new(password: &str) -> Self {
        RpcPassword {
            bytes: password.as_bytes().to_vec(),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub struct NodeRpc {
    host: String,
    port: u16,
    user: String,
    password: Zeroizing<RpcPassword>,
    client: Client,
}

impl NodeRpc {
    pub fn new(host: String, port: u16, user: String, password: &str) -> Result<Self, CoreError> {
        if user.is_empty() || password.is_empty() {
            return Err(CoreError::Rpc(
                "RPC credentials missing; set rpcuser/rpcpassword or provide both explicitly"
                    .to_string(),
            ));
        }
        Ok(NodeRpc {
            host,
            port,
            user,
            password: Zeroizing::new(RpcPassword::new(password)),
            client: Client::new(),
        })
    }

    pub fn from_config(
        config_path: &Path,
        host: Option<&str>,
        port: Option<u16>,
        user: Option<&str>,
        password: Option<&str>,
    ) -> Result<Self, CoreError> {
        let config = parse_nex_conf(config_path);
        let host = host
            .map(str::to_string)
            .or_else(|| config.get("rpcconnect").cloned())
            .unwrap_or_else(|| "127.0.0.1".to_string());
        let port = port
            .or_else(|| config.get("rpcport").and_then(|value| value.parse().ok()))
            .unwrap_or(9432);
        let user = user
            .map(str::to_string)
            .or_else(|| config.get("rpcuser").cloned())
            .unwrap_or_default();
        let password = password
            .map(str::to_string)
            .or_else(|| config.get("rpcpassword").cloned())
            .unwrap_or_default();
        Self::new(host, port, user, &password)
    }
}

impl RpcBackend for NodeRpc {
    fn call(&self, method: &str, params: &[Value], timeout: Duration) -> Result<Value, CoreError> {
        let body = json!({
            "jsonrpc": "1.0",
            "id": "xcoin-wallet-core",
            "method": method,
            "params": params,
        });
        let authorization = STANDARD.encode(format!(
            "{}:{}",
            self.user,
            String::from_utf8_lossy(self.password.as_bytes())
        ));
        let response = self
            .client
            .post(format!("http://{}:{}/", self.host, self.port))
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Basic {authorization}"))
            .timeout(timeout)
            .json(&body)
            .send();
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                return Err(CoreError::Rpc(format!(
                    "cannot reach nexd RPC at {}:{}: {error}",
                    self.host, self.port
                )));
            }
        };
        let status = response.status();
        let result: Value = response.json().map_err(|error| {
            CoreError::Rpc(format!("RPC {method} returned invalid JSON: {error}"))
        })?;
        if !status.is_success() && result.get("error").is_none() {
            return Err(CoreError::Rpc(format!(
                "RPC {method} failed: HTTP {}",
                status.as_u16()
            )));
        }
        if let Some(error) = result.get("error") {
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .or_else(|| error.as_str())
                .unwrap_or("unknown RPC error");
            if method == "sendrawtransaction"
                && let Some(code) = error.get("code").and_then(Value::as_i64)
                && matches!(code, -22 | -25 | -26 | -27)
            {
                return Err(CoreError::Rpc(format!("broadcast rejected: {message}")));
            }
            return Err(CoreError::Rpc(format!("RPC {method}: {message}")));
        }
        Ok(result.get("result").cloned().unwrap_or(Value::Null))
    }
}

pub struct ExplorerRpc {
    base: String,
    client: Client,
    hrp: Option<String>,
}

impl ExplorerRpc {
    pub fn new(base: &str, hrp: Option<&str>) -> Result<Self, CoreError> {
        let mut base = base.trim_end_matches('/').to_string();
        if !base.starts_with("http://") && !base.starts_with("https://") {
            base = format!("https://{base}");
        }
        Ok(ExplorerRpc {
            base,
            client: Client::new(),
            hrp: hrp.map(str::to_string),
        })
    }

    pub fn hrp(&mut self) -> Result<String, CoreError> {
        if let Some(hrp) = &self.hrp {
            return Ok(hrp.clone());
        }
        let stats = self.get_json("/api/stats", Duration::from_secs(60))?;
        let hrp = stats
            .get("hrp")
            .and_then(Value::as_str)
            .unwrap_or("txa")
            .to_string();
        self.hrp = Some(hrp.clone());
        Ok(hrp)
    }

    pub fn scan_address(&self, address: &str) -> Result<Value, CoreError> {
        let out = self.get_json(&format!("/api/utxos/{address}"), Duration::from_secs(300))?;
        let height = out.get("height").and_then(Value::as_u64).unwrap_or(0) as u32;
        let utxos = out
            .get("utxos")
            .or_else(|| out.get("unspents"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        // Pass the mempool view through so `balance`/`utxos` can show unconfirmed
        // payments in and confirmed coins already being spent.
        let pending_received = out
            .get("pending_received")
            .cloned()
            .unwrap_or(Value::Array(vec![]));
        let pending_spent = out
            .get("pending_spent")
            .cloned()
            .unwrap_or(Value::Array(vec![]));
        Ok(json!({
            "height": height,
            "unspents": utxos,
            "pending_received": pending_received,
            "pending_spent": pending_spent,
        }))
    }

    fn get_json(&self, path: &str, timeout: Duration) -> Result<Value, CoreError> {
        let response = self
            .client
            .get(format!("{}{}", self.base, path))
            .header("User-Agent", "xcoin-wallet-core")
            .timeout(timeout)
            .send()
            .map_err(|error| {
                CoreError::Rpc(format!(
                    "cannot reach the explorer at {}: {error}",
                    self.base
                ))
            })?;
        if !response.status().is_success() {
            return Err(CoreError::Rpc(format!(
                "explorer {path}: HTTP {}",
                response.status().as_u16()
            )));
        }
        response.json().map_err(|error| {
            CoreError::Rpc(format!("explorer {path} returned invalid JSON: {error}"))
        })
    }
}

impl RpcBackend for ExplorerRpc {
    fn call(&self, method: &str, params: &[Value], timeout: Duration) -> Result<Value, CoreError> {
        match method {
            "getblockchaininfo" => {
                let stats = self.get_json("/api/stats", timeout)?;
                let hrp = self.hrp.as_deref().unwrap_or("txa");
                Ok(json!({
                    "chain": hrp,
                    "blocks": stats.get("height").cloned().unwrap_or(Value::Null),
                }))
            }
            "validateaddress" => {
                let address = params.first().and_then(Value::as_str).unwrap_or_default();
                let network = if self.hrp.as_deref() == Some("xpa") {
                    Network::Mainnet
                } else {
                    Network::TestnetA
                };
                match address_to_script_pubkey(address, network) {
                    Ok(script) => Ok(json!({
                        "isvalid": true,
                        "witness_version": 3,
                        "scriptPubKey": hex::encode(script),
                    })),
                    Err(_) => Ok(json!({"isvalid": false})),
                }
            }
            "getmempoolinfo" => {
                let stats = self.get_json("/api/stats", timeout)?;
                Ok(json!({
                    "size": stats.get("mempool").cloned().unwrap_or(Value::Null),
                }))
            }
            "estimatesmartfee" => {
                let out = self.get_json("/api/feerate", timeout)?;
                let sat_per_vb = out
                    .get("feerate_sat_vb")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                let xid_per_kvb = format!("0.{:08}", sat_per_vb * 1_000);
                let satoshis = xid_to_satoshis(&xid_per_kvb)?.0;
                Ok(json!({"feerate": format!("{:.8}", satoshis as f64 / 100_000_000.0)}))
            }
            "createrawtransaction" => {
                let inputs = params
                    .first()
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let outputs = params
                    .get(1)
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let network = if self.hrp.as_deref() == Some("xpa") {
                    Network::Mainnet
                } else {
                    Network::TestnetA
                };
                let mut tx_inputs = Vec::new();
                for input in inputs {
                    let txid = input
                        .get("txid")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let vout = input.get("vout").and_then(Value::as_u64).unwrap_or(0) as u32;
                    tx_inputs.push((txid, vout));
                }
                let mut tx_outputs = Vec::new();
                for output in outputs {
                    if let Some(object) = output.as_object() {
                        for (address, amount) in object {
                            let script = address_to_script_pubkey(address, network)?;
                            let amount_text = amount
                                .as_str()
                                .map(str::to_string)
                                .unwrap_or_else(|| amount.to_string());
                            let satoshis = xid_to_satoshis(&amount_text)?.0;
                            tx_outputs.push((script, satoshis));
                        }
                    }
                }
                let tx_input_refs: Vec<(&str, u32)> = tx_inputs
                    .iter()
                    .map(|(txid, vout)| (txid.as_str(), *vout))
                    .collect();
                let raw = build_unsigned_transaction(&tx_input_refs, &tx_outputs, 0)?;
                Ok(Value::String(hex::encode(raw)))
            }
            "sendrawtransaction" => {
                let hex = params.first().and_then(Value::as_str).unwrap_or_default();
                let body = json!({"hex": hex});
                let response = self
                    .client
                    .post(format!("{}/api/broadcast", self.base))
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "xcoin-wallet-core")
                    .timeout(timeout)
                    .json(&body)
                    .send()
                    .map_err(|error| {
                        CoreError::Rpc(format!(
                            "cannot reach the explorer at {}: {error}",
                            self.base
                        ))
                    })?;
                let status = response.status();
                let result: Value = response.json().map_err(|error| {
                    CoreError::Rpc(format!("broadcast returned invalid JSON: {error}"))
                })?;
                if !status.is_success() {
                    let reason = result
                        .get("reason")
                        .and_then(Value::as_str)
                        .or_else(|| result.get("error").and_then(Value::as_str))
                        .unwrap_or("broadcast failed");
                    return Err(CoreError::Rpc(format!("broadcast rejected: {reason}")));
                }
                Ok(result
                    .get("txid")
                    .cloned()
                    .unwrap_or(Value::String(String::new())))
            }
            _ => Err(CoreError::Rpc(format!(
                "`{method}` is not available through the explorer backend"
            ))),
        }
    }
}
