//! Fetching programs and their loader state from a Solana RPC endpoint.
//!
//! The transport is a trait so the account-layout logic can be tested
//! against canned responses without a network.

use std::io::Read;
use std::time::Duration;

use base64::Engine;
use serde_json::{json, Value};

use crate::detect::is_on_curve;
use crate::known::{self, LOADER_UPGRADEABLE, LOADER_V1, LOADER_V2, LOADER_V4, SYSTEM_PROGRAM};
use crate::model::{Finding, Label, Report, Severity};

/// Largest RPC response accepted. A full-size program is about 14 MB as base64.
const MAX_RESPONSE: u64 = 64 * 1024 * 1024;

pub trait Transport {
    fn post(&self, url: &str, body: &str) -> Result<String, String>;
}

pub struct Http {
    agent: ureq::Agent,
}

impl Http {
    pub fn new() -> Http {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(60))
            .try_proxy_from_env(true)
            .build();
        Http { agent }
    }
}

impl Default for Http {
    fn default() -> Self {
        Http::new()
    }
}

impl Transport for Http {
    fn post(&self, url: &str, body: &str) -> Result<String, String> {
        let mut last = String::new();
        for attempt in 0..4u32 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(800 * 2u64.pow(attempt)));
            }
            match self.agent.post(url).set("content-type", "application/json").send_string(body) {
                Ok(resp) => {
                    let mut s = String::new();
                    resp.into_reader()
                        .take(MAX_RESPONSE)
                        .read_to_string(&mut s)
                        .map_err(|e| format!("reading response: {e}"))?;
                    return Ok(s);
                }
                // Rate limited or a server hiccup: back off and retry.
                Err(ureq::Error::Status(code, _)) if code == 429 || code >= 500 => {
                    last = format!("HTTP {code}");
                }
                Err(ureq::Error::Status(code, _)) => return Err(format!("HTTP {code}")),
                Err(e) => last = e.to_string(),
            }
        }
        Err(last)
    }
}

pub struct Account {
    pub owner: String,
    pub executable: bool,
    pub data: Vec<u8>,
}

pub struct Rpc<T: Transport> {
    pub url: String,
    pub transport: T,
    pub delay: Duration,
}

fn parse_account(v: &Value) -> Result<Option<Account>, String> {
    if v.is_null() {
        return Ok(None);
    }
    let owner = v["owner"].as_str().ok_or("account has no owner")?.to_string();
    let executable = v["executable"].as_bool().unwrap_or(false);
    let data = match v["data"][0].as_str() {
        Some(b64) => base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| format!("bad base64 in account data: {e}"))?,
        None => Vec::new(),
    };
    Ok(Some(Account { owner, executable, data }))
}

impl<T: Transport> Rpc<T> {
    pub fn new(url: &str, transport: T, delay: Duration) -> Rpc<T> {
        Rpc { url: url.to_string(), transport, delay }
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let text = self.transport.post(&self.url, &body)?;
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("RPC returned invalid JSON: {e}"))?;
        if let Some(err) = v.get("error") {
            return Err(format!("RPC error: {}", err["message"].as_str().unwrap_or("unknown")));
        }
        Ok(v["result"]["value"].clone())
    }

    pub fn get_account(&self, address: &str) -> Result<Option<Account>, String> {
        let v = self.call("getAccountInfo", json!([address, {"encoding": "base64", "commitment": "confirmed"}]))?;
        parse_account(&v)
    }

    /// Owner and executable flag only; account data is not downloaded.
    pub fn get_owners(&self, addresses: &[String]) -> Result<Vec<Option<Account>>, String> {
        let mut out = Vec::with_capacity(addresses.len());
        for batch in addresses.chunks(100) {
            let v = self.call(
                "getMultipleAccounts",
                json!([batch, {"encoding": "base64", "commitment": "confirmed", "dataSlice": {"offset": 0, "length": 0}}]),
            )?;
            let arr = v.as_array().ok_or("getMultipleAccounts did not return a list")?;
            if arr.len() != batch.len() {
                return Err("getMultipleAccounts returned the wrong number of accounts".into());
            }
            for a in arr {
                out.push(parse_account(a)?);
            }
        }
        Ok(out)
    }
}

pub struct ProgramInfo {
    pub elf: Vec<u8>,
    pub loader: String,
    pub upgradeable: bool,
    pub upgrade_authority: Option<String>,
    pub authority_kind: String,
    pub last_deploy_slot: Option<u64>,
}

fn key_at(data: &[u8], off: usize) -> Option<[u8; 32]> {
    data.get(off..off.checked_add(32)?)?.try_into().ok()
}

fn u64_at(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(off..off.checked_add(8)?)?.try_into().ok()?))
}

/// `single key` if a private key can exist for the address, otherwise
/// `program-controlled` (a derived address: multisig vault, governance, ...).
pub fn authority_kind(authority: &[u8; 32]) -> &'static str {
    if is_on_curve(authority) {
        "single key"
    } else {
        "program-controlled"
    }
}

/// Download a program and read who can change it.
pub fn fetch_program<T: Transport>(rpc: &Rpc<T>, program_id: &str) -> Result<ProgramInfo, String> {
    let acct = rpc.get_account(program_id)?.ok_or("account not found")?;
    if !acct.executable {
        return Err("not a program (account is not executable)".into());
    }
    match acct.owner.as_str() {
        LOADER_UPGRADEABLE => {
            // Program account: u32 tag (2) then the address of the program data.
            if acct.data.len() < 36 || acct.data[..4] != [2, 0, 0, 0] {
                return Err("unexpected upgradeable program account layout".into());
            }
            let pd_addr = known::encode_b58(&key_at(&acct.data, 4).ok_or("short program account")?);
            let pd = rpc.get_account(&pd_addr)?.ok_or("program data account not found")?;
            // Program data: u32 tag (3), u64 slot, Option<Pubkey>, then the ELF at byte 45.
            if pd.data.len() < 45 || pd.data[..4] != [3, 0, 0, 0] {
                return Err("unexpected program data account layout".into());
            }
            let slot = u64_at(&pd.data, 4);
            let authority = if pd.data[12] == 1 { key_at(&pd.data, 13) } else { None };
            Ok(ProgramInfo {
                elf: pd.data[45..].to_vec(),
                loader: "upgradeable loader".into(),
                upgradeable: authority.is_some(),
                authority_kind: authority.as_ref().map(authority_kind).unwrap_or("none").into(),
                upgrade_authority: authority.as_ref().map(known::encode_b58),
                last_deploy_slot: slot,
            })
        }
        LOADER_V2 | LOADER_V1 => Ok(ProgramInfo {
            elf: acct.data,
            loader: if acct.owner == LOADER_V2 { "loader v2".into() } else { "loader v1".into() },
            upgradeable: false,
            upgrade_authority: None,
            authority_kind: "none".into(),
            last_deploy_slot: None,
        }),
        LOADER_V4 => {
            // u64 slot, 32-byte authority (or next version), u64 status, then the ELF.
            if acct.data.len() < 48 {
                return Err("unexpected loader v4 account layout".into());
            }
            let slot = u64_at(&acct.data, 0);
            let status = u64_at(&acct.data, 40).unwrap_or(0);
            let finalized = status == 2;
            let authority = if finalized { None } else { key_at(&acct.data, 8) };
            Ok(ProgramInfo {
                elf: acct.data[48..].to_vec(),
                loader: "loader v4".into(),
                upgradeable: !finalized,
                authority_kind: authority.as_ref().map(authority_kind).unwrap_or("none").into(),
                upgrade_authority: authority.as_ref().map(known::encode_b58),
                last_deploy_slot: slot,
            })
        }
        other => Err(format!("owned by {other}, which is not a known program loader")),
    }
}

/// Look up the on-curve embedded addresses of every report and say what each is.
/// An embedded wallet address becomes a `review` finding.
pub fn resolve_embedded_keys<T: Transport>(rpc: &Rpc<T>, reports: &mut [Report]) -> Result<(), String> {
    let mut wanted: Vec<String> = Vec::new();
    for r in reports.iter() {
        for k in r.embedded_keys.iter().filter(|k| k.on_curve) {
            if !wanted.contains(&k.address) {
                wanted.push(k.address.clone());
            }
        }
    }
    if wanted.is_empty() {
        return Ok(());
    }
    let accounts = rpc.get_owners(&wanted)?;
    let kind = |addr: &str| -> String {
        let i = wanted.iter().position(|w| w == addr).unwrap();
        match &accounts[i] {
            None => "not found".into(),
            Some(a) if a.executable => "program".into(),
            Some(a) if a.owner == SYSTEM_PROGRAM => "wallet".into(),
            Some(a) => format!("data account (owner {})", a.owner),
        }
    };
    for r in reports.iter_mut() {
        let mut wallets: Vec<String> = Vec::new();
        let mut checked = 0;
        let mut reach = None;
        for k in r.embedded_keys.iter_mut().filter(|k| k.on_curve) {
            let what = kind(&k.address);
            if what == "wallet" {
                wallets.push(format!("{} ({})", k.address, k.usage));
                if k.usage.starts_with("compared") {
                    checked += 1;
                }
                reach = reach.max(k.reach);
            }
            k.resolved = Some(what);
        }
        if !wallets.is_empty() {
            let role = if checked == wallets.len() {
                "The program compares an account against it, which is the shape of an authority check, so that authority would be a single Ed25519 key."
            } else if checked == 0 {
                "The program only writes it out, as it would for a payment destination or a call argument, so it is less likely to be an authority."
            } else {
                "Where the program compares an account against one, that is the shape of an authority check, and the authority would be a single Ed25519 key."
            };
            let reach_note = crate::detect::reach_note(reach, None);
            r.findings.push(Finding {
                signal: "embedded-wallet-key".into(),
                severity: Severity::Review,
                label: Label::ForgeableAuthority,
                detail: format!(
                    "Hardcoded wallet {}: {}. {}{}",
                    if wallets.len() == 1 { "address" } else { "addresses" },
                    wallets.join(", "),
                    role,
                    reach_note
                ),
                count: wallets.len(),
                reach,
                depth: None,
            });
            r.findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.signal.cmp(&b.signal)));
            if r.rating != crate::model::Rating::Error {
                r.rating = crate::detect::rate(&r.findings);
            }
        }
    }
    Ok(())
}
