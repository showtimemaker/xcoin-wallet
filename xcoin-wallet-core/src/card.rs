use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use pcsc::{Context, Protocols, ReaderState, Scope, ShareMode, State};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CoreError;

pub const FACTOR_LEN: usize = 32;
pub const CARD_FILE: u8 = 0x03;
pub const FACTOR_OFFSET: u32 = 0;
pub const KEY_APP_MASTER: u8 = 0;
pub const KEY_READ: u8 = 2;
pub const KEY_WRITE: u8 = 3;
pub const FACTORY_KEY: [u8; 16] = [0u8; 16];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CardAuthRecord {
    pub version: u8,
    pub uid: String,
    pub family: String,
    pub label: Option<String>,
    pub read_key_no: u8,
    pub read_key: Zeroizing<String>,
    pub master_key: Option<Zeroizing<String>>,
    pub write_key: Option<Zeroizing<String>>,
    pub created: Option<String>,
    pub permanent: bool,
    pub state: String,
}

#[derive(Debug, Clone)]
pub struct CardResponse {
    pub data: Vec<u8>,
    pub sw1: u8,
    pub sw2: u8,
}

impl CardResponse {
    pub fn is_success(&self) -> bool {
        self.sw1 == 0x91 && self.sw2 == 0x00 || self.sw1 == 0x90 && self.sw2 == 0x00
    }
}

pub trait CardTransport {
    fn wait_for_card(&mut self, timeout: Duration) -> Result<(), CoreError>;
    fn transmit(&mut self, apdu: &[u8]) -> Result<CardResponse, CoreError>;
    fn close(&mut self);
}

pub struct PcscTransport {
    context: Option<Context>,
    card: Option<pcsc::Card>,
    reader: Option<CString>,
}

impl PcscTransport {
    pub fn new() -> Result<Self, CoreError> {
        let context = Context::establish(Scope::User)
            .map_err(|error| CoreError::Card(format!("failed to access PC/SC: {error}")))?;
        Ok(PcscTransport {
            context: Some(context),
            card: None,
            reader: None,
        })
    }
}

impl CardTransport for PcscTransport {
    fn wait_for_card(&mut self, timeout: Duration) -> Result<(), CoreError> {
        let context = self
            .context
            .as_ref()
            .ok_or_else(|| CoreError::Card("PC/SC context is unavailable".to_string()))?;
        let readers = context
            .list_readers_owned()
            .map_err(|error| CoreError::Card(format!("failed to list PC/SC readers: {error}")))?;
        let reader = readers
            .into_iter()
            .find(|name| name.to_string_lossy().to_uppercase().contains("PICC"))
            .or_else(|| {
                let context = self.context.as_ref()?;
                context
                    .list_readers_owned()
                    .ok()
                    .and_then(|readers| readers.into_iter().next())
            })
            .ok_or_else(|| {
                CoreError::Card("no PC/SC reader found; plug in the card reader".to_string())
            })?;

        let mut state = ReaderState::new(reader.clone(), State::UNAWARE);
        context
            .get_status_change(timeout, std::slice::from_mut(&mut state))
            .map_err(|error| {
                CoreError::Card(format!(
                    "no card presented in time or reader wait failed: {error}"
                ))
            })?;
        if !state.event_state().contains(State::PRESENT) {
            return Err(CoreError::Card("no card presented in time".to_string()));
        }
        let card = context
            .connect(&reader, ShareMode::Shared, Protocols::T0 | Protocols::T1)
            .map_err(|error| CoreError::Card(format!("failed to connect to card: {error}")))?;
        self.card = Some(card);
        self.reader = Some(reader);
        Ok(())
    }

    fn transmit(&mut self, apdu: &[u8]) -> Result<CardResponse, CoreError> {
        let card = self
            .card
            .as_ref()
            .ok_or_else(|| CoreError::Card("no card connection".to_string()))?;
        let mut receive = vec![0u8; 4096];
        let response = card
            .transmit(apdu, &mut receive)
            .map_err(|error| CoreError::Card(format!("card APDU transmit failed: {error}")))?;
        if response.len() < 2 {
            return Err(CoreError::Card(
                "card response is missing status bytes".to_string(),
            ));
        }
        let split = response.len() - 2;
        Ok(CardResponse {
            data: response[..split].to_vec(),
            sw1: response[split],
            sw2: response[split + 1],
        })
    }

    fn close(&mut self) {
        self.card = None;
    }
}

pub trait CardKeyStore {
    fn exists(&self, uid: &str) -> bool;
    fn load(&self, uid: &str) -> Result<CardAuthRecord, CoreError>;
    fn save(&mut self, record: &CardAuthRecord) -> Result<(), CoreError>;
    fn update(
        &mut self,
        uid: &str,
        updates: &HashMap<String, Option<String>>,
    ) -> Result<CardAuthRecord, CoreError>;
}

pub struct AuthFileStore {
    directory: PathBuf,
}

impl AuthFileStore {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        AuthFileStore {
            directory: directory.into(),
        }
    }

    fn path(&self, uid: &str) -> PathBuf {
        self.directory.join(format!("card-{uid}.auth"))
    }
}

impl CardKeyStore for AuthFileStore {
    fn exists(&self, uid: &str) -> bool {
        self.path(uid).exists()
    }

    fn load(&self, uid: &str) -> Result<CardAuthRecord, CoreError> {
        let path = self.path(uid);
        let text = fs::read_to_string(&path).map_err(|_| {
            CoreError::Card(format!(
                "card {uid} is not provisioned for this wallet (no {})",
                path.file_name().unwrap_or_default().to_string_lossy()
            ))
        })?;
        serde_json::from_str(&text).map_err(|error| {
            CoreError::Card(format!(
                "invalid card auth file {}: {error}",
                path.display()
            ))
        })
    }

    fn save(&mut self, record: &CardAuthRecord) -> Result<(), CoreError> {
        if self.exists(&record.uid) {
            return Err(CoreError::Card(format!(
                "card {} is already provisioned",
                record.uid
            )));
        }
        fs::create_dir_all(&self.directory).map_err(CoreError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.directory, fs::Permissions::from_mode(0o700))
                .map_err(CoreError::Io)?;
        }
        let path = self.path(&record.uid);
        let text = serde_json::to_string_pretty(record)?;
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(CoreError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(CoreError::Io)?;
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }

    fn update(
        &mut self,
        uid: &str,
        updates: &HashMap<String, Option<String>>,
    ) -> Result<CardAuthRecord, CoreError> {
        let mut record = self.load(uid)?;
        if let Some(value) = updates.get("permanent") {
            record.permanent = value.as_deref() == Some("true");
        }
        if let Some(value) = updates.get("state") {
            record.state = value.clone().unwrap_or_default();
        }
        if let Some(value) = updates.get("master_key") {
            record.master_key = value.clone().map(Zeroizing::new);
        }
        if let Some(value) = updates.get("write_key") {
            record.write_key = value.clone().map(Zeroizing::new);
        }
        let path = self.path(uid);
        let temporary = path.with_extension("auth.upd");
        let text = serde_json::to_string_pretty(&record)?;
        fs::write(&temporary, text)?;
        fs::rename(&temporary, &path)?;
        Ok(record)
    }
}

pub fn family_of(factor: &[u8]) -> Result<[u8; 8], CoreError> {
    if factor.len() != FACTOR_LEN {
        return Err(CoreError::Card(
            "card factor must contain exactly 32 bytes".to_string(),
        ));
    }
    use sha2::{Digest, Sha256};
    let mut input = b"xcoin-mmm-family".to_vec();
    input.extend_from_slice(factor);
    let digest = Sha256::digest(&input);
    let mut family = [0u8; 8];
    family.copy_from_slice(&digest[..8]);
    Ok(family)
}

fn aes_ecb_encrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new_from_slice(key).expect("AES-128 key is 16 bytes");
    let mut output = *block;
    cipher.encrypt_block((&mut output).into());
    output
}

fn aes_ecb_decrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new_from_slice(key).expect("AES-128 key is 16 bytes");
    let mut output = *block;
    cipher.decrypt_block((&mut output).into());
    output
}

fn aes_cbc_encrypt(key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let mut previous = *iv;
    let mut output = Vec::with_capacity(plaintext.len());
    for chunk in plaintext.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        for i in 0..16 {
            block[i] ^= previous[i];
        }
        previous = aes_ecb_encrypt(key, &block);
        output.extend_from_slice(&previous);
    }
    output
}

fn aes_cbc_decrypt(key: &[u8; 16], iv: &[u8; 16], ciphertext: &[u8]) -> Vec<u8> {
    let mut previous = *iv;
    let mut output = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks(16) {
        if chunk.len() != 16 {
            break;
        }
        let block = aes_ecb_decrypt(key, &chunk.try_into().unwrap());
        let mut plaintext = block;
        for i in 0..16 {
            plaintext[i] ^= previous[i];
        }
        previous.copy_from_slice(chunk);
        output.extend_from_slice(&plaintext);
    }
    output
}

fn dbl_aes_block(block: &[u8; 16]) -> [u8; 16] {
    let msb = block[0] & 0x80;
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        let value = block[i];
        out[i] = (value << 1) | carry;
        carry = value >> 7;
    }
    if msb != 0 {
        out[15] ^= 0x87;
    }
    out
}

fn cmac(key: &[u8; 16], input: &[u8]) -> [u8; 16] {
    let l = aes_ecb_encrypt(key, &[0u8; 16]);
    let k1 = dbl_aes_block(&l);
    let k2 = dbl_aes_block(&k1);
    let mut padded: Vec<u8>;
    let mut last_key = &k1;
    if !input.is_empty() && input.len().is_multiple_of(16) {
        padded = input.to_vec();
    } else {
        padded = input.to_vec();
        padded.push(0x80);
        while !padded.len().is_multiple_of(16) {
            padded.push(0);
        }
        last_key = &k2;
    }
    if padded.is_empty() {
        padded = vec![0x80];
        while !padded.len().is_multiple_of(16) {
            padded.push(0);
        }
        last_key = &k2;
    }
    let mut previous = [0u8; 16];
    for (index, chunk) in padded.chunks(16).enumerate() {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        for i in 0..16 {
            block[i] ^= previous[i];
        }
        if index + 1 == padded.len() / 16 {
            for i in 0..16 {
                block[i] ^= last_key[i];
            }
        }
        previous = aes_ecb_encrypt(key, &block);
    }
    previous
}

fn mac_t(full: &[u8; 16]) -> [u8; 8] {
    let mut output = [0u8; 8];
    for i in 0..8 {
        output[i] = full[1 + i * 2];
    }
    output
}

fn pad80(mut data: Vec<u8>) -> Vec<u8> {
    let padding = 16 - (data.len() % 16);
    if padding == 16 {
        data.push(0x80);
        data.extend(std::iter::repeat_n(0u8, 15));
    } else {
        data.push(0x80);
        data.extend(std::iter::repeat_n(0u8, padding - 1));
    }
    data
}

fn desfire_crc32(data: &[u8]) -> [u8; 4] {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    (!crc).to_le_bytes()
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CardFactor {
    bytes: Vec<u8>,
}

impl CardFactor {
    pub fn generate() -> Self {
        let mut bytes = vec![0u8; FACTOR_LEN];
        rand::thread_rng().fill_bytes(&mut bytes);
        CardFactor { bytes }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() != FACTOR_LEN {
            return Err(CoreError::Card(
                "card factor must contain exactly 32 bytes".to_string(),
            ));
        }
        Ok(CardFactor {
            bytes: bytes.to_vec(),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub struct Ntag424 {
    transport: Box<dyn CardTransport>,
    enc_key: Option<Zeroizing<[u8; 16]>>,
    mac_key: Option<Zeroizing<[u8; 16]>>,
    ti: Option<[u8; 4]>,
    counter: u16,
    authenticated: bool,
}

impl Ntag424 {
    pub fn new(transport: Box<dyn CardTransport>) -> Result<Self, CoreError> {
        let mut card = Ntag424 {
            transport,
            enc_key: None,
            mac_key: None,
            ti: None,
            counter: 0,
            authenticated: false,
        };
        card.select_application()?;
        Ok(card)
    }

    pub fn from_transport(mut transport: Box<dyn CardTransport>) -> Result<Self, CoreError> {
        transport.wait_for_card(Duration::from_secs(60))?;
        Self::new(transport)
    }

    fn reset(&mut self) {
        self.enc_key = None;
        self.mac_key = None;
        self.ti = None;
        self.counter = 0;
        self.authenticated = false;
    }

    fn native(&mut self, command: u8, data: &[u8]) -> Result<(Vec<u8>, u8), CoreError> {
        let mut apdu = vec![0x90, command, 0x00, 0x00];
        if !data.is_empty() {
            apdu.push(data.len() as u8);
            apdu.extend_from_slice(data);
        }
        apdu.push(0x00);
        let response = self.transport.transmit(&apdu)?;
        if response.sw1 != 0x91 {
            return Err(CoreError::Card(format!(
                "card command {command:02X} failed: SW={:02X}{:02X}",
                response.sw1, response.sw2
            )));
        }
        Ok((response.data, response.sw2))
    }

    pub fn uid(&mut self) -> Result<[u8; 7], CoreError> {
        let response = self.transport.transmit(&[0xff, 0xca, 0x00, 0x00, 0x00])?;
        if response.sw1 != 0x90 || response.sw2 != 0x00 {
            return Err(CoreError::Card("could not read card UID".to_string()));
        }
        if response.data.len() != 7 {
            return Err(CoreError::Card(
                "card UID length is not 7 bytes".to_string(),
            ));
        }
        let mut uid = [0u8; 7];
        uid.copy_from_slice(&response.data);
        Ok(uid)
    }

    pub fn select_application(&mut self) -> Result<(), CoreError> {
        let apdu = vec![
            0x00, 0xa4, 0x04, 0x0c, 0x07, 0xd2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00,
        ];
        let response = self.transport.transmit(&apdu)?;
        if response.sw1 != 0x90 || response.sw2 != 0x00 {
            return Err(CoreError::Card(format!(
                "select application failed: {:02X}{:02X}",
                response.sw1, response.sw2
            )));
        }
        Ok(())
    }

    pub fn authenticate_ev2(&mut self, key_no: u8, key: &[u8]) -> Result<(), CoreError> {
        if key.len() != 16 {
            return Err(CoreError::Card(
                "EV2 key must contain exactly 16 bytes".to_string(),
            ));
        }
        self.reset();
        let (rnd_b_encrypted, status) = self.native(0x71, &[key_no, 0x00])?;
        if status != 0xAF || rnd_b_encrypted.len() != 16 {
            return Err(CoreError::Card(format!(
                "authentication part 1 rejected (key {key_no})"
            )));
        }
        let key: [u8; 16] = key.try_into().unwrap();
        let rnd_b = aes_ecb_decrypt(&key, &rnd_b_encrypted.try_into().unwrap());

        let mut rnd_a = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut rnd_a);
        let mut proof_input = [0u8; 32];
        proof_input[..16].copy_from_slice(&rnd_a);
        proof_input[16..31].copy_from_slice(&rnd_b[1..]);
        proof_input[31..32].copy_from_slice(&rnd_b[..1]);
        let proof_ciphertext = aes_cbc_encrypt(&key, &[0u8; 16], &proof_input);
        let (response, status) = self.native(0xaf, &proof_ciphertext)?;
        if status != 0x00 || response.len() != 32 {
            return Err(CoreError::Card(
                "authentication part 2 rejected".to_string(),
            ));
        }
        let plain = aes_cbc_decrypt(&key, &[0u8; 16], &response);
        let mut expected_proof = Vec::with_capacity(16);
        expected_proof.extend_from_slice(&rnd_a[1..]);
        expected_proof.extend_from_slice(&rnd_a[..1]);
        if plain.len() != 32 || plain[4..20] != expected_proof {
            return Err(CoreError::Card(
                "card failed RndA proof — not a genuine session".to_string(),
            ));
        }

        let ti = [plain[0], plain[1], plain[2], plain[3]];
        let mut sv1 = [0u8; 32];
        sv1[..6].copy_from_slice(b"\xA5\x5A\x00\x01\x00\x80");
        sv1[6..8].copy_from_slice(&rnd_a[..2]);
        for i in 0..6 {
            sv1[8 + i] = rnd_a[2 + i] ^ rnd_b[i];
        }
        sv1[14..24].copy_from_slice(&rnd_b[6..16]);
        sv1[24..32].copy_from_slice(&rnd_a[8..16]);
        let enc_key = cmac(&key, &sv1);

        let mut sv2 = sv1;
        sv2[..6].copy_from_slice(b"\x5A\xA5\x00\x01\x00\x80");
        let mac_key = cmac(&key, &sv2);

        self.enc_key = Some(Zeroizing::new(enc_key));
        self.mac_key = Some(Zeroizing::new(mac_key));
        self.ti = Some(ti);
        self.counter = 0;
        self.authenticated = true;
        Ok(())
    }

    fn command_iv(&self) -> [u8; 16] {
        let enc_key = self.enc_key.as_ref().unwrap();
        let mut iv_input = [0u8; 16];
        iv_input[..2].copy_from_slice(b"\xA5\x5A");
        iv_input[2..6].copy_from_slice(&self.ti.unwrap());
        iv_input[6..8].copy_from_slice(&self.counter.to_le_bytes());
        aes_ecb_encrypt(enc_key, &iv_input)
    }

    fn response_iv(&self) -> [u8; 16] {
        let enc_key = self.enc_key.as_ref().unwrap();
        let mut iv_input = [0u8; 16];
        iv_input[..2].copy_from_slice(b"\x5A\xA5");
        iv_input[2..6].copy_from_slice(&self.ti.unwrap());
        iv_input[6..8].copy_from_slice(&self.counter.to_le_bytes());
        aes_ecb_encrypt(enc_key, &iv_input)
    }

    fn full(
        &mut self,
        command: u8,
        header: &[u8],
        plaintext: Option<&[u8]>,
    ) -> Result<Vec<u8>, CoreError> {
        if !self.authenticated {
            return Err(CoreError::Card("card is not authenticated".to_string()));
        }
        let enc_key = self.enc_key.as_ref().unwrap().clone();
        let mac_key = self.mac_key.as_ref().unwrap().clone();
        let encrypted = match plaintext {
            Some(plaintext) => {
                aes_cbc_encrypt(&enc_key, &self.command_iv(), &pad80(plaintext.to_vec()))
            }
            None => Vec::new(),
        };
        let mut mac_input = vec![command];
        mac_input.extend_from_slice(&self.counter.to_le_bytes());
        mac_input.extend_from_slice(&self.ti.unwrap());
        mac_input.extend_from_slice(header);
        mac_input.extend_from_slice(&encrypted);
        let mac = mac_t(&cmac(&mac_key, &mac_input));

        let mut apdu = vec![0x90, command, 0x00, 0x00];
        let mut data = Vec::new();
        data.extend_from_slice(header);
        data.extend_from_slice(&encrypted);
        data.extend_from_slice(&mac);
        apdu.push(data.len() as u8);
        apdu.extend_from_slice(&data);
        apdu.push(0x00);
        let response = self.transport.transmit(&apdu)?;
        if response.sw1 != 0x91 || response.sw2 != 0x00 {
            return Err(CoreError::Card(format!(
                "card command {command:02X} rejected: {:02X}{:02X}",
                response.sw1, response.sw2
            )));
        }
        self.counter = self.counter.wrapping_add(1);
        if response.data.len() < 8 {
            return Err(CoreError::Card("card response missing MAC".to_string()));
        }
        let body = &response.data[..response.data.len() - 8];
        let response_mac = &response.data[response.data.len() - 8..];
        let mut mac_input = vec![0];
        mac_input.extend_from_slice(&self.counter.to_le_bytes());
        mac_input.extend_from_slice(&self.ti.unwrap());
        mac_input.extend_from_slice(body);
        let expected = mac_t(&cmac(&mac_key, &mac_input));
        if response_mac != expected {
            return Err(CoreError::Card(
                "card response MAC mismatch — possible tampering".to_string(),
            ));
        }
        if body.is_empty() {
            Ok(Vec::new())
        } else {
            Ok(aes_cbc_decrypt(&enc_key, &self.response_iv(), body))
        }
    }

    pub fn read_full(
        &mut self,
        file_no: u8,
        offset: u32,
        length: u32,
    ) -> Result<Vec<u8>, CoreError> {
        let mut header = vec![file_no];
        header.extend_from_slice(&offset.to_le_bytes()[..3]);
        header.extend_from_slice(&length.to_le_bytes()[..3]);
        let plaintext = self.full(0xad, &header, None)?;
        Ok(plaintext.into_iter().take(length as usize).collect())
    }

    pub fn write_full(&mut self, file_no: u8, offset: u32, data: &[u8]) -> Result<(), CoreError> {
        let mut header = vec![file_no];
        header.extend_from_slice(&offset.to_le_bytes()[..3]);
        header.extend_from_slice(&(data.len() as u32).to_le_bytes()[..3]);
        self.full(0x8d, &header, Some(data))?;
        Ok(())
    }

    pub fn change_key_diff(
        &mut self,
        key_no: u8,
        new_key: &[u8],
        old_key: &[u8],
        key_version: u8,
    ) -> Result<(), CoreError> {
        if new_key.len() != 16 || old_key.len() != 16 {
            return Err(CoreError::Card(
                "NTAG 424 keys must contain exactly 16 bytes".to_string(),
            ));
        }
        if !self.authenticated {
            return Err(CoreError::Card("card is not authenticated".to_string()));
        }
        let mut xored = [0u8; 16];
        for i in 0..16 {
            xored[i] = new_key[i] ^ old_key[i];
        }
        let mut plaintext = Vec::with_capacity(21);
        plaintext.extend_from_slice(&xored);
        plaintext.push(key_version);
        plaintext.extend_from_slice(&desfire_crc32(new_key));
        let padded = pad80(plaintext);

        let enc_key = self.enc_key.as_ref().unwrap().clone();
        let mac_key = self.mac_key.as_ref().unwrap().clone();
        let encrypted = aes_cbc_encrypt(&enc_key, &self.command_iv(), &padded);
        let mut mac_input = vec![0xc4];
        mac_input.extend_from_slice(&self.counter.to_le_bytes());
        mac_input.extend_from_slice(&self.ti.unwrap());
        mac_input.extend_from_slice(&[key_no]);
        mac_input.extend_from_slice(&encrypted);
        let mac = mac_t(&cmac(&mac_key, &mac_input));
        let mut apdu = vec![0x90, 0xc4, 0x00, 0x00];
        let mut data = vec![key_no];
        data.extend_from_slice(&encrypted);
        data.extend_from_slice(&mac);
        apdu.push(data.len() as u8);
        apdu.extend_from_slice(&data);
        apdu.push(0x00);
        let response = self.transport.transmit(&apdu)?;
        if response.sw1 != 0x91 || response.sw2 != 0x00 {
            return Err(CoreError::Card(format!(
                "ChangeKey (diff) key {key_no} failed"
            )));
        }
        self.counter = self.counter.wrapping_add(1);
        if !response.data.is_empty() {
            let mut mac_input = vec![0];
            mac_input.extend_from_slice(&self.counter.to_le_bytes());
            mac_input.extend_from_slice(&self.ti.unwrap());
            let expected = mac_t(&cmac(&mac_key, &mac_input));
            if response.data.as_slice() != expected {
                return Err(CoreError::Card(
                    "ChangeKey response MAC mismatch".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub fn change_key_same(
        &mut self,
        key_no: u8,
        new_key: &[u8],
        key_version: u8,
    ) -> Result<(), CoreError> {
        if new_key.len() != 16 {
            return Err(CoreError::Card(
                "NTAG 424 key must contain exactly 16 bytes".to_string(),
            ));
        }
        if !self.authenticated {
            return Err(CoreError::Card("card is not authenticated".to_string()));
        }
        let mut plaintext = [0u8; 32];
        plaintext[..16].copy_from_slice(new_key);
        plaintext[16] = key_version;
        plaintext[17] = 0x80;
        let enc_key = self.enc_key.as_ref().unwrap().clone();
        let mac_key = self.mac_key.as_ref().unwrap().clone();
        let encrypted = aes_cbc_encrypt(&enc_key, &self.command_iv(), &plaintext);
        let mut mac_input = vec![0xc4];
        mac_input.extend_from_slice(&self.counter.to_le_bytes());
        mac_input.extend_from_slice(&self.ti.unwrap());
        mac_input.extend_from_slice(&[key_no]);
        mac_input.extend_from_slice(&encrypted);
        let mac = mac_t(&cmac(&mac_key, &mac_input));
        let mut apdu = vec![0x90, 0xc4, 0x00, 0x00];
        let mut data = vec![key_no];
        data.extend_from_slice(&encrypted);
        data.extend_from_slice(&mac);
        apdu.push(data.len() as u8);
        apdu.extend_from_slice(&data);
        apdu.push(0x00);
        let response = self.transport.transmit(&apdu)?;
        if response.sw1 != 0x91 || response.sw2 != 0x00 {
            return Err(CoreError::Card(format!("ChangeKey key {key_no} failed")));
        }
        self.reset();
        Ok(())
    }

    pub fn close(mut self) {
        self.transport.close();
        self.reset();
    }
}

pub fn read_card_factor(
    transport: Box<dyn CardTransport>,
    store: &dyn CardKeyStore,
) -> Result<(CardFactor, CardAuthRecord), CoreError> {
    let mut card = Ntag424::from_transport(transport)?;
    let uid = card
        .uid()?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let record = store.load(&uid)?;
    let read_key = hex::decode(record.read_key.as_str()).map_err(|_| {
        CoreError::Card("card auth record contains an invalid read key".to_string())
    })?;
    card.authenticate_ev2(record.read_key_no, &read_key)?;
    let factor_bytes = card.read_full(CARD_FILE, FACTOR_OFFSET, FACTOR_LEN as u32)?;
    let factor = CardFactor::from_bytes(&factor_bytes)?;
    Ok((factor, record))
}

pub fn provision_card(
    transport: Box<dyn CardTransport>,
    factor: &CardFactor,
    family: [u8; 8],
    label: &str,
    store: &mut dyn CardKeyStore,
) -> Result<CardAuthRecord, CoreError> {
    let mut card = Ntag424::from_transport(transport)?;
    let uid_bytes = card.uid()?;
    let uid = uid_bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if store.exists(&uid) {
        return Err(CoreError::Card(format!(
            "card {uid} is already provisioned"
        )));
    }

    for key_no in [KEY_APP_MASTER, KEY_READ, KEY_WRITE] {
        if card.authenticate_ev2(key_no, &FACTORY_KEY).is_err() {
            return Err(CoreError::Card(format!(
                "card {uid} is not blank (its keys were changed)"
            )));
        }
    }

    card.authenticate_ev2(KEY_WRITE, &FACTORY_KEY)?;
    card.write_full(CARD_FILE, FACTOR_OFFSET, factor.as_bytes())?;
    card.authenticate_ev2(KEY_READ, &FACTORY_KEY)?;
    let verified = card.read_full(CARD_FILE, FACTOR_OFFSET, FACTOR_LEN as u32)?;
    if verified.as_slice() != factor.as_bytes() {
        return Err(CoreError::Card(
            "factor write/verify failed with factory keys".to_string(),
        ));
    }

    let mut read_key = Zeroizing::new([0u8; 16]);
    let mut write_key = Zeroizing::new([0u8; 16]);
    let mut master_key = Zeroizing::new([0u8; 16]);
    rand::thread_rng().fill_bytes(read_key.as_mut());
    rand::thread_rng().fill_bytes(write_key.as_mut());
    rand::thread_rng().fill_bytes(master_key.as_mut());

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs().to_string());
    let record = CardAuthRecord {
        version: 3,
        uid: uid.clone(),
        family: hex::encode(family),
        label: Some(label.to_string()),
        read_key_no: KEY_READ,
        read_key: Zeroizing::new(hex::encode(read_key.as_slice())),
        master_key: Some(Zeroizing::new(hex::encode(master_key.as_slice()))),
        write_key: Some(Zeroizing::new(hex::encode(write_key.as_slice()))),
        created: now,
        permanent: false,
        state: "factor_written".to_string(),
    };
    store.save(&record)?;

    card.authenticate_ev2(KEY_APP_MASTER, &FACTORY_KEY)?;
    card.change_key_diff(KEY_READ, read_key.as_slice(), &FACTORY_KEY, 1)?;
    card.change_key_diff(KEY_WRITE, write_key.as_slice(), &FACTORY_KEY, 1)?;
    card.change_key_same(KEY_APP_MASTER, master_key.as_slice(), 1)?;

    card.authenticate_ev2(KEY_READ, read_key.as_slice())?;
    let verified = card.read_full(CARD_FILE, FACTOR_OFFSET, FACTOR_LEN as u32)?;
    if verified.as_slice() != factor.as_bytes() {
        return Err(CoreError::Card(
            "verification read failed after key rotation".to_string(),
        ));
    }
    let mut updates = HashMap::new();
    updates.insert("state".to_string(), Some("provisioned".to_string()));
    store.update(&uid, &updates)
}

pub fn make_card_permanent(
    store: &mut dyn CardKeyStore,
    uid: &str,
) -> Result<CardAuthRecord, CoreError> {
    let mut updates = HashMap::new();
    updates.insert("permanent".to_string(), Some("true".to_string()));
    updates.insert("master_key".to_string(), None);
    updates.insert("write_key".to_string(), None);
    store.update(uid, &updates)
}

pub fn factory_reset_card(
    transport: Box<dyn CardTransport>,
    store: &mut dyn CardKeyStore,
) -> Result<CardAuthRecord, CoreError> {
    let mut card = Ntag424::from_transport(transport)?;
    let uid = card
        .uid()?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let record = store.load(&uid)?;
    if record.permanent {
        return Err(CoreError::Card(
            "this card is permanently sealed and cannot be reset".to_string(),
        ));
    }
    let master_key = record
        .master_key
        .as_ref()
        .ok_or_else(|| CoreError::Card("card is sealed or has no factory-reset key".to_string()))?;
    let write_key = record
        .write_key
        .as_ref()
        .ok_or_else(|| CoreError::Card("card is sealed or has no factory-reset key".to_string()))?;

    let master_bytes = hex::decode(master_key.as_str())
        .map_err(|_| CoreError::Card("invalid master key in card auth record".to_string()))?;
    let write_bytes = hex::decode(write_key.as_str())
        .map_err(|_| CoreError::Card("invalid write key in card auth record".to_string()))?;
    if master_bytes.len() != 16 || write_bytes.len() != 16 {
        return Err(CoreError::Card(
            "invalid key length in card auth record".to_string(),
        ));
    }

    card.authenticate_ev2(KEY_WRITE, &write_bytes)?;
    card.write_full(CARD_FILE, FACTOR_OFFSET, &[0u8; FACTOR_LEN])?;

    card.authenticate_ev2(KEY_APP_MASTER, &master_bytes)?;
    let read_key = hex::decode(record.read_key.as_str())
        .map_err(|_| CoreError::Card("invalid read key in card auth record".to_string()))?;
    card.change_key_diff(KEY_READ, &FACTORY_KEY, &read_key, 1)?;
    card.change_key_diff(KEY_WRITE, &FACTORY_KEY, &write_bytes, 1)?;
    card.change_key_same(KEY_APP_MASTER, &FACTORY_KEY, 1)?;

    let mut updates = HashMap::new();
    updates.insert("state".to_string(), Some("reset".to_string()));
    store.update(&uid, &updates)
}

pub fn random_card_factor() -> CardFactor {
    CardFactor::generate()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_family_is_sha256_domain() {
        use sha2::{Digest, Sha256};
        let factor = [0x42u8; 32];
        let mut input = b"xcoin-mmm-family".to_vec();
        input.extend_from_slice(&factor);
        let digest = Sha256::digest(&input);
        let mut expected = [0u8; 8];
        expected.copy_from_slice(&digest[..8]);
        assert_eq!(family_of(&factor).unwrap(), expected);
    }

    #[test]
    fn pad80_matches_card_format() {
        assert_eq!(
            pad80(vec![0u8; 15]),
            vec![0u8; 15]
                .into_iter()
                .chain([0x80].into_iter())
                .collect::<Vec<_>>()
        );
        assert_eq!(pad80(Vec::new()).len(), 16);
        assert_eq!(pad80(vec![0u8; 16]).len(), 32);
    }

    #[test]
    fn aes_cmac_empty_message_matches_nist_vector() {
        let key = [
            0x2bu8, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        assert_eq!(
            hex::encode(cmac(&key, &[])),
            "bb1d6929e95937287fa37d129b756746"
        );
    }
}
