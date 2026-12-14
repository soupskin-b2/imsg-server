//! Minimal zero-codegen protobuf wire codec and verified Tachygram gRPC message schemas.
//!
//! Wire field numbers match `google.internal.communications.instantmessaging.v1.*`
//! verified live against `instantmessaging-pa-jms-us.googleapis.com:443`.

use anyhow::{bail, Result};
use uuid::Uuid;

pub const APP_RCS: &str = "RCS";

pub const ID_TYPE_PHONE_NUMBER: u64 = 1;
pub const ID_TYPE_GROUP_ID: u64 = 2;

pub const MSG_TYPE_GROUP: u64 = 5;
pub const MSG_TYPE_RCS_MESSAGE: u64 = 11;
pub const MSG_TYPE_TACHYGRAM_MESSAGE: u64 = 36;

pub const MSG_CLASS_USER: u64 = 0;
pub const MSG_CLASS_SIGNALING: u64 = 1;
pub const MSG_CLASS_EPHEMERAL: u64 = 2;
pub const MSG_CLASS_STATUS: u64 = 3;
pub const MSG_CLASS_NOTIFY: u64 = 4;

// -----------------------------------------------------------------------------
// Low-level protobuf wire writer & reader

#[derive(Default, Clone)]
pub struct ProtoWriter {
    buf: Vec<u8>,
}

impl ProtoWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    fn write_varint(&mut self, mut v: u64) {
        loop {
            let b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                self.buf.push(b | 0x80);
            } else {
                self.buf.push(b);
                break;
            }
        }
    }

    pub fn varint(&mut self, field: u32, val: u64) {
        self.write_varint(((field as u64) << 3) | 0);
        self.write_varint(val);
    }

    pub fn bytes(&mut self, field: u32, data: &[u8]) {
        self.write_varint(((field as u64) << 3) | 2);
        self.write_varint(data.len() as u64);
        self.buf.extend_from_slice(data);
    }

    pub fn string(&mut self, field: u32, s: &str) {
        self.bytes(field, s.as_bytes());
    }

    pub fn message(&mut self, field: u32, f: impl FnOnce(&mut ProtoWriter)) {
        let mut sub = ProtoWriter::new();
        f(&mut sub);
        self.bytes(field, &sub.buf);
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub enum WireVal<'a> {
    Varint(u64),
    Fixed64(u64),
    Bytes(&'a [u8]),
    Fixed32(u32),
}

pub struct ProtoReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_varint(&mut self) -> Result<u64> {
        let mut res: u64 = 0;
        let mut shift: u32 = 0;
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            res |= ((b & 0x7F) as u64) << shift;
            if (b & 0x80) == 0 {
                return Ok(res);
            }
            shift += 7;
            if shift >= 64 {
                bail!("protobuf varint overflow");
            }
        }
        bail!("unexpected EOF reading protobuf varint");
    }

    pub fn next_field(&mut self) -> Result<Option<(u32, WireVal<'a>)>> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let tag = self.read_varint()?;
        let field = (tag >> 3) as u32;
        let wtype = (tag & 7) as u8;
        let val = match wtype {
            0 => WireVal::Varint(self.read_varint()?),
            1 => {
                if self.pos + 8 > self.data.len() {
                    bail!("unexpected EOF reading fixed64");
                }
                let v = u64::from_le_bytes(self.data[self.pos..self.pos + 8].try_into()?);
                self.pos += 8;
                WireVal::Fixed64(v)
            }
            2 => {
                let len = self.read_varint()? as usize;
                if self.pos + len > self.data.len() {
                    bail!("unexpected EOF reading length-delimited field {}", field);
                }
                let s = &self.data[self.pos..self.pos + len];
                self.pos += len;
                WireVal::Bytes(s)
            }
            5 => {
                if self.pos + 4 > self.data.len() {
                    bail!("unexpected EOF reading fixed32");
                }
                let v = u32::from_le_bytes(self.data[self.pos..self.pos + 4].try_into()?);
                self.pos += 4;
                WireVal::Fixed32(v)
            }
            other => bail!("unsupported protobuf wire type {} on field {}", other, field),
        };
        Ok(Some((field, val)))
    }
}

pub fn decode_auth_token_payload(raw_proto: &[u8]) -> Result<Vec<u8>> {
    let mut r = ProtoReader::new(raw_proto);
    while let Some((f, v)) = r.next_field()? {
        if f == 1 {
            if let WireVal::Bytes(b) = v {
                return Ok(b.to_vec());
            }
        }
    }
    Ok(raw_proto.to_vec())
}

// -----------------------------------------------------------------------------
// Common Tachyon types

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TachyonId {
    pub id_type: u64,
    pub id: String,
    pub app: String,
}

impl TachyonId {
    pub fn phone(e164: &str) -> Self {
        Self {
            id_type: ID_TYPE_PHONE_NUMBER,
            id: e164.to_string(),
            app: APP_RCS.to_string(),
        }
    }

    pub fn group(group_id: &str) -> Self {
        Self {
            id_type: ID_TYPE_GROUP_ID,
            id: group_id.to_string(),
            app: APP_RCS.to_string(),
        }
    }

    pub fn write(&self, w: &mut ProtoWriter) {
        w.varint(1, self.id_type);
        w.string(2, &self.id);
        w.string(3, &self.app);
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut r = ProtoReader::new(data);
        let mut id_type = 0u64;
        let mut id = String::new();
        let mut app = String::new();
        while let Some((f, v)) = r.next_field()? {
            match (f, v) {
                (1, WireVal::Varint(n)) => id_type = n,
                (2, WireVal::Bytes(b)) => id = String::from_utf8_lossy(b).into_owned(),
                (3, WireVal::Bytes(b)) => app = String::from_utf8_lossy(b).into_owned(),
                _ => {}
            }
        }
        Ok(Self { id_type, id, app })
    }
}

pub fn write_request_header(w: &mut ProtoWriter, auth_token: &[u8]) {
    w.string(1, &Uuid::new_v4().to_string());
    w.string(3, APP_RCS);
    w.bytes(6, auth_token);
    w.message(7, |ci| {
        // Matches Bugle 20230529_03_RC01 Lauuq.c ClientInfo
        ci.varint(3, 20230529);
        ci.varint(4, 3);
        ci.varint(5, 1);
        ci.varint(7, 4); // API version 4
        ci.varint(9, 1); // Platform ANDROID
        ci.string(10, "messages.android_20230529_03_RC01.phone_dynamic");
    });
}

// -----------------------------------------------------------------------------
// LookupRegistered

pub fn encode_lookup_registered_req(auth_token: &[u8], phones: &[String]) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    for p in phones {
        w.message(2, |id| TachyonId::phone(p).write(id));
    }
    w.varint(3, 1); // Ldbuk.c = true (matches Google Messages Lculf)
    w.into_bytes()
}

pub const ONLINE_STATUS_UNKNOWN: u64 = 0;
pub const ONLINE_STATUS_OFFLINE: u64 = 1;
pub const ONLINE_STATUS_ONLINE: u64 = 2;
pub const ONLINE_STATUS_NOT_RCS: u64 = 3;

/// Encodes `UserData/GetOnlineStatus` request (`Ldcdn`: `1=RequestHeader, 2=Id`).
/// Used to detect federated RCS peers (e.g. iOS 18+ iPhones registered on carrier IMS hubs)
/// that do not appear in Google's Tachygram `LookupRegistered` directory.
pub fn encode_get_online_status_req(auth_token: &[u8], phone: &str) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    w.message(2, |id| TachyonId::phone(phone).write(id));
    w.into_bytes()
}

/// Decodes `UserData/GetOnlineStatus` response (`Ldcdq`: `3=OnlineStatus enum`).
/// Returns `ONLINE_STATUS_OFFLINE (1)` or `ONLINE_STATUS_ONLINE (2)` for federated RCS users,
/// and `ONLINE_STATUS_NOT_RCS (3)` / `UNKNOWN (0)` for non-RCS numbers.
pub fn decode_get_online_status_resp(data: &[u8]) -> Result<u64> {
    let mut r = ProtoReader::new(data);
    while let Some((f, v)) = r.next_field()? {
        if f == 3 {
            if let WireVal::Varint(status) = v {
                return Ok(status);
            }
        }
    }
    Ok(ONLINE_STATUS_UNKNOWN)
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct LookupUser {
    pub phone: String,
    pub registered: bool,
    pub registration_ids: Vec<String>,
    pub has_etouffee: bool,
}

pub fn decode_lookup_registered_resp(data: &[u8]) -> Result<Vec<LookupUser>> {
    let mut r = ProtoReader::new(data);
    let mut out = Vec::new();
    while let Some((f, v)) = r.next_field()? {
        if f == 4 {
            if let WireVal::Bytes(entry) = v {
                out.push(parse_user_registration(entry)?);
            }
        }
    }
    Ok(out)
}

fn parse_user_registration(data: &[u8]) -> Result<LookupUser> {
    let mut r = ProtoReader::new(data);
    let mut phone = String::new();
    let mut reg_ids = Vec::new();
    let mut has_etouffee = false;
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (1, WireVal::Bytes(b)) => {
                phone = TachyonId::parse(b)?.id;
            }
            (5, WireVal::Bytes(reg_info)) => {
                let mut rr = ProtoReader::new(reg_info);
                while let Some((rf, rv)) = rr.next_field()? {
                    match (rf, rv) {
                        (1, WireVal::Bytes(rid)) => {
                            if let Ok(s) = std::str::from_utf8(rid) {
                                if !s.is_empty() {
                                    reg_ids.push(s.to_string());
                                }
                            }
                        }
                        (2, WireVal::Bytes(caps)) => {
                            if caps.iter().any(|&c| c == 1 || c == 2) {
                                has_etouffee = true;
                            }
                        }
                        (2, WireVal::Varint(c)) => {
                            if c == 1 || c == 2 {
                                has_etouffee = true;
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(LookupUser {
        phone,
        registered: !reg_ids.is_empty(),
        registration_ids: reg_ids,
        has_etouffee,
    })
}

// -----------------------------------------------------------------------------
// Scytale / Etouffee PreKey RPCs: GetPreKeyBatch & SetPreKeys

#[derive(Debug, Clone)]
pub struct PeerPreKeyBundle {
    pub phone: String,
    pub version: u64,
    pub registration_id: String,
    pub identity_key: Vec<u8>,
    pub signed_prekey_id: u32,
    pub signed_prekey_pub: Vec<u8>,
    pub signed_prekey_sig: Vec<u8>,
    pub one_time_prekey: Option<(u32, Vec<u8>)>,
}

/// Encodes `Registration/GetPreKeyBatch` request (`Lhjfg`, verified live against Google Tachygram).
/// `targets` is a slice of `(e164_phone, registration_ids)` pairs.
pub fn encode_get_prekey_batch_req(
    auth_token: &[u8],
    targets: &[(&str, &[String])],
) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    for (phone, reg_ids) in targets {
        w.message(2, |u| {
            u.message(1, |tid| TachyonId::phone(phone).write(tid));
            for rid in *reg_ids {
                u.bytes(2, rid.as_bytes());
            }
        });
    }
    w.varint(3, 3); // min_version = 3 (Signal v3)
    w.varint(4, 3); // max_version = 3 (Signal v3)
    w.varint(5, 0);
    w.into_bytes()
}

fn parse_prekey_entry(data: &[u8]) -> Result<(u32, Vec<u8>, Vec<u8>)> {
    let mut r = ProtoReader::new(data);
    let mut id = 0u32;
    let mut key = Vec::new();
    let mut sig = Vec::new();
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (1, WireVal::Varint(n)) => id = n as u32,
            (2, WireVal::Bytes(b)) => key = b.to_vec(),
            (3, WireVal::Bytes(b)) => sig = b.to_vec(),
            _ => {}
        }
    }
    Ok((id, key, sig))
}

/// Decodes `Registration/GetPreKeyBatch` response (`Lhjfm`).
pub fn decode_get_prekey_batch_resp(data: &[u8]) -> Result<Vec<PeerPreKeyBundle>> {
    let mut r = ProtoReader::new(data);
    let mut out = Vec::new();
    while let Some((f, v)) = r.next_field()? {
        if f == 2 {
            if let WireVal::Bytes(user_entry) = v {
                let mut ur = ProtoReader::new(user_entry);
                let mut phone = String::new();
                let mut raw_bundles: Vec<&[u8]> = Vec::new();
                while let Some((uf, uv)) = ur.next_field()? {
                    match (uf, uv) {
                        (1, WireVal::Bytes(tid)) => phone = TachyonId::parse(tid)?.id,
                        (2, WireVal::Bytes(b)) => raw_bundles.push(b),
                        _ => {}
                    }
                }
                for rb in raw_bundles {
                    let mut br = ProtoReader::new(rb);
                    let mut version = 0u64;
                    let mut reg_id = String::new();
                    let mut identity_key = Vec::new();
                    let mut opk: Option<(u32, Vec<u8>)> = None;
                    let mut spk_id = 0u32;
                    let mut spk_pub = Vec::new();
                    let mut spk_sig = Vec::new();
                    while let Some((bf, bv)) = br.next_field()? {
                        match (bf, bv) {
                            (1, WireVal::Varint(n)) => version = n,
                            (2, WireVal::Bytes(b)) => {
                                reg_id = String::from_utf8_lossy(b).into_owned();
                            }
                            (3, WireVal::Bytes(b)) => identity_key = b.to_vec(),
                            (4, WireVal::Bytes(b)) => {
                                let (oid, okey, _) = parse_prekey_entry(b)?;
                                if !okey.is_empty() {
                                    opk = Some((oid, okey));
                                }
                            }
                            (5, WireVal::Bytes(b)) => {
                                let (sid, skey, ssig) = parse_prekey_entry(b)?;
                                spk_id = sid;
                                spk_pub = skey;
                                spk_sig = ssig;
                            }
                            _ => {}
                        }
                    }
                    if !reg_id.is_empty() && !identity_key.is_empty() && !spk_pub.is_empty() {
                        out.push(PeerPreKeyBundle {
                            phone: phone.clone(),
                            version,
                            registration_id: reg_id,
                            identity_key,
                            signed_prekey_id: spk_id,
                            signed_prekey_pub: spk_pub,
                            signed_prekey_sig: spk_sig,
                            one_time_prekey: opk,
                        });
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Encodes `Registration/SetPreKeys` request (`Lhjgs`: `1=RequestHeader, 3=PublicPreKeySets`).
#[allow(dead_code)]
pub fn encode_set_prekeys_req(
    auth_token: &[u8],
    signed_prekey: (u32, &[u8], &[u8]),
    one_time_prekeys: &[(u32, &[u8])],
) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    w.message(3, |sets| {
        // PublicPreKeySets: field 1 = repeated PreKeySet (Lhiyg)
        // Lhiyg: 1=version(3), 2=repeated PreKey(opks), 3=signed_prekey(Lhixy)
        sets.message(1, |set| {
            set.varint(1, 3); // Signal v3
            for (oid, okey) in one_time_prekeys {
                set.message(2, |pk| {
                    pk.varint(1, *oid as u64);
                    pk.bytes(2, okey);
                });
            }
            set.message(3, |spk| {
                spk.varint(1, signed_prekey.0 as u64);
                spk.bytes(2, signed_prekey.1);
                if !signed_prekey.2.is_empty() {
                    spk.bytes(3, signed_prekey.2);
                }
            });
        });
    });
    w.into_bytes()
}

// -----------------------------------------------------------------------------
// ReceiveMessages / PullMessages / AckMessages

pub fn encode_receive_messages_req(auth_token: &[u8]) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    w.into_bytes()
}

pub fn encode_pull_messages_req(auth_token: &[u8]) -> Vec<u8> {
    encode_receive_messages_req(auth_token)
}

pub fn encode_ack_messages_req(auth_token: &[u8], msg_ids: &[(&str, &TachyonId)]) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    for (mid, receiver) in msg_ids {
        w.message(4, |rm| {
            rm.string(1, mid);
            rm.message(2, |id| receiver.write(id));
        });
    }
    w.into_bytes()
}

#[derive(Debug, Clone)]
pub struct InboxMessage {
    pub message_id: String,
    pub message_type: u64,
    pub timestamp_us: u64,
    pub message_class: u64,
    pub sender_id: Option<TachyonId>,
    pub receiver_id: Option<TachyonId>,
    pub group_id: Option<TachyonId>,
    pub payload: Vec<u8>,
    pub sender_reg_id: String,
}

impl InboxMessage {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut r = ProtoReader::new(data);
        let mut m = Self {
            message_id: String::new(),
            message_type: 0,
            timestamp_us: 0,
            message_class: 0,
            sender_id: None,
            receiver_id: None,
            group_id: None,
            payload: Vec::new(),
            sender_reg_id: String::new(),
        };
        while let Some((f, v)) = r.next_field()? {
            match (f, v) {
                (1, WireVal::Bytes(b)) => m.message_id = String::from_utf8_lossy(b).into_owned(),
                (2, WireVal::Varint(n)) => m.message_type = n,
                (3, WireVal::Varint(n)) => m.timestamp_us = n,
                (5, WireVal::Varint(n)) => m.message_class = n,
                (8, WireVal::Bytes(b)) => m.sender_id = Some(TachyonId::parse(b)?),
                (9, WireVal::Bytes(b)) => m.receiver_id = Some(TachyonId::parse(b)?),
                (10, WireVal::Bytes(b)) => m.group_id = Some(TachyonId::parse(b)?),
                (12, WireVal::Bytes(b)) => m.payload = b.to_vec(),
                (17, WireVal::Bytes(b)) => m.sender_reg_id = String::from_utf8_lossy(b).into_owned(),
                _ => {}
            }
        }
        Ok(m)
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub enum ReceiveEvent {
    InboxMessage(InboxMessage),
    Pong,
    StartOfBatch(u64),
    EndOfBatch,
    RefreshResult,
    FastPathReady,
    Unknown,
}

pub fn decode_receive_event(data: &[u8]) -> Result<ReceiveEvent> {
    let mut r = ProtoReader::new(data);
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (2, WireVal::Bytes(b)) => return Ok(ReceiveEvent::InboxMessage(InboxMessage::parse(b)?)),
            (3, WireVal::Bytes(_)) => return Ok(ReceiveEvent::Pong),
            (4, WireVal::Bytes(b)) => {
                let mut sr = ProtoReader::new(b);
                let mut count = 0;
                if let Some((1, WireVal::Varint(n))) = sr.next_field()? {
                    count = n;
                }
                return Ok(ReceiveEvent::StartOfBatch(count));
            }
            (5, WireVal::Bytes(_)) => return Ok(ReceiveEvent::EndOfBatch),
            (6, WireVal::Bytes(_)) => return Ok(ReceiveEvent::RefreshResult),
            (7, WireVal::Bytes(_)) => return Ok(ReceiveEvent::FastPathReady),
            _ => {}
        }
    }
    Ok(ReceiveEvent::Unknown)
}

pub fn decode_pull_messages_resp(data: &[u8]) -> Result<(Vec<InboxMessage>, bool)> {
    let mut r = ProtoReader::new(data);
    let mut msgs = Vec::new();
    let mut pulled_all = true;
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (2, WireVal::Bytes(b)) => msgs.push(InboxMessage::parse(b)?),
            (3, WireVal::Varint(n)) => pulled_all = n != 0,
            _ => {}
        }
    }
    Ok((msgs, pulled_all))
}

// -----------------------------------------------------------------------------
// TachygramMessage (Ldccx) & SendMessage (Ldbug)

#[derive(Debug, Clone)]
pub struct TachygramHeader {
    pub namespace: String,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct TachygramContent {
    pub mime_type: String,
    pub content: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct TachygramMessage {
    pub contents: Vec<TachygramContent>,
    pub headers: Vec<TachygramHeader>,
}

impl TachygramMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = ProtoWriter::new();
        for c in &self.contents {
            w.message(1, |cw| {
                cw.string(1, &c.mime_type);
                cw.bytes(2, &c.content);
            });
        }
        for h in &self.headers {
            w.message(2, |hw| {
                hw.string(1, &h.namespace);
                hw.string(2, &h.name);
                hw.string(3, &h.value);
            });
        }
        w.into_bytes()
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut r = ProtoReader::new(data);
        let mut out = Self::default();
        while let Some((f, v)) = r.next_field()? {
            match (f, v) {
                (1, WireVal::Bytes(b)) => {
                    let mut cr = ProtoReader::new(b);
                    let mut mime = String::new();
                    let mut content = Vec::new();
                    while let Some((cf, cv)) = cr.next_field()? {
                        match (cf, cv) {
                            (1, WireVal::Bytes(s)) => mime = String::from_utf8_lossy(s).into_owned(),
                            (2, WireVal::Bytes(d)) => content = d.to_vec(),
                            _ => {}
                        }
                    }
                    out.contents.push(TachygramContent { mime_type: mime, content });
                }
                (2, WireVal::Bytes(b)) => {
                    let mut hr = ProtoReader::new(b);
                    let mut ns = String::new();
                    let mut name = String::new();
                    let mut value = String::new();
                    while let Some((hf, hv)) = hr.next_field()? {
                        match (hf, hv) {
                            (1, WireVal::Bytes(s)) => ns = String::from_utf8_lossy(s).into_owned(),
                            (2, WireVal::Bytes(s)) => name = String::from_utf8_lossy(s).into_owned(),
                            (3, WireVal::Bytes(s)) => value = String::from_utf8_lossy(s).into_owned(),
                            _ => {}
                        }
                    }
                    out.headers.push(TachygramHeader { namespace: ns, name, value });
                }
                _ => {}
            }
        }
        Ok(out)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }
}

/// Unwraps `InboxMessage.payload` for both `TACHYGRAM_MESSAGE (36)` and `RCS_MESSAGE (11)`.
///
/// For `RCS_MESSAGE (11)`, Google wraps the Tachygram content inside field `101 -> field 1`
/// (which contains `1=mime_type`, `2=headers` or `3=content`!).
pub fn unwrap_inbox_tachygram(msg: &InboxMessage) -> Result<Option<TachygramMessage>> {
    if msg.message_type == MSG_TYPE_TACHYGRAM_MESSAGE {
        return Ok(Some(TachygramMessage::parse(&msg.payload)?));
    }
    if msg.message_type == MSG_TYPE_RCS_MESSAGE {
        let mut r = ProtoReader::new(&msg.payload);
        let mut out = TachygramMessage::default();
        while let Some((f, v)) = r.next_field()? {
            if f == 101 {
                if let WireVal::Bytes(b101) = v {
                    let mut r101 = ProtoReader::new(b101);
                    while let Some((sf, sv)) = r101.next_field()? {
                        if sf == 1 {
                            if let WireVal::Bytes(inner) = sv {
                                // Parse inner RcsMessageContent: 1=mime_type, 3=content (or 2=content)
                                let mut ir = ProtoReader::new(inner);
                                let mut mime = String::new();
                                let mut body = Vec::new();
                                while let Some((inf, inv)) = ir.next_field()? {
                                    match (inf, inv) {
                                        (1, WireVal::Bytes(s)) => {
                                            mime = String::from_utf8_lossy(s).into_owned();
                                        }
                                        (2, WireVal::Bytes(d)) | (3, WireVal::Bytes(d)) if body.is_empty() => {
                                            body = d.to_vec();
                                        }
                                        _ => {}
                                    }
                                }
                                if !mime.is_empty() || !body.is_empty() {
                                    out.contents.push(TachygramContent { mime_type: mime, content: body });
                                }
                            }
                        }
                    }
                }
            } else if f == 20 {
                // Optional custom headers in RCS_MESSAGE wrapper
                if let WireVal::Bytes(hb) = v {
                    if let Ok(tm) = TachygramMessage::parse(hb) {
                        out.headers.extend(tm.headers);
                    }
                }
            }
        }
        if !out.contents.is_empty() {
            return Ok(Some(out));
        }
    }
    Ok(None)
}

pub fn encode_send_message_req(
    auth_token: &[u8],
    dest: &TachyonId,
    sender: &TachyonId,
    group_id: Option<&TachyonId>,
    message_id: &str,
    message_class: u64,
    tachy_msg: &TachygramMessage,
) -> Vec<u8> {
    let payload = tachy_msg.encode();
    let mut w = ProtoWriter::new();
    w.message(1, |d| dest.write(d));
    w.message(2, |im| {
        im.string(1, message_id);
        im.varint(2, MSG_TYPE_TACHYGRAM_MESSAGE);
        im.varint(5, message_class);
        im.message(8, |s| sender.write(s));
        if let Some(gid) = group_id {
            im.message(10, |g| gid.write(g));
        }
        im.bytes(12, &payload);
    });
    w.message(3, |h| write_request_header(h, auth_token));
    w.into_bytes()
}

pub fn encode_revoke_messages_req(
    auth_token: &[u8],
    dest: &TachyonId,
    message_ids: &[&str],
) -> Vec<u8> {
    // RevokeMessagesByIdRequest (Ldbwb): 1=header, 2=repeated string message_ids, 3=dest_id
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    for mid in message_ids {
        w.string(2, mid);
    }
    w.message(3, |d| dest.write(d));
    w.into_bytes()
}

// -----------------------------------------------------------------------------
// Group RPCs & GroupMessage (message_type = 5)

pub fn encode_create_group_req(
    auth_token: &[u8],
    group_id: &str,
    name: Option<&str>,
    members: &[String],
) -> Vec<u8> {
    // CreateGroupRequest (Ldcak):
    // 1=header, 2=Id(GROUP_ID), 3=GroupProfile(1=name), 4=repeated Id(members), 7=type(1=RCS)
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    w.message(2, |gid| TachyonId::group(group_id).write(gid));
    if let Some(n) = name {
        if !n.is_empty() {
            w.message(3, |p| p.string(1, n));
        }
    }
    for m in members {
        w.message(4, |mid| TachyonId::phone(m).write(mid));
    }
    w.varint(7, 1);
    w.into_bytes()
}

pub fn encode_get_group_info_req(auth_token: &[u8], group_id: &str) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    w.message(2, |gid| TachyonId::group(group_id).write(gid));
    w.into_bytes()
}

#[allow(dead_code)]
pub fn encode_add_group_users_req(auth_token: &[u8], group_id: &str, members: &[String]) -> Vec<u8> {
    // Ldbzu: 1=header, 2=group_id, 3=repeated Id users
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    w.message(2, |gid| TachyonId::group(group_id).write(gid));
    for m in members {
        w.message(3, |u| TachyonId::phone(m).write(u));
    }
    w.into_bytes()
}

#[allow(dead_code)]
pub fn encode_kick_group_users_req(auth_token: &[u8], group_id: &str, members: &[String]) -> Vec<u8> {
    // Ldcay: 1=header, 2=group_id, 3=repeated Id users
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    w.message(2, |gid| TachyonId::group(group_id).write(gid));
    for m in members {
        w.message(3, |u| TachyonId::phone(m).write(u));
    }
    w.into_bytes()
}

#[allow(dead_code)]
pub fn encode_change_group_profile_req(auth_token: &[u8], group_id: &str, new_name: &str) -> Vec<u8> {
    // Ldcae: 1=header, 2=group_id, 4=ProfileUpdate(Ldbyk: 1=StringValue(1=name))
    let mut w = ProtoWriter::new();
    w.message(1, |h| write_request_header(h, auth_token));
    w.message(2, |gid| TachyonId::group(group_id).write(gid));
    w.message(4, |upd| {
        upd.message(1, |sv| sv.string(1, new_name));
    });
    w.into_bytes()
}

#[derive(Debug, Clone, Default)]
pub struct GroupInfo {
    pub group_id: String,
    pub name: String,
    pub members: Vec<String>,
}

pub fn decode_group_info(data: &[u8]) -> Result<GroupInfo> {
    // Ldcas: 1=Id(group), 2=GroupProfile(1=name), 6=repeated GroupUser(1=Id)
    let mut r = ProtoReader::new(data);
    let mut info = GroupInfo::default();
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (1, WireVal::Bytes(b)) => info.group_id = TachyonId::parse(b)?.id,
            (2, WireVal::Bytes(b)) => {
                let mut pr = ProtoReader::new(b);
                while let Some((pf, pv)) = pr.next_field()? {
                    if pf == 1 {
                        if let WireVal::Bytes(nb) = pv {
                            info.name = String::from_utf8_lossy(nb).into_owned();
                        }
                    }
                }
            }
            (6, WireVal::Bytes(ub)) => {
                let mut ur = ProtoReader::new(ub);
                while let Some((uf, uv)) = ur.next_field()? {
                    if uf == 1 {
                        if let WireVal::Bytes(ib) = uv {
                            let tid = TachyonId::parse(ib)?;
                            if !tid.id.is_empty() {
                                info.members.push(tid.id);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(info)
}

pub fn decode_create_group_resp(data: &[u8]) -> Result<GroupInfo> {
    // Ldcam: 6=GroupInfo (Ldcas)
    let mut r = ProtoReader::new(data);
    while let Some((f, v)) = r.next_field()? {
        if f == 6 {
            if let WireVal::Bytes(b) = v {
                return decode_group_info(b);
            }
        }
    }
    Ok(GroupInfo::default())
}

pub fn decode_get_group_info_resp(data: &[u8]) -> Result<GroupInfo> {
    // Ldcaq: 2=GroupInfo (Ldcas)
    let mut r = ProtoReader::new(data);
    while let Some((f, v)) = r.next_field()? {
        if f == 2 {
            if let WireVal::Bytes(b) = v {
                return decode_group_info(b);
            }
        }
    }
    Ok(GroupInfo::default())
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub enum GroupNotification {
    Renamed { group_id: String, sender: String, new_name: String },
    MembersChanged { group_id: String, sender: String },
    Other { group_id: String },
}

pub fn decode_group_message(payload: &[u8]) -> Result<GroupNotification> {
    // Ldcci: 2=sender_id, 3=group_id, 8/9=new_name, 10/11/12/14=member events
    let mut r = ProtoReader::new(payload);
    let mut sender = String::new();
    let mut group_id = String::new();
    let mut renamed: Option<String> = None;
    let mut members_changed = false;
    while let Some((f, v)) = r.next_field()? {
        match (f, v) {
            (2, WireVal::Bytes(b)) => sender = TachyonId::parse(b)?.id,
            (3, WireVal::Bytes(b)) => group_id = TachyonId::parse(b)?.id,
            (8, WireVal::Bytes(b)) | (9, WireVal::Bytes(b)) => {
                renamed = Some(String::from_utf8_lossy(b).into_owned());
            }
            (10, _) | (11, _) | (12, _) | (14, _) => {
                members_changed = true;
            }
            _ => {}
        }
    }
    if let Some(new_name) = renamed {
        Ok(GroupNotification::Renamed { group_id, sender, new_name })
    } else if members_changed {
        Ok(GroupNotification::MembersChanged { group_id, sender })
    } else {
        Ok(GroupNotification::Other { group_id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tachygram_message_roundtrip() {
        let msg = TachygramMessage {
            contents: vec![TachygramContent {
                mime_type: "text/plain".into(),
                content: b"hello rcs".to_vec(),
            }],
            headers: vec![TachygramHeader {
                namespace: "urn:rcs:message:replies:".into(),
                name: "In-Reply-To-Message-Id".into(),
                value: "msg-123".into(),
            }],
        };
        let enc = msg.encode();
        let dec = TachygramMessage::parse(&enc).unwrap();
        assert_eq!(dec.contents.len(), 1);
        assert_eq!(dec.contents[0].mime_type, "text/plain");
        assert_eq!(dec.contents[0].content, b"hello rcs");
        assert_eq!(dec.header("In-Reply-To-Message-Id"), Some("msg-123"));
    }
}
