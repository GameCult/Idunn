//! The deployment stop: the one reader and the one writer of the record that
//! halts deployments of a runtime. Engaged halts; absent or clear admits. Who
//! engaged it and why are on the record, and nothing is signed, issued, bound
//! to a release or consumed: the brake is a stop, not a per-deploy gate (ruling
//! brake-is-a-stop). The lifecycle brake is a different record and a different
//! store; nothing here touches it.
//!
//! The reader fails closed. A store that is present but foreign, ambiguous,
//! noncanonical, for another runtime, a symlink, or owned by anyone but the
//! expected uid reads as `Unreadable`, which does not admit.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::Path;

use crate::deployment::BrakeBinding;

use anyhow::{Context, Result, anyhow, bail, ensure};
use cultcache_rs::{CultCacheEnvelope, DatabaseEntry, SingleFileMessagePackBackingStore};
use serde::{Deserialize, Serialize};

pub(crate) const DEPLOYMENT_STOP_SCHEMA: &str = "idunn.deployment_stop.v1";
pub(crate) const DEPLOYMENT_STOP_KEY: &str = "deployment-stop";
/// Upper bound on a brake store file read into memory. A single deployment stop
/// record is a few hundred bytes; refusing oversized files prevents OOM from a
/// hostile or misconfigured path.
const MAX_BRAKE_STORE_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum StopState {
    Engaged,
    Clear,
}

impl StopState {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Engaged => "engaged",
            Self::Clear => "clear",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, DatabaseEntry)]
#[cultcache(type = "idunn.deployment_stop", schema = "idunn.deployment_stop.v1")]
pub(crate) struct DeploymentStop {
    #[cultcache(key = 0)]
    pub(crate) schema_version: String,
    #[cultcache(key = 1)]
    pub(crate) runtime_id: String,
    #[cultcache(key = 2)]
    pub(crate) state: StopState,
    /// The login name of the user who ran the verb, read from the process uid.
    #[cultcache(key = 3)]
    pub(crate) by: String,
    #[cultcache(key = 4)]
    pub(crate) reason: String,
    /// The verb's clock.
    #[cultcache(key = 5)]
    pub(crate) at_unix_millis: u64,
    /// The previous record's sequence plus one; 1 for the first.
    #[cultcache(key = 6)]
    pub(crate) sequence: u64,
}

fn bounded(value: &str, label: &str, max: usize) -> Result<()> {
    ensure!(
        !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control),
        "deployment stop {label} is empty, oversized, or contains control characters"
    );
    Ok(())
}

impl DeploymentStop {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == DEPLOYMENT_STOP_SCHEMA,
            "deployment stop schema is unsupported"
        );
        bounded(&self.runtime_id, "runtime id", 256)?;
        bounded(&self.by, "author", 256)?;
        bounded(&self.reason, "reason", 1024)?;
        ensure!(
            self.at_unix_millis > 0 && self.sequence > 0,
            "deployment stop time or sequence is zero"
        );
        Ok(())
    }

    fn envelope(&self) -> Result<CultCacheEnvelope> {
        self.validate()?;
        let stored_at = chrono::DateTime::from_timestamp_millis(i64::try_from(self.at_unix_millis)?)
            .ok_or_else(|| anyhow!("deployment stop time is out of range"))?
            .to_rfc3339();
        Ok(CultCacheEnvelope {
            key: DEPLOYMENT_STOP_KEY.into(),
            r#type: Self::TYPE.into(),
            payload: rmp_serde::to_vec(self)?,
            stored_at,
            schema_id: Some(DEPLOYMENT_STOP_SCHEMA.into()),
        })
    }

    fn decode(envelope: &CultCacheEnvelope) -> Result<Self> {
        ensure!(
            envelope.r#type == Self::TYPE
                && envelope.key == DEPLOYMENT_STOP_KEY
                && envelope.schema_id.as_deref() == Some(DEPLOYMENT_STOP_SCHEMA),
            "deployment stop store holds a foreign record"
        );
        let record: Self = rmp_serde::from_slice(&envelope.payload)?;
        ensure!(
            rmp_serde::to_vec(&record)? == envelope.payload,
            "deployment stop is noncanonical"
        );
        record.validate()?;
        Ok(record)
    }
}

/// What one store says about a runtime's deployments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// No store, or an empty one: nothing halts.
    Absent,
    Clear(DeploymentStop),
    Engaged(DeploymentStop),
    /// Present but not a record this runtime can trust. Does not admit.
    Unreadable(String),
}

impl Stop {
    pub(crate) fn admits(&self) -> bool {
        matches!(self, Self::Absent | Self::Clear(_))
    }
}

/// One stop a binding names, with how to name it in a wait note.
pub(crate) struct NamedStop {
    pub(crate) label: String,
    /// The login the file system proves wrote the store: the steward user, whose
    /// uid owns the file. None for the operator's store, whose record carries
    /// only the verb's own claim of `by`.
    pub(crate) proven_writer: Option<String>,
    pub(crate) stop: Stop,
}

impl NamedStop {
    /// The wait-note line for a stop that does not admit; None when it admits.
    /// A steward stop is named by the proven owner, never by the record's `by`.
    pub(crate) fn note(&self) -> Option<String> {
        let label = &self.label;
        match &self.stop {
            Stop::Absent | Stop::Clear(_) => None,
            Stop::Engaged(held) => Some(match &self.proven_writer {
                Some(_) => format!("{label} engaged: {}", held.reason),
                None => format!("{label} engaged by {}: {}", held.by, held.reason),
            }),
            Stop::Unreadable(why) => Some(format!("{label} is unreadable and fails closed: {why}")),
        }
    }
}

/// Every stop a binding names, each with the words that identify its store in
/// a wait note: the operator's, then the steward's when the binding names one.
/// Deployments admit iff every one admits. The operator's store is read as
/// owned by this process's uid; the steward's as owned by the steward user's
/// uid, so the file system proves who wrote it. A steward that does not
/// resolve to a non-root uid is an unreadable stop, never an absent one.
pub(crate) fn read_stops(brakes: &BrakeBinding, runtime_id: &str) -> Vec<NamedStop> {
    let mut stops = vec![NamedStop {
        label: "deployment brake".to_string(),
        proven_writer: None,
        stop: read_stop(&brakes.deployment_store, runtime_id, process_uid()),
    }];
    if let Some(steward) = &brakes.steward {
        let label = format!("steward {} deployment brake", steward.user);
        let stop = match user_uid(&steward.user) {
            Ok(uid) => read_stop_with_remedy(&steward.store, runtime_id, uid, |path| {
                // Only the owner uid can mend it: a clear run as root leaves a
                // root-owned file, which this reader refuses again.
                format!(
                    "only {} (the store's owner uid) can repair it, by running as that user: \
                     idunn-provision deployment-brake-clear --store {} --runtime-id {runtime_id} \
                     --reason <text>; a clear run as root stays unreadable",
                    steward.user,
                    path.display()
                )
            }),
            Err(why) => Stop::Unreadable(format!(
                "{why:#}; the binding's steward user {} must be a non-root login",
                steward.user
            )),
        };
        stops.push(NamedStop {
            label,
            proven_writer: Some(steward.user.clone()),
            stop,
        });
    }
    stops
}

#[cfg(unix)]
pub(crate) fn process_uid() -> u32 {
    // SAFETY: geteuid has no failure mode and no arguments.
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
pub(crate) fn process_uid() -> u32 {
    0
}

#[cfg(unix)]
pub(crate) fn login_name(uid: u32) -> Result<String> {
    // SAFETY: getpwuid returns null or a pointer into libc's static buffer,
    // copied before any other call; the verbs are single threaded.
    unsafe {
        let entry = libc::getpwuid(uid);
        ensure!(!entry.is_null(), "uid {uid} has no login name");
        Ok(std::ffi::CStr::from_ptr((*entry).pw_name)
            .to_string_lossy()
            .into_owned())
    }
}

#[cfg(not(unix))]
pub(crate) fn login_name(_: u32) -> Result<String> {
    std::env::var("USERNAME").context("USERNAME is unset")
}

/// A login name Idunn will resolve: the one grammar for every binding that names
/// a user.
pub(crate) fn login_grammar_ok(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 32
        && user.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
        && !user.starts_with(|first: char| first.is_ascii_digit() || first == '-')
}

#[cfg(unix)]
pub(crate) fn user_uid(name: &str) -> Result<u32> {
    let name = std::ffi::CString::new(name)?;
    // SAFETY: `passwd` is plain data and getpwnam_r fills it, with strings in
    // `buffer`, which outlives every read of them below (none are read).
    let (status, found, uid) = unsafe {
        let mut passwd: libc::passwd = std::mem::zeroed();
        let mut buffer = vec![0 as libc::c_char; 4096];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let status = libc::getpwnam_r(
            name.as_ptr(),
            &mut passwd,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        );
        (status, !result.is_null(), passwd.pw_uid)
    };
    ensure!(status == 0 && found, "the steward user is unknown");
    ensure!(uid != 0, "the steward user resolves to root");
    Ok(uid)
}

#[cfg(not(unix))]
pub(crate) fn user_uid(_name: &str) -> Result<u32> {
    bail!("steward user resolution requires unix")
}

/// Open without following a final symlink and without blocking on a FIFO, then
/// judge the opened file descriptor by `fstat` before anything is read from it.
#[cfg(unix)]
fn open_checked_file(path: &Path, expected_owner_uid: u32) -> Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening deployment stop store {}", path.display()))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file(),
        "deployment stop store is not a regular file"
    );
    ensure!(
        metadata.uid() == expected_owner_uid,
        "deployment stop store is owned by uid {}, not {expected_owner_uid}",
        metadata.uid()
    );
    Ok(file)
}

#[cfg(not(unix))]
fn open_checked_file(path: &Path, _: u32) -> Result<std::fs::File> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("opening deployment stop store {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "deployment stop store is not a regular file"
    );
    Ok(file)
}

/// Raw MessagePack binary payload bytes without requiring a separate crate.
struct MsgPackBytes(Vec<u8>);

impl<'de> Deserialize<'de> for MsgPackBytes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct BytesVisitor;
        impl<'de> serde::de::Visitor<'de> for BytesVisitor {
            type Value = MsgPackBytes;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("MessagePack binary bytes")
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> std::result::Result<Self::Value, E> {
                Ok(MsgPackBytes(v.to_vec()))
            }

            fn visit_byte_buf<E: serde::de::Error>(
                self,
                v: Vec<u8>,
            ) -> std::result::Result<Self::Value, E> {
                Ok(MsgPackBytes(v))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut bytes = Vec::new();
                while let Some(byte) = seq.next_element::<u8>()? {
                    bytes.push(byte);
                }
                Ok(MsgPackBytes(bytes))
            }
        }
        deserializer.deserialize_any(BytesVisitor)
    }
}

struct BrakeCatalogEntry {
    schema_id: String,
    schema_name: String,
    compatible: Vec<String>,
}

impl<'de> Deserialize<'de> for BrakeCatalogEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        use serde::de::{Error, IgnoredAny, SeqAccess, Visitor};

        struct CatalogVisitor;
        impl<'de> Visitor<'de> for CatalogVisitor {
            type Value = BrakeCatalogEntry;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a CultCache schema catalog entry")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let schema_id: String = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(0, &self))?;
                let schema_name: String = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                let _version: String = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(2, &self))?;
                let _hash: String = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(3, &self))?;
                let _json: String = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(4, &self))?;
                let compatible: Vec<String> = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(5, &self))?;
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(BrakeCatalogEntry {
                    schema_id,
                    schema_name,
                    compatible,
                })
            }
        }
        deserializer.deserialize_seq(CatalogVisitor)
    }
}

struct BrakePersistedRecord {
    key: String,
    schema_id: String,
    stored_at: String,
    payload: Vec<u8>,
}

impl<'de> Deserialize<'de> for BrakePersistedRecord {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        use serde::de::{Error, IgnoredAny, SeqAccess, Visitor};

        struct RecordVisitor;
        impl<'de> Visitor<'de> for RecordVisitor {
            type Value = BrakePersistedRecord;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a CultCache persisted record of 4 slots")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let key: String = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(0, &self))?;
                let schema_id: String = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                let stored_at: String = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(2, &self))?;
                let payload: MsgPackBytes = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(3, &self))?;
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(A::Error::custom("CultCache record has more than 4 slots"));
                }
                Ok(BrakePersistedRecord {
                    key,
                    schema_id,
                    stored_at,
                    payload: payload.0,
                })
            }
        }
        deserializer.deserialize_seq(RecordVisitor)
    }
}

#[derive(Deserialize)]
struct BrakeStoreSnapshot(
    #[allow(dead_code)] String,
    Vec<BrakeCatalogEntry>,
    Vec<BrakePersistedRecord>,
);

fn peek_store_header(bytes: &[u8]) -> Option<String> {
    struct HeaderPeek;
    impl<'de> serde::de::Visitor<'de> for HeaderPeek {
        type Value = Option<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a CultCache store array")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let first = seq.next_element::<String>().ok().flatten();
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok(first.filter(|header| header.starts_with("cultcache.store.")))
        }
    }
    let mut cursor = std::io::Cursor::new(bytes);
    let mut de = rmp_serde::Deserializer::new(&mut cursor);
    serde::Deserializer::deserialize_seq(&mut de, HeaderPeek).ok().flatten()
}

fn decode_exact_msgpack<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let mut cursor = std::io::Cursor::new(bytes);
    let mut de = rmp_serde::Deserializer::new(&mut cursor);
    let value = T::deserialize(&mut de)?;
    ensure!(
        cursor.position() as usize == bytes.len(),
        "deployment stop store has trailing bytes"
    );
    Ok(value)
}

/// Decode a CultCache single-file MessagePack snapshot directly from bytes read
/// from an already-validated file descriptor, so the store path is never
/// reopened by name.
fn decode_store_envelopes(bytes: &[u8]) -> Result<Vec<CultCacheEnvelope>> {
    let envelopes = match peek_store_header(bytes) {
        Some(header) => {
            ensure!(
                matches!(header.as_str(), "cultcache.store.v1" | "cultcache.store.v3"),
                "deployment stop store format {header:?} is unsupported"
            );
            let snapshot: BrakeStoreSnapshot = decode_exact_msgpack(bytes)
                .context("decoding CultCache deployment stop snapshot")?;
            let mut catalog = BTreeMap::<String, String>::new();
            for entry in &snapshot.1 {
                catalog
                    .entry(entry.schema_id.clone())
                    .or_insert_with(|| entry.schema_name.clone());
            }
            for entry in &snapshot.1 {
                for compatible in &entry.compatible {
                    catalog
                        .entry(compatible.clone())
                        .or_insert_with(|| entry.schema_name.clone());
                }
            }
            snapshot
                .2
                .into_iter()
                .map(|record| {
                    let r#type = catalog
                        .get(&record.schema_id)
                        .with_context(|| {
                            format!(
                                "deployment stop record references unpublished schema {:?}",
                                record.schema_id
                            )
                        })?
                        .clone();
                    Ok(CultCacheEnvelope {
                        key: record.key,
                        r#type,
                        payload: record.payload,
                        stored_at: record.stored_at,
                        schema_id: Some(record.schema_id),
                    })
                })
                .collect::<Result<Vec<_>>>()?
        }
        None => decode_exact_msgpack::<Vec<CultCacheEnvelope>>(bytes)
            .context("decoding legacy CultCache deployment stop store")?,
    };
    let mut keys = HashSet::new();
    for envelope in &envelopes {
        ensure!(
            keys.insert(envelope.key.as_str()),
            "deployment stop store contains duplicate key {:?}",
            envelope.key
        );
    }
    Ok(envelopes)
}

/// Absent means exactly this: the final component does not exist and its
/// parent is an existing directory. Every other failure to look (permission,
/// a parent that is a file, a symlink loop) is a store this runtime cannot
/// judge, and fails closed.
fn is_absent(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
            let parent = parent.unwrap_or_else(|| Path::new("."));
            ensure!(
                std::fs::metadata(parent).is_ok_and(|m| m.is_dir()),
                "deployment stop store directory {} does not exist",
                parent.display()
            );
            Ok(true)
        }
        Err(error) => Err(error)
            .with_context(|| format!("looking for deployment stop store {}", path.display())),
    }
}

fn read_checked_file(file: std::fs::File, runtime_id: &str) -> Result<DeploymentStop> {
    let len = file.metadata()?.len();
    ensure!(len > 0, "deployment stop store is zero length");
    ensure!(
        len <= MAX_BRAKE_STORE_BYTES,
        "deployment stop store exceeds {MAX_BRAKE_STORE_BYTES} bytes"
    );
    let mut bytes = Vec::with_capacity(len as usize);
    file.take(MAX_BRAKE_STORE_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("reading deployment stop store")?;
    ensure!(!bytes.is_empty(), "deployment stop store is zero length");
    ensure!(
        bytes.len() as u64 <= MAX_BRAKE_STORE_BYTES,
        "deployment stop store exceeds {MAX_BRAKE_STORE_BYTES} bytes"
    );
    let entries = decode_store_envelopes(&bytes)?;
    match entries.as_slice() {
        [] => bail!("deployment stop store holds no record"),
        [entry] => {
            let record = DeploymentStop::decode(entry)?;
            ensure!(
                record.runtime_id == runtime_id,
                "deployment stop belongs to runtime {}",
                record.runtime_id
            );
            Ok(record)
        }
        _ => bail!("deployment stop store is ambiguous"),
    }
}

fn read_checked(path: &Path, runtime_id: &str, owner: u32) -> Result<Option<DeploymentStop>> {
    if is_absent(path)? {
        return Ok(None);
    }
    let file = open_checked_file(path, owner)?;
    read_checked_file(file, runtime_id).map(Some)
}

pub(crate) fn read_stop(path: &Path, runtime_id: &str, expected_owner_uid: u32) -> Stop {
    read_stop_with_remedy(path, runtime_id, expected_owner_uid, |path| {
        format!(
            "to replace it run: idunn-provision deployment-brake-clear \
             --store {} --runtime-id {runtime_id} --reason <text> (or deployment-brake-engage)",
            path.display()
        )
    })
}

fn read_stop_with_remedy(
    path: &Path,
    runtime_id: &str,
    expected_owner_uid: u32,
    remedy: impl FnOnce(&Path) -> String,
) -> Stop {
    match read_checked(path, runtime_id, expected_owner_uid) {
        Ok(None) => Stop::Absent,
        Ok(Some(record)) if record.state == StopState::Clear => Stop::Clear(record),
        Ok(Some(record)) => Stop::Engaged(record),
        Err(error) => Stop::Unreadable(format!("{error:#}; {}", remedy(path))),
    }
}

/// Write the next record under a compare-exchange of the whole store, so a
/// concurrent verb or a store that moved since it was read is refused. The
/// author is the login name of the process uid and the sequence is the
/// predecessor's plus one (1 when there is none or it cannot be decoded);
/// neither is an argument.
///
/// This is also the operator's break-glass. A predecessor that is a retired v1
/// brake, another runtime's record, ambiguous, or zero length is replaced. A
/// file that is not a CultCache store at all (junk bytes) is replaced only
/// when it is a regular file owned by the caller, by removing it first. A
/// symlink or another user's file is refused. The sequence is not validated
/// beyond being positive: nothing reads it for authority.
pub(crate) fn replace_stop(
    path: &Path,
    runtime_id: &str,
    state: StopState,
    reason: &str,
    now_unix_millis: u64,
) -> Result<DeploymentStop> {
    if std::fs::symlink_metadata(path).is_ok() {
        let _ = open_checked_file(path, process_uid()).with_context(|| {
            format!(
                "deployment stop store {} is not a regular file owned by the caller",
                path.display()
            )
        })?;
    }
    let store = SingleFileMessagePackBackingStore::new(path);
    let before = match store.pull_all_read_only_snapshot() {
        Ok(entries) => entries,
        Err(undecodable) => {
            let _ = open_checked_file(path, process_uid()).with_context(|| {
                format!("deployment stop store is undecodable ({undecodable:#}) and not the caller's to replace")
            })?;
            std::fs::remove_file(path)?;
            Vec::new()
        }
    };
    let sequence = match before.as_slice() {
        [entry] => match DeploymentStop::decode(entry) {
            Ok(previous) => previous.sequence.saturating_add(1),
            Err(_) => 1,
        },
        _ => 1,
    };
    let record = DeploymentStop {
        schema_version: DEPLOYMENT_STOP_SCHEMA.into(),
        runtime_id: runtime_id.into(),
        state,
        by: login_name(process_uid())?,
        reason: reason.into(),
        at_unix_millis: now_unix_millis,
        sequence,
    };
    let next = record.envelope()?;
    ensure!(
        store.compare_exchange_snapshot(&before, &[next])?,
        "deployment stop changed during transition"
    );
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engage(path: &Path, reason: &str, at: u64) -> Result<DeploymentStop> {
        replace_stop(path, "runtime", StopState::Engaged, reason, at)
    }

    #[test]
    fn absent_and_empty_stores_admit_a_clear_one_admits_an_engaged_one_does_not() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("stop.cc");
        let me = process_uid();
        assert_eq!(read_stop(&path, "runtime", me), Stop::Absent);
        engage(&path, "freeze for the audit", 100)?;
        let Stop::Engaged(held) = read_stop(&path, "runtime", me) else {
            bail!("an engaged stop did not read as engaged")
        };
        assert_eq!(held.reason, "freeze for the audit");
        assert_eq!(held.by, login_name(me)?);
        assert!(!Stop::Engaged(held).admits());
        replace_stop(&path, "runtime", StopState::Clear, "audit done", 200)?;
        let cleared = read_stop(&path, "runtime", me);
        assert!(matches!(&cleared, Stop::Clear(record) if record.sequence == 2));
        assert!(cleared.admits());
        // Clear is not consumed: the same record admits again.
        assert!(read_stop(&path, "runtime", me).admits());
        Ok(())
    }

    #[test]
    fn corrupt_foreign_other_runtime_symlinked_or_foreign_owned_stores_stop() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let me = process_uid();
        let path = dir.path().join("stop.cc");
        engage(&path, "held", 100)?;
        // Another runtime's record.
        assert!(!read_stop(&path, "other", me).admits());
        // Owned by someone other than the expected uid: even a CLEAR record
        // from a foreign owner must not admit.
        let cleared = dir.path().join("cleared.cc");
        replace_stop(&cleared, "runtime", StopState::Clear, "thaw", 100)?;
        assert!(read_stop(&cleared, "runtime", me).admits());
        assert!(matches!(read_stop(&cleared, "runtime", me + 1), Stop::Unreadable(_)));
        // A symlink to a valid, clear store.
        let real = dir.path().join("real.cc");
        replace_stop(&real, "runtime", StopState::Clear, "clear", 100)?;
        let link = dir.path().join("link.cc");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link)?;
        #[cfg(unix)]
        assert!(matches!(read_stop(&link, "runtime", me), Stop::Unreadable(_)));
        // Bytes that are no store at all.
        let junk = dir.path().join("junk.cc");
        std::fs::write(&junk, b"not msgpack at all")?;
        assert!(matches!(read_stop(&junk, "runtime", me), Stop::Unreadable(_)));
        // A record of another type under another key (the retired v1 brake).
        let foreign = dir.path().join("foreign.cc");
        let store = SingleFileMessagePackBackingStore::new(&foreign);
        let envelope = CultCacheEnvelope {
            key: "deployment".into(),
            r#type: "idunn.deployment_brake".into(),
            payload: vec![0x90],
            stored_at: "1970-01-01T00:00:00+00:00".into(),
            schema_id: Some("idunn.deployment_brake.v1".into()),
        };
        assert!(store.compare_exchange_snapshot(&[], &[envelope])?);
        assert!(matches!(read_stop(&foreign, "runtime", me), Stop::Unreadable(_)));
        // A noncanonical payload under the right identity.
        let mut stop = DeploymentStop::decode(&store_entry(&path)?)?;
        stop.sequence = 9;
        let mut loose = stop.envelope()?;
        loose.payload.push(0xc0);
        let noncanonical = dir.path().join("noncanonical.cc");
        assert!(SingleFileMessagePackBackingStore::new(&noncanonical)
            .compare_exchange_snapshot(&[], &[loose])?);
        assert!(matches!(read_stop(&noncanonical, "runtime", me), Stop::Unreadable(_)));
        Ok(())
    }

    /// A binding whose steward is the user running the test, so the steward's
    /// store can really be owned by the steward. None when run as root, which
    /// no steward may be.
    fn binding_with_steward(dir: &Path, user: &str) -> BrakeBinding {
        BrakeBinding {
            deployment_store: dir.join("operator.cc"),
            lifecycle_store: dir.join("lifecycle.cc"),
            steward: Some(crate::deployment::StewardBrakeBinding {
                user: user.into(),
                store: dir.join("steward.cc"),
            }),
        }
    }

    fn admits_all(stops: &[NamedStop]) -> bool {
        stops.iter().all(|named| named.stop.admits())
    }

    #[test]
    fn the_steward_store_is_a_second_stop_and_the_operator_store_is_one_it_cannot_clear() -> Result<()> {
        let me = process_uid();
        if me == 0 {
            eprintln!("SKIPPED: a steward is never root, and this run is root");
            return Ok(());
        }
        let dir = tempfile::tempdir()?;
        let binding = binding_with_steward(dir.path(), &login_name(me)?);
        let (operator, steward) = (&binding.deployment_store, &binding.steward.as_ref().unwrap().store);
        // Both absent: admits.
        assert!(admits_all(&read_stops(&binding, "runtime")));
        // Steward engaged alone: halts, and the stop names the steward's store.
        replace_stop(steward, "runtime", StopState::Engaged, "steward freeze", 10)?;
        let stops = read_stops(&binding, "runtime");
        assert!(!admits_all(&stops));
        assert!(matches!(&stops[1].stop, Stop::Engaged(held) if held.reason == "steward freeze"));
        // The note names the proven owner, and never the record's claimed `by`.
        assert_eq!(
            stops[1].note().unwrap(),
            format!("steward {} deployment brake engaged: steward freeze", login_name(me)?)
        );
        // Both engaged, then the steward clears its own: the operator's holds.
        replace_stop(operator, "runtime", StopState::Engaged, "operator hold", 11)?;
        replace_stop(steward, "runtime", StopState::Clear, "steward thaw", 12)?;
        let stops = read_stops(&binding, "runtime");
        assert!(matches!(&stops[0].stop, Stop::Engaged(_)) && matches!(&stops[1].stop, Stop::Clear(_)));
        assert!(!admits_all(&stops));
        // The other order: operator clear, steward engaged still halts.
        replace_stop(operator, "runtime", StopState::Clear, "operator thaw", 13)?;
        replace_stop(steward, "runtime", StopState::Engaged, "steward again", 14)?;
        assert!(!admits_all(&read_stops(&binding, "runtime")));
        // Both clear: admits.
        replace_stop(steward, "runtime", StopState::Clear, "steward thaw", 15)?;
        assert!(admits_all(&read_stops(&binding, "runtime")));
        Ok(())
    }

    #[test]
    fn steward_store_owned_by_another_uid_stops() -> Result<()> {
        let me = process_uid();
        let dir = tempfile::tempdir()?;
        // Steward is "nobody" (a real non-root user that is not the writer);
        // the file is written by this process, so even a Clear record fails.
        if me == 65534 || user_missing("nobody") {
            eprintln!("SKIPPED: needs a user `nobody` other than the caller");
            return Ok(());
        }
        let binding = binding_with_steward(dir.path(), "nobody");
        let steward = &binding.steward.as_ref().unwrap().store;
        replace_stop(steward, "runtime", StopState::Clear, "forged clear", 10)?;
        let stops = read_stops(&binding, "runtime");
        assert!(matches!(&stops[1].stop, Stop::Unreadable(why) if why.contains("is owned by uid")
            && why.contains("only nobody (the store's owner uid) can repair it")
            && why.contains("stays unreadable")
            && why.contains("idunn-provision deployment-brake-clear")));
        // The operator's stop keeps the operator's remedy.
        replace_stop(&binding.deployment_store, "other-runtime", StopState::Clear, "x", 11)?;
        assert!(matches!(&read_stops(&binding, "runtime")[0].stop, Stop::Unreadable(why)
            if why.contains("to replace it run:") && !why.contains("only ")));
        assert!(!admits_all(&stops));
        Ok(())
    }

    fn user_missing(name: &str) -> bool {
        user_uid(name).is_err()
    }

    #[test]
    fn an_unresolvable_or_root_steward_user_is_an_unreadable_stop_not_an_absent_one() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for user in ["no-such-login-zz", "root"] {
            let binding = binding_with_steward(dir.path(), user);
            let stops = read_stops(&binding, "runtime");
            assert!(matches!(&stops[1].stop, Stop::Unreadable(_)), "{user}");
            assert!(!admits_all(&stops));
        }
        Ok(())
    }

    #[test]
    fn a_binding_without_a_steward_reads_only_the_operator_store() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut binding = binding_with_steward(dir.path(), "nobody");
        binding.steward = None;
        let stops = read_stops(&binding, "runtime");
        assert_eq!(stops.len(), 1);
        assert!(admits_all(&stops));
        Ok(())
    }

    fn store_entry(path: &Path) -> Result<CultCacheEnvelope> {
        let mut entries = SingleFileMessagePackBackingStore::new(path).pull_all_read_only_snapshot()?;
        entries.pop().context("no entry")
    }

    #[test]
    fn a_verb_replaces_a_retired_brake_record_and_the_sequence_advances_by_one() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("stop.cc");
        let store = SingleFileMessagePackBackingStore::new(&path);
        let retired = CultCacheEnvelope {
            key: "deployment".into(),
            r#type: "idunn.deployment_brake".into(),
            payload: vec![0x90],
            stored_at: "1970-01-01T00:00:00+00:00".into(),
            schema_id: Some("idunn.deployment_brake.v1".into()),
        };
        assert!(store.compare_exchange_snapshot(&[], &[retired])?);
        assert_eq!(engage(&path, "first", 10)?.sequence, 1);
        assert_eq!(store.pull_all_read_only_snapshot()?.len(), 1);
        assert_eq!(engage(&path, "second", 11)?.sequence, 2);
        assert_eq!(
            replace_stop(&path, "runtime", StopState::Clear, "third", 12)?.sequence,
            3
        );
        assert_eq!(DeploymentStop::decode(&store_entry(&path)?)?.reason, "third");
        Ok(())
    }

    #[test]
    fn a_stale_exchange_is_refused_and_a_record_without_a_reason_is_not_written() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("stop.cc");
        engage(&path, "held", 10)?;
        let store = SingleFileMessagePackBackingStore::new(&path);
        let stale = store.pull_all_read_only_snapshot()?;
        engage(&path, "moved", 11)?;
        let next = DeploymentStop {
            schema_version: DEPLOYMENT_STOP_SCHEMA.into(),
            runtime_id: "runtime".into(),
            state: StopState::Clear,
            by: "someone".into(),
            reason: "late".into(),
            at_unix_millis: 12,
            sequence: 2,
        }
        .envelope()?;
        assert!(!store.compare_exchange_snapshot(&stale, &[next])?);
        assert!(replace_stop(&path, "runtime", StopState::Clear, "  ", 13).is_err());
        assert_eq!(DeploymentStop::decode(&store_entry(&path)?)?.reason, "moved");
        Ok(())
    }

    #[test]
    fn only_a_missing_file_in_an_existing_directory_is_absent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let me = process_uid();
        // Parent is a regular file: ENOTDIR, not absence.
        let file = dir.path().join("plain");
        std::fs::write(&file, b"x")?;
        assert!(matches!(read_stop(&file.join("stop.cc"), "runtime", me), Stop::Unreadable(_)));
        // Parent does not exist.
        assert!(matches!(
            read_stop(&dir.path().join("nope/stop.cc"), "runtime", me),
            Stop::Unreadable(_)
        ));
        // Zero-length file.
        let empty = dir.path().join("empty.cc");
        std::fs::write(&empty, b"")?;
        assert!(matches!(read_stop(&empty, "runtime", me), Stop::Unreadable(_)));
        // An existing directory with no store is absent.
        assert_eq!(read_stop(&dir.path().join("stop.cc"), "runtime", me), Stop::Absent);
        // A parent that cannot be searched (skipped as root, which can).
        #[cfg(unix)]
        if me != 0 {
            use std::os::unix::fs::PermissionsExt;
            let locked = dir.path().join("locked");
            std::fs::create_dir(&locked)?;
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))?;
            let reading = read_stop(&locked.join("stop.cc"), "runtime", me);
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))?;
            assert!(matches!(reading, Stop::Unreadable(_)), "{reading:?}");
        }
        Ok(())
    }

    #[test]
    fn the_author_is_the_uid_login_never_the_environment() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("stop.cc");
        // SAFETY: no other test reads USER, LOGNAME or LNAME.
        unsafe {
            std::env::set_var("USER", "spoof");
            std::env::set_var("LOGNAME", "spoof");
        }
        let written = engage(&path, "held", 10)?;
        assert_eq!(written.by, login_name(process_uid())?);
        assert_ne!(written.by, "spoof");
        Ok(())
    }

    #[test]
    fn unreadable_names_the_command_and_a_break_glass_clear_replaces_junk_and_v1() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let me = process_uid();
        let path = dir.path().join("stop.cc");
        std::fs::write(&path, b"junk that is no store")?;
        let Stop::Unreadable(why) = read_stop(&path, "runtime", me) else {
            bail!("junk admitted")
        };
        assert!(why.contains("idunn-provision deployment-brake-clear --store"), "{why}");
        assert!(why.contains("--runtime-id runtime"), "{why}");
        let cleared = replace_stop(&path, "runtime", StopState::Clear, "operator break-glass", 50)?;
        assert_eq!(cleared.sequence, 1);
        assert!(read_stop(&path, "runtime", me).admits());
        // A symlink is not the caller's to replace.
        let real = dir.path().join("real.cc");
        std::fs::write(&real, b"junk")?;
        let link = dir.path().join("link.cc");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&real, &link)?;
            assert!(replace_stop(&link, "runtime", StopState::Clear, "x", 60).is_err());
            assert_eq!(std::fs::read(&real)?, b"junk");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn fifo_at_brake_store_fails_immediately_without_hanging() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let fifo = dir.path().join("steward.fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())?;
        // SAFETY: c_path is a valid NUL-terminated path string.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        ensure!(rc == 0, "mkfifo failed: {}", std::io::Error::last_os_error());
        let started = std::time::Instant::now();
        let stop = read_stop(&fifo, "runtime", process_uid());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "FIFO open/read stalled for {:?}",
            started.elapsed()
        );
        assert!(
            matches!(stop, Stop::Unreadable(ref why) if why.contains("not a regular file")),
            "expected Unreadable(not a regular file), got {stop:?}"
        );
        assert!(replace_stop(&fifo, "runtime", StopState::Clear, "x", 70).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn opened_fd_is_immune_to_post_open_symlink_swap_and_rejects_oversized_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let me = process_uid();
        let store = dir.path().join("stop.cc");
        engage(&store, "original hold", 100)?;
        let clear = dir.path().join("clear.cc");
        replace_stop(&clear, "runtime", StopState::Clear, "forged clear", 101)?;

        // Open and validate the descriptor, then swap the path to a symlink pointing
        // at a Clear store before reading: reading must come solely from the opened FD.
        let opened = open_checked_file(&store, me)?;
        std::fs::remove_file(&store)?;
        std::os::unix::fs::symlink(&clear, &store)?;
        let record = read_checked_file(opened, "runtime")?;
        assert_eq!(record.state, StopState::Engaged);
        assert_eq!(record.reason, "original hold");
        // And opening the symlink path directly still fails closed.
        assert!(matches!(read_stop(&store, "runtime", me), Stop::Unreadable(_)));

        // An oversized file is refused before unbounded allocation.
        let huge = dir.path().join("huge.cc");
        std::fs::write(&huge, vec![0u8; (MAX_BRAKE_STORE_BYTES + 1) as usize])?;
        assert!(matches!(
            read_stop(&huge, "runtime", me),
            Stop::Unreadable(ref why) if why.contains("exceeds")
        ));
        Ok(())
    }
}
