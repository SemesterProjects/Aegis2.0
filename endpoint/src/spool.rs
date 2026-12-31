use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use std::{
    collections::BinaryHeap,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use windows_sys::Win32::{
    Foundation::{GetLastError, LocalFree},
    Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    },
};
use zeroize::{Zeroize, Zeroizing};

const KEY_FILE_NAME: &str = "spool.key.dpapi";
const RECORD_EXTENSION: &str = "evt";
const RECORD_MAGIC: &[u8; 4] = b"AEG1";
const RECORD_AAD: &[u8] = b"AEGIS Shield encrypted spool v1";
const NONCE_LENGTH: usize = 12;
const TAG_LENGTH: usize = 16;
const MAX_EVENT_BYTES: usize = 1024 * 1024;
const MAX_PENDING_BATCH: usize = 1024;

#[derive(Debug)]
pub struct SpoolRecord {
    pub id: Uuid,
    pub timestamp_millis: u128,
    pub event: Vec<u8>,
}

pub struct EncryptedSpool {
    directory: PathBuf,
    key: Zeroizing<[u8; 32]>,
    maximum_bytes: u64,
    used_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpoolMetricsSnapshot {
    pub persisted: u64,
    pub queue_drops: u64,
    pub failures: u64,
}

#[derive(Default)]
struct SpoolMetricsInner {
    persisted: AtomicU64,
    queue_drops: AtomicU64,
    failures: AtomicU64,
}

#[derive(Clone, Default)]
pub struct SpoolMetrics(Arc<SpoolMetricsInner>);

impl SpoolMetrics {
    pub fn snapshot(&self) -> SpoolMetricsSnapshot {
        SpoolMetricsSnapshot {
            persisted: self.0.persisted.load(Ordering::Relaxed),
            queue_drops: self.0.queue_drops.load(Ordering::Relaxed),
            failures: self.0.failures.load(Ordering::Relaxed),
        }
    }
}

pub struct SpoolWriter {
    sender: Option<SyncSender<Vec<u8>>>,
    worker: Option<JoinHandle<()>>,
    failure: Arc<Mutex<Option<String>>>,
    metrics: SpoolMetrics,
}

impl SpoolWriter {
    pub fn start(
        directory: impl AsRef<Path>,
        maximum_bytes: u64,
        queue_capacity: usize,
    ) -> Result<Self, String> {
        if queue_capacity == 0 {
            return Err("encrypted spool queue capacity must be positive".to_owned());
        }
        let spool = EncryptedSpool::open(directory, maximum_bytes)?;
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(queue_capacity);
        let failure = Arc::new(Mutex::new(None));
        let worker_failure = failure.clone();
        let metrics = SpoolMetrics::default();
        let worker_metrics = metrics.clone();
        let worker = thread::Builder::new()
            .name("aegis-encrypted-spool".to_owned())
            .spawn(move || {
                let mut spool = spool;
                while let Ok(event) = receiver.recv() {
                    if let Err(error) = spool.append(&event) {
                        worker_metrics.0.failures.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut failure) = worker_failure.lock() {
                            *failure = Some(error);
                        }
                        break;
                    }
                    worker_metrics.0.persisted.fetch_add(1, Ordering::Relaxed);
                }
            })
            .map_err(|error| format!("start encrypted spool worker: {error}"))?;
        Ok(Self {
            sender: Some(sender),
            worker: Some(worker),
            failure,
            metrics,
        })
    }

    pub fn metrics(&self) -> SpoolMetrics {
        self.metrics.clone()
    }

    pub fn try_enqueue(&self, event: &[u8]) -> Result<(), String> {
        if event.is_empty() || event.len() > MAX_EVENT_BYTES {
            return Err(format!(
                "event size {} is outside encrypted spool bounds",
                event.len()
            ));
        }
        if let Some(error) = self.failure()? {
            return Err(format!("encrypted spool worker failed: {error}"));
        }
        let sender = self
            .sender
            .as_ref()
            .ok_or_else(|| "encrypted spool writer is stopping".to_owned())?;
        match sender.try_send(event.to_vec()) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.metrics.0.queue_drops.fetch_add(1, Ordering::Relaxed);
                Err("encrypted spool queue is full; event was not persisted".to_owned())
            }
            Err(TrySendError::Disconnected(_)) => Err(self
                .failure()?
                .map(|error| format!("encrypted spool worker failed: {error}"))
                .unwrap_or_else(|| "encrypted spool worker disconnected".to_owned())),
        }
    }

    pub fn health_error(&self) -> Result<Option<String>, String> {
        self.failure()
    }

    pub fn stop(mut self) -> Result<(), String> {
        self.sender.take();
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| "encrypted spool worker panicked".to_owned())?;
        }
        if let Some(error) = self.failure()? {
            return Err(format!("encrypted spool worker failed: {error}"));
        }
        Ok(())
    }

    fn failure(&self) -> Result<Option<String>, String> {
        self.failure
            .lock()
            .map(|failure| failure.clone())
            .map_err(|_| "encrypted spool worker health lock was poisoned".to_owned())
    }
}

impl Drop for SpoolWriter {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            crate::aegis_log!("encrypted spool worker panicked during shutdown");
        }
    }
}

impl EncryptedSpool {
    pub fn open(directory: impl AsRef<Path>, maximum_bytes: u64) -> Result<Self, String> {
        if maximum_bytes == 0 {
            return Err("encrypted spool maximum size must be positive".to_owned());
        }
        let directory = directory.as_ref().to_path_buf();
        fs::create_dir_all(&directory)
            .map_err(|error| format!("create encrypted spool directory: {error}"))?;
        let key = load_or_create_key(&directory)?;
        let used_bytes = spool_size(&directory)?;
        Ok(Self {
            directory,
            key,
            maximum_bytes,
            used_bytes,
        })
    }

    pub fn append(&mut self, event: &[u8]) -> Result<Uuid, String> {
        if event.is_empty() || event.len() > MAX_EVENT_BYTES {
            return Err(format!(
                "event size {} is outside encrypted spool bounds",
                event.len()
            ));
        }
        let record_size = RECORD_MAGIC
            .len()
            .checked_add(NONCE_LENGTH)
            .and_then(|size| size.checked_add(event.len()))
            .and_then(|size| size.checked_add(TAG_LENGTH))
            .ok_or_else(|| "encrypted spool record size overflow".to_owned())?
            as u64;
        let new_size = self
            .used_bytes
            .checked_add(record_size)
            .ok_or_else(|| "encrypted spool size overflow".to_owned())?;
        if new_size > self.maximum_bytes {
            return Err(format!(
                "encrypted spool is full ({} of {} bytes)",
                self.used_bytes, self.maximum_bytes
            ));
        }

        let mut nonce_bytes = [0_u8; NONCE_LENGTH];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|error| format!("generate encrypted spool nonce: {error}"))?;
        let cipher = Aes256Gcm::new_from_slice(&self.key[..])
            .map_err(|error| format!("initialize encrypted spool cipher: {error}"))?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: event,
                    aad: RECORD_AAD,
                },
            )
            .map_err(|_| "encrypt event for local spool".to_owned())?;

        let timestamp_millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| format!("system clock precedes Unix epoch: {error}"))?
            .as_millis();
        let id = Uuid::new_v4();
        let filename = format!("{timestamp_millis:020}-{id}.{RECORD_EXTENSION}");
        let record_path = self.directory.join(filename);
        let temporary_path = self.directory.join(format!(".{id}.tmp"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary_path)
            .map_err(|error| format!("create encrypted spool record: {error}"))?;

        let write_result = (|| {
            file.write_all(RECORD_MAGIC)?;
            file.write_all(&nonce_bytes)?;
            file.write_all(&ciphertext)?;
            file.sync_all()?;
            fs::rename(&temporary_path, &record_path)?;
            Ok::<(), std::io::Error>(())
        })();
        if let Err(error) = write_result {
            if let Err(cleanup_error) = fs::remove_file(&temporary_path)
                && cleanup_error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(format!(
                    "write encrypted spool record failed ({error}); remove incomplete record failed ({cleanup_error})"
                ));
            }
            return Err(format!("write encrypted spool record: {error}"));
        }
        self.used_bytes = new_size;
        Ok(id)
    }

    pub fn pending_records(&self, limit: usize) -> Result<Vec<SpoolRecord>, String> {
        if limit == 0 || limit > MAX_PENDING_BATCH {
            return Err(format!(
                "pending record limit must be between 1 and {MAX_PENDING_BATCH}"
            ));
        }
        let mut oldest_files = BinaryHeap::<OsString>::with_capacity(limit);
        for entry in fs::read_dir(&self.directory)
            .map_err(|error| format!("enumerate encrypted spool records: {error}"))?
        {
            let entry =
                entry.map_err(|error| format!("read encrypted spool directory entry: {error}"))?;
            let path = entry.path();
            if !entry
                .file_type()
                .map_err(|error| format!("inspect encrypted spool entry: {error}"))?
                .is_file()
                || path.extension().and_then(|ext| ext.to_str()) != Some(RECORD_EXTENSION)
            {
                continue;
            }
            let filename = entry.file_name();
            if oldest_files.len() < limit {
                oldest_files.push(filename);
            } else if oldest_files.peek().is_some_and(|latest| filename < *latest) {
                oldest_files.pop();
                oldest_files.push(filename);
            }
        }
        let mut filenames = oldest_files.into_vec();
        filenames.sort();

        let mut records = Vec::new();
        for filename in filenames {
            let path = self.directory.join(filename);
            let (timestamp_millis, id) = parse_record_name(&path)?;
            let encrypted =
                fs::read(&path).map_err(|error| format!("read encrypted spool record: {error}"))?;
            let event = self.decrypt_record(&encrypted)?;
            records.push(SpoolRecord {
                id,
                timestamp_millis,
                event,
            });
            if records.len() == limit {
                break;
            }
        }
        Ok(records)
    }

    pub fn acknowledge(&mut self, id: Uuid) -> Result<(), String> {
        let mut record_path = None;
        for entry in fs::read_dir(&self.directory)
            .map_err(|error| format!("enumerate encrypted spool records: {error}"))?
        {
            let entry =
                entry.map_err(|error| format!("read encrypted spool directory entry: {error}"))?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some(RECORD_EXTENSION)
                && parse_record_name(&path)?.1 == id
            {
                record_path = Some(path);
                break;
            }
        }
        let record_path =
            record_path.ok_or_else(|| format!("encrypted spool record {id} was not found"))?;
        let size = fs::metadata(&record_path)
            .map_err(|error| format!("inspect acknowledged spool record {id}: {error}"))?
            .len();
        fs::remove_file(record_path)
            .map_err(|error| format!("remove acknowledged spool record {id}: {error}"))?;
        self.used_bytes = self.used_bytes.saturating_sub(size);
        Ok(())
    }

    fn decrypt_record(&self, record: &[u8]) -> Result<Vec<u8>, String> {
        let minimum_size = RECORD_MAGIC.len() + NONCE_LENGTH + TAG_LENGTH;
        if record.len() < minimum_size || &record[..RECORD_MAGIC.len()] != RECORD_MAGIC {
            return Err("encrypted spool record has an invalid header or size".to_owned());
        }
        if record.len() > MAX_EVENT_BYTES + minimum_size {
            return Err("encrypted spool record exceeds the permitted size".to_owned());
        }
        let nonce_start = RECORD_MAGIC.len();
        let ciphertext_start = nonce_start + NONCE_LENGTH;
        let cipher = Aes256Gcm::new_from_slice(&self.key[..])
            .map_err(|error| format!("initialize encrypted spool cipher: {error}"))?;
        cipher
            .decrypt(
                Nonce::from_slice(&record[nonce_start..ciphertext_start]),
                Payload {
                    msg: &record[ciphertext_start..],
                    aad: RECORD_AAD,
                },
            )
            .map_err(|_| "encrypted spool record authentication failed".to_owned())
    }
}

fn parse_record_name(path: &Path) -> Result<(u128, Uuid), String> {
    let stem = path
        .file_stem()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "encrypted spool record has an invalid filename".to_owned())?;
    let (timestamp, id) = stem
        .split_once('-')
        .ok_or_else(|| "encrypted spool record filename is malformed".to_owned())?;
    let timestamp_millis = timestamp
        .parse::<u128>()
        .map_err(|_| "encrypted spool record timestamp is invalid".to_owned())?;
    let id = Uuid::parse_str(id)
        .map_err(|_| "encrypted spool record identifier is invalid".to_owned())?;
    Ok((timestamp_millis, id))
}

fn spool_size(directory: &Path) -> Result<u64, String> {
    fs::read_dir(directory)
        .map_err(|error| format!("enumerate encrypted spool records: {error}"))?
        .try_fold(0_u64, |total, entry| {
            let entry =
                entry.map_err(|error| format!("read encrypted spool directory entry: {error}"))?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some(RECORD_EXTENSION)
                || !entry
                    .file_type()
                    .map_err(|error| format!("inspect encrypted spool entry: {error}"))?
                    .is_file()
            {
                return Ok(total);
            }
            let size = entry
                .metadata()
                .map_err(|error| format!("read encrypted spool record metadata: {error}"))?
                .len();
            total
                .checked_add(size)
                .ok_or_else(|| "encrypted spool size overflow".to_owned())
        })
}

fn load_or_create_key(directory: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let key_path = directory.join(KEY_FILE_NAME);
    match File::open(&key_path) {
        Ok(file) => {
            let mut protected_key = Vec::new();
            file.take(16 * 1024)
                .read_to_end(&mut protected_key)
                .map_err(|error| format!("read DPAPI-protected spool key: {error}"))?;
            if protected_key.is_empty() {
                return Err("DPAPI-protected spool key file is empty".to_owned());
            }
            unprotect_key(&protected_key)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut key = Zeroizing::new([0_u8; 32]);
            getrandom::fill(&mut *key)
                .map_err(|error| format!("generate encrypted spool key: {error}"))?;
            let protected_key = protect_key(&key[..])?;
            let temporary_path = directory.join(format!(".spool-key-{}.tmp", Uuid::new_v4()));
            let mut file = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary_path)
            {
                Ok(file) => file,
                Err(error) => {
                    return Err(format!(
                        "create temporary DPAPI-protected spool key: {error}"
                    ));
                }
            };
            if let Err(error) = file
                .write_all(&protected_key)
                .and_then(|()| file.sync_all())
            {
                drop(file);
                if let Err(cleanup_error) = fs::remove_file(&temporary_path) {
                    return Err(format!(
                        "write DPAPI-protected spool key failed ({error}); remove temporary key failed ({cleanup_error})"
                    ));
                }
                return Err(format!("write DPAPI-protected spool key: {error}"));
            }
            drop(file);
            if let Err(error) = fs::rename(&temporary_path, &key_path) {
                if let Err(cleanup_error) = fs::remove_file(&temporary_path)
                    && cleanup_error.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(format!(
                        "install DPAPI-protected spool key failed ({error}); remove temporary key failed ({cleanup_error})"
                    ));
                }
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    return load_or_create_key(directory);
                }
                return Err(format!("install DPAPI-protected spool key: {error}"));
            }
            Ok(key)
        }
        Err(error) => Err(format!("open DPAPI-protected spool key: {error}")),
    }
}

fn protect_key(key: &[u8]) -> Result<Vec<u8>, String> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(key.len()).map_err(|_| "spool key size overflow".to_owned())?,
        pbData: key.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let status = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if status == 0 {
        return Err(last_win32_error("CryptProtectData"));
    }
    let _allocation = LocalAllocation {
        pointer: output.pbData,
        length: output.cbData as usize,
    };
    if output.cbData == 0 || output.pbData.is_null() {
        return Err("CryptProtectData returned an empty protected key".to_owned());
    }
    Ok(unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec())
}

fn unprotect_key(protected_key: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(protected_key.len())
            .map_err(|_| "protected spool key size overflow".to_owned())?,
        pbData: protected_key.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let status = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if status == 0 {
        return Err(last_win32_error("CryptUnprotectData"));
    }
    let _allocation = LocalAllocation {
        pointer: output.pbData,
        length: output.cbData as usize,
    };
    if output.pbData.is_null() || output.cbData != 32 {
        return Err("DPAPI returned a spool key with an invalid size".to_owned());
    }
    let mut key = Zeroizing::new([0_u8; 32]);
    unsafe {
        std::ptr::copy_nonoverlapping(output.pbData, key.as_mut_ptr(), key.len());
    }
    Ok(key)
}

struct LocalAllocation {
    pointer: *mut u8,
    length: usize,
}

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.pointer.is_null() {
            unsafe {
                std::slice::from_raw_parts_mut(self.pointer, self.length).zeroize();
                LocalFree(self.pointer.cast::<std::ffi::c_void>());
            }
        }
    }
}

fn last_win32_error(operation: &str) -> String {
    let code = unsafe { GetLastError() };
    format!(
        "{operation} failed (Windows error {code}): {}",
        std::io::Error::from_raw_os_error(code as i32)
    )
}

#[cfg(test)]
mod tests {
    use super::EncryptedSpool;
    use std::{fs, path::PathBuf};
    use uuid::Uuid;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("aegis-spool-test-{}", Uuid::new_v4()));
            fs::create_dir(&path).expect("create isolated spool test directory");
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("remove isolated spool test directory");
        }
    }

    #[test]
    fn encrypts_records_and_recovers_them_after_reopen() {
        let directory = TestDirectory::new();
        let payload = br#"{"event_type":"AUTH_ACTIVITY","username":"alice"}"#;
        let mut spool = EncryptedSpool::open(&directory.0, 1024 * 1024).expect("open spool");
        let id = spool.append(payload).expect("persist encrypted record");

        let record_file = fs::read_dir(&directory.0)
            .expect("read spool directory")
            .filter_map(Result::ok)
            .find(|entry| entry.path().extension().is_some_and(|ext| ext == "evt"))
            .expect("record file exists");
        let raw = fs::read(record_file.path()).expect("read encrypted file");
        assert!(!raw.windows(payload.len()).any(|window| window == payload));

        let reopened = EncryptedSpool::open(&directory.0, 1024 * 1024).expect("reopen spool");
        let pending = reopened
            .pending_records(10)
            .expect("decrypt pending records");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, id);
        assert_eq!(pending[0].event, payload);
    }

    #[test]
    fn rejects_tampered_records() {
        let directory = TestDirectory::new();
        let mut spool = EncryptedSpool::open(&directory.0, 1024 * 1024).expect("open spool");
        spool.append(b"event").expect("persist record");
        let record_path = fs::read_dir(&directory.0)
            .expect("read spool directory")
            .filter_map(Result::ok)
            .find(|entry| entry.path().extension().is_some_and(|ext| ext == "evt"))
            .expect("record file exists")
            .path();
        let mut bytes = fs::read(&record_path).expect("read encrypted record");
        bytes[16] ^= 1;
        fs::write(&record_path, bytes).expect("tamper with encrypted record");

        assert!(
            spool
                .pending_records(10)
                .expect_err("tampered record must be rejected")
                .contains("authentication failed")
        );
    }

    #[test]
    fn writer_persists_queued_events_before_clean_shutdown() {
        let directory = TestDirectory::new();
        let writer =
            super::SpoolWriter::start(&directory.0, 1024 * 1024, 4).expect("start spool writer");
        writer
            .try_enqueue(br#"{"event_type":"FILE_CREATE"}"#)
            .expect("enqueue event");
        writer.stop().expect("persist queued events before stop");

        let spool = EncryptedSpool::open(&directory.0, 1024 * 1024).expect("open spool");
        assert_eq!(
            spool
                .pending_records(10)
                .expect("read pending events")
                .len(),
            1
        );
    }

    #[test]
    fn enforces_spool_capacity_and_acknowledges_records() {
        let directory = TestDirectory::new();
        let mut spool = EncryptedSpool::open(&directory.0, 48).expect("open spool");
        let id = spool.append(b"event").expect("persist record");
        assert!(
            spool
                .append(b"second event exceeding remaining space")
                .is_err()
        );
        spool.acknowledge(id).expect("acknowledge record");
        assert!(spool.pending_records(10).expect("read spool").is_empty());
    }
}
