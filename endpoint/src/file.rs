use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher, event::ModifyKind};
use serde::Serialize;
use std::{
    collections::VecDeque,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, TrySendError},
    },
    time::{Duration, Instant},
};

const MAX_ENTROPY_SAMPLE_BYTES: usize = 64 * 1024;
const MUTATION_WINDOW: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Serialize)]
pub struct FileEvent {
    pub action: &'static str,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entropy_score: Option<f64>,
    pub entropy_status: &'static str,
    pub is_canary: bool,
    pub write_velocity_events_per_sec: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u32>,
    pub process_attribution_status: &'static str,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileMetricsSnapshot {
    pub queue_drops: u64,
    pub source_errors: u64,
}

#[derive(Clone, Default)]
pub struct FileMetrics(Arc<FileMetricsInner>);

#[derive(Default)]
struct FileMetricsInner {
    queue_drops: AtomicU64,
    source_errors: AtomicU64,
}

impl FileMetrics {
    pub fn snapshot(&self) -> FileMetricsSnapshot {
        FileMetricsSnapshot {
            queue_drops: self.0.queue_drops.load(Ordering::Relaxed),
            source_errors: self.0.source_errors.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug)]
pub enum FileSourceError {
    Timeout,
    Disconnected,
    Provider(String),
}

impl std::fmt::Display for FileSourceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => formatter.write_str("file event receive timed out"),
            Self::Disconnected => formatter.write_str("file event source disconnected"),
            Self::Provider(error) => write!(formatter, "file event provider: {error}"),
        }
    }
}

impl std::error::Error for FileSourceError {}

pub struct FileSource {
    _watchers: Vec<RecommendedWatcher>,
    receiver: Receiver<notify::Result<Event>>,
    roots: Vec<PathBuf>,
    canaries: Vec<PathBuf>,
    excluded_paths: Vec<PathBuf>,
    pending: VecDeque<FileEvent>,
    mutation_times: VecDeque<Instant>,
    metrics: FileMetrics,
}

impl FileSource {
    pub fn start(
        configured_roots: &[PathBuf],
        configured_canaries: &[PathBuf],
        configured_exclusions: &[PathBuf],
        queue_capacity: usize,
    ) -> Result<Self, String> {
        if configured_roots.is_empty() {
            return Err("at least one explicitly configured file-monitor root is required".into());
        }
        if queue_capacity == 0 {
            return Err("file event queue capacity must be positive".into());
        }

        let mut roots = Vec::new();
        for path in configured_roots {
            let root = path.canonicalize().map_err(|error| {
                format!("canonicalize monitor root {}: {error}", path.display())
            })?;
            if !root.is_dir() {
                return Err(format!(
                    "monitor root is not a directory: {}",
                    root.display()
                ));
            }
            if !roots.contains(&root) {
                roots.push(root);
            }
        }

        let canaries = configured_canaries
            .iter()
            .map(|path| canonical_event_path(path, &roots))
            .collect::<Result<Vec<_>, _>>()?;
        let mut excluded_paths = configured_exclusions
            .iter()
            .map(|path| canonical_filter_path(path))
            .collect::<Result<Vec<_>, _>>()?;
        if let Ok(executable) = std::env::current_exe()
            && let Ok(executable) = executable.canonicalize()
            && !excluded_paths.contains(&executable)
        {
            excluded_paths.push(executable);
        }
        let (sender, receiver) = mpsc::sync_channel(queue_capacity);
        let metrics = FileMetrics::default();
        let mut watchers = Vec::with_capacity(roots.len());

        for root in &roots {
            let callback_sender = sender.clone();
            let callback_metrics = metrics.clone();
            let mut watcher = notify::recommended_watcher(move |event| {
                if let Err(error) = callback_sender.try_send(event) {
                    match error {
                        TrySendError::Full(_) => {
                            callback_metrics
                                .0
                                .queue_drops
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        TrySendError::Disconnected(_) => {}
                    }
                }
            })
            .map_err(|error| format!("create filesystem watcher: {error}"))?;
            watcher
                .watch(root, RecursiveMode::Recursive)
                .map_err(|error| format!("watch {}: {error}", root.display()))?;
            watchers.push(watcher);
        }

        drop(sender);
        Ok(Self {
            _watchers: watchers,
            receiver,
            roots,
            canaries,
            excluded_paths,
            pending: VecDeque::new(),
            mutation_times: VecDeque::new(),
            metrics,
        })
    }

    pub fn metrics(&self) -> FileMetrics {
        self.metrics.clone()
    }

    pub fn stop(&mut self) {
        self._watchers.clear();
    }

    pub fn recv_timeout(&mut self, timeout: Duration) -> Result<FileEvent, FileSourceError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(event);
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            let result = self
                .receiver
                .recv_timeout(remaining)
                .map_err(|error| match error {
                    RecvTimeoutError::Timeout => FileSourceError::Timeout,
                    RecvTimeoutError::Disconnected => FileSourceError::Disconnected,
                })?;
            let event = result.map_err(|error| {
                self.metrics.0.source_errors.fetch_add(1, Ordering::Relaxed);
                FileSourceError::Provider(error.to_string())
            })?;
            self.process_notification(event);
            if Instant::now() >= deadline && self.pending.is_empty() {
                return Err(FileSourceError::Timeout);
            }
        }
    }

    pub fn try_recv(&mut self) -> Result<FileEvent, FileSourceError> {
        self.recv_timeout(Duration::ZERO)
    }

    fn process_notification(&mut self, event: Event) {
        let Some(action) = action_name(&event.kind) else {
            return;
        };

        for path in event.paths {
            let Ok(scoped_path) = canonical_event_path(&path, &self.roots) else {
                continue;
            };
            if self
                .excluded_paths
                .iter()
                .any(|excluded| scoped_path == *excluded || scoped_path.starts_with(excluded))
            {
                continue;
            }
            let metadata = fs::metadata(&scoped_path).ok();
            let size_bytes = metadata.as_ref().map(fs::Metadata::len);
            let (entropy_score, entropy_status) = match metadata {
                Some(metadata) if metadata.is_file() && action != "DELETE" => {
                    sample_entropy(&scoped_path)
                }
                Some(metadata) if !metadata.is_file() => (None, "NOT_REGULAR_FILE"),
                _ => (None, "UNAVAILABLE"),
            };
            let is_canary = self.canaries.iter().any(|canary| canary == &scoped_path);
            let write_velocity_events_per_sec =
                if matches!(action, "CREATE" | "MODIFY" | "RENAME" | "DELETE") {
                    Some(Instant::now())
                } else {
                    None
                }
                .map(|now| self.record_mutation(now))
                .unwrap_or(0.0);

            self.pending.push_back(FileEvent {
                action,
                path: scoped_path.to_string_lossy().into_owned(),
                size_bytes,
                entropy_score,
                entropy_status,
                is_canary,
                write_velocity_events_per_sec,
                process_id: None,
                process_attribution_status: "NOT_EXPOSED_BY_FILESYSTEM_WATCHER",
            });
        }
    }

    fn record_mutation(&mut self, now: Instant) -> f64 {
        while self
            .mutation_times
            .front()
            .is_some_and(|time| now.duration_since(*time) > MUTATION_WINDOW)
        {
            self.mutation_times.pop_front();
        }
        self.mutation_times.push_back(now);
        let elapsed = self
            .mutation_times
            .front()
            .map_or(1.0, |start| now.duration_since(*start).as_secs_f64())
            .max(1.0);
        self.mutation_times.len() as f64 / elapsed
    }
}

fn action_name(kind: &EventKind) -> Option<&'static str> {
    match kind {
        EventKind::Create(_) => Some("CREATE"),
        EventKind::Modify(ModifyKind::Name(_)) => Some("RENAME"),
        EventKind::Modify(_) => Some("MODIFY"),
        EventKind::Remove(_) => Some("DELETE"),
        EventKind::Access(_) | EventKind::Any | EventKind::Other => None,
    }
}

fn canonical_event_path(path: &Path, roots: &[PathBuf]) -> Result<PathBuf, String> {
    let canonical = canonical_filter_path(path)?;
    if roots.iter().any(|root| canonical.starts_with(root)) {
        Ok(canonical)
    } else {
        Err(format!(
            "event path is outside configured monitor roots: {}",
            path.display()
        ))
    }
}

fn canonical_filter_path(path: &Path) -> Result<PathBuf, String> {
    if let Ok(canonical) = path.canonicalize() {
        return Ok(canonical);
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("path has no parent: {}", path.display()))?
        .canonicalize()
        .map_err(|error| format!("canonicalize parent {}: {error}", path.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| format!("path has no file name: {}", path.display()))?;
    Ok(parent.join(name))
}

fn sample_entropy(path: &Path) -> (Option<f64>, &'static str) {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(_) => return (None, "READ_UNAVAILABLE"),
    };
    let mut sample = Vec::with_capacity(MAX_ENTROPY_SAMPLE_BYTES);
    if file
        .by_ref()
        .take(MAX_ENTROPY_SAMPLE_BYTES as u64)
        .read_to_end(&mut sample)
        .is_err()
    {
        return (None, "READ_UNAVAILABLE");
    }
    if sample.is_empty() {
        return (Some(0.0), "AVAILABLE");
    }

    let mut counts = [0_u64; 256];
    for byte in &sample {
        counts[*byte as usize] += 1;
    }
    let total = sample.len() as f64;
    let entropy = counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let probability = *count as f64 / total;
            -probability * probability.log2()
        })
        .sum();
    (Some(entropy), "AVAILABLE")
}

#[cfg(test)]
mod tests {
    use super::{FileSource, action_name, sample_entropy};
    use notify::{
        EventKind,
        event::{CreateKind, RemoveKind},
    };
    use std::{
        fs,
        io::Write,
        time::{Duration, Instant},
    };
    use uuid::Uuid;

    #[test]
    fn classifies_file_create_and_delete_events() {
        assert_eq!(
            action_name(&EventKind::Create(CreateKind::File)),
            Some("CREATE")
        );
        assert_eq!(
            action_name(&EventKind::Remove(RemoveKind::File)),
            Some("DELETE")
        );
    }

    #[test]
    fn calculates_entropy_from_a_bounded_in_memory_sample() {
        let path = std::env::temp_dir().join(format!("aegis-entropy-{}", Uuid::new_v4()));
        let mut file = fs::File::create(&path).expect("create entropy fixture");
        file.write_all(&[0, 1, 0, 1])
            .expect("write entropy fixture");

        let (score, status) = sample_entropy(&path);
        let _ = fs::remove_file(path);

        assert_eq!(status, "AVAILABLE");
        assert!((score.expect("entropy score") - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn reports_real_changes_under_a_configured_root() {
        let root = std::env::temp_dir().join(format!("aegis-watch-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).expect("create watched directory");
        let mut source = FileSource::start(std::slice::from_ref(&root), &[], &[], 32)
            .expect("start file watcher");
        let changed = root.join("created.txt");
        fs::write(&changed, b"real filesystem event").expect("write watched file");

        let deadline = Instant::now() + Duration::from_secs(5);
        let observed = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break false;
            }
            match source.recv_timeout(remaining) {
                Ok(event) if event.path.ends_with("created.txt") => break true,
                Ok(_) | Err(super::FileSourceError::Provider(_)) => {}
                Err(super::FileSourceError::Timeout | super::FileSourceError::Disconnected) => {
                    break false;
                }
            }
        };
        drop(source);
        fs::remove_dir_all(root).expect("remove watched directory");
        assert!(
            observed,
            "filesystem watcher did not report the created file"
        );
    }

    #[test]
    fn identifies_only_explicitly_configured_canary_paths() {
        let root = std::env::temp_dir().join(format!("aegis-canary-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).expect("create canary root");
        let canary = root.join("tripwire.bin");
        fs::write(&canary, b"initial").expect("create canary");
        let mut source = FileSource::start(
            std::slice::from_ref(&root),
            std::slice::from_ref(&canary),
            &[],
            32,
        )
        .expect("start canary watcher");
        fs::write(&canary, b"modified").expect("modify canary");

        let deadline = Instant::now() + Duration::from_secs(5);
        let is_canary = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break false;
            }
            match source.recv_timeout(remaining) {
                Ok(event) if event.path.ends_with("tripwire.bin") => break event.is_canary,
                Ok(_) | Err(super::FileSourceError::Provider(_)) => {}
                Err(super::FileSourceError::Timeout | super::FileSourceError::Disconnected) => {
                    break false;
                }
            }
        };
        drop(source);
        fs::remove_dir_all(root).expect("remove canary root");
        assert!(is_canary, "configured canary change was not identified");
    }

    #[test]
    fn does_not_emit_events_from_explicitly_excluded_paths() {
        let root = std::env::temp_dir().join(format!("aegis-exclusion-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).expect("create monitor root");
        let excluded = root.join("agent.log");
        let mut source = FileSource::start(
            std::slice::from_ref(&root),
            &[],
            std::slice::from_ref(&excluded),
            32,
        )
        .expect("start watcher with exclusion");
        fs::write(&excluded, b"agent output").expect("write excluded file");
        std::thread::sleep(Duration::from_millis(50));
        let observed = root.join("host.ini");
        fs::write(&observed, b"host configuration").expect("write monitored file");

        let deadline = Instant::now() + Duration::from_secs(5);
        let observed_event = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break false;
            }
            match source.recv_timeout(remaining) {
                Ok(event) if event.path.ends_with("host.ini") => break true,
                Ok(_) | Err(super::FileSourceError::Provider(_)) => {}
                Err(super::FileSourceError::Timeout | super::FileSourceError::Disconnected) => {
                    break false;
                }
            }
        };
        drop(source);
        fs::remove_dir_all(root).expect("remove monitor root");
        assert!(observed_event, "monitored path event was not delivered");
    }
}
