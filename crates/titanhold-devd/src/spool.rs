use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use titanhold_intel_proto::{HeartbeatPayload, TelemetryEvent};

static SPOOL_SEQ: AtomicU64 = AtomicU64::new(0);

/// Envelope persisted inside the bounded offline disk spool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", rename_all = "snake_case")]
pub enum SpoolEnvelope {
    Heartbeat(Box<HeartbeatPayload>),
    Event(TelemetryEvent),
}

/// Errors returned by disk spool operations.
#[derive(Debug, Error)]
pub enum SpoolError {
    #[error("spool I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("spool serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Bounded FIFO disk spool protecting heartbeats and events during outbound outages.
#[derive(Debug, Clone)]
pub struct DiskSpool {
    dir: PathBuf,
    max_entries: usize,
}

impl DiskSpool {
    /// Creates or opens a spool directory (`0700` on Unix) capped at `max_entries`.
    pub fn open(dir: PathBuf, max_entries: usize) -> Result<Self, SpoolError> {
        fs::create_dir_all(&dir).map_err(|source| SpoolError::Io {
            path: dir.clone(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
                SpoolError::Io {
                    path: dir.clone(),
                    source,
                }
            })?;
        }
        Ok(Self {
            dir,
            max_entries: max_entries.max(1),
        })
    }

    /// Returns the number of queued spool entries currently on disk.
    pub fn depth(&self) -> usize {
        self.list_sorted_files().map(|v| v.len()).unwrap_or(0)
    }

    /// Writes an envelope to the spool and evicts oldest entries if above capacity.
    pub fn enqueue(&self, envelope: &SpoolEnvelope) -> Result<PathBuf, SpoolError> {
        let ts = Utc::now().timestamp_millis();
        let seq = SPOOL_SEQ.fetch_add(1, Ordering::Relaxed);
        let filename = format!("{ts:013}-{seq:08}.json");
        let path = self.dir.join(filename);
        let tmp_path = self.dir.join(format!(".tmp-{ts:013}-{seq:08}"));

        let bytes = serde_json::to_vec(envelope)?;
        fs::write(&tmp_path, bytes).map_err(|source| SpoolError::Io {
            path: tmp_path.clone(),
            source,
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(
                |source| SpoolError::Io {
                    path: tmp_path.clone(),
                    source,
                },
            )?;
        }

        fs::rename(&tmp_path, &path).map_err(|source| SpoolError::Io {
            path: path.clone(),
            source,
        })?;

        self.enforce_capacity()?;
        Ok(path)
    }

    /// Loads up to `limit` queued entries in FIFO (oldest-first) order.
    pub fn peek_oldest(&self, limit: usize) -> Result<Vec<(PathBuf, SpoolEnvelope)>, SpoolError> {
        let files = self.list_sorted_files()?;
        let mut items = Vec::new();
        for path in files.into_iter().take(limit) {
            let raw = fs::read(&path).map_err(|source| SpoolError::Io {
                path: path.clone(),
                source,
            })?;
            let env: SpoolEnvelope = serde_json::from_slice(&raw)?;
            items.push((path, env));
        }
        Ok(items)
    }

    /// Removes a successfully delivered spool entry from disk.
    pub fn remove(&self, path: &Path) -> Result<(), SpoolError> {
        if path.exists() {
            fs::remove_file(path).map_err(|source| SpoolError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        }
        Ok(())
    }

    fn enforce_capacity(&self) -> Result<(), SpoolError> {
        let files = self.list_sorted_files()?;
        if files.len() > self.max_entries {
            let overflow = files.len() - self.max_entries;
            for old_path in files.into_iter().take(overflow) {
                self.remove(&old_path)?;
            }
        }
        Ok(())
    }

    fn list_sorted_files(&self) -> Result<Vec<PathBuf>, SpoolError> {
        let mut files = Vec::new();
        let entries = fs::read_dir(&self.dir).map_err(|source| SpoolError::Io {
            path: self.dir.clone(),
            source,
        })?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|s| s.to_str()) == Some("json") {
                files.push(path);
            }
        }
        files.sort();
        Ok(files)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tempfile::TempDir;
    use titanhold_intel_proto::{EventCategory, EventSeverity};

    fn sample_event(id: &str) -> SpoolEnvelope {
        SpoolEnvelope::Event(TelemetryEvent::new(
            id.to_string(),
            "dev-01".to_string(),
            EventSeverity::Info,
            EventCategory::SystemHealth,
            format!("event {id}"),
            BTreeMap::new(),
        ))
    }

    #[test]
    fn enqueue_evicts_oldest_and_drains_fifo() {
        let tmp = TempDir::new().unwrap();
        let spool = DiskSpool::open(tmp.path().to_path_buf(), 3).unwrap();

        spool.enqueue(&sample_event("e1")).unwrap();
        spool.enqueue(&sample_event("e2")).unwrap();
        spool.enqueue(&sample_event("e3")).unwrap();
        spool.enqueue(&sample_event("e4")).unwrap();

        assert_eq!(spool.depth(), 3);
        let items = spool.peek_oldest(10).unwrap();
        let ids: Vec<String> = items
            .iter()
            .map(|(_, env)| match env {
                SpoolEnvelope::Event(ev) => ev.event_id.clone(),
                SpoolEnvelope::Heartbeat(_) => unreachable!(),
            })
            .collect();
        assert_eq!(ids, vec!["e2", "e3", "e4"]);

        spool.remove(&items[0].0).unwrap();
        assert_eq!(spool.depth(), 2);
    }
}
