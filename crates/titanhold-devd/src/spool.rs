use std::collections::hash_map::RandomState;
use std::fs::{self, OpenOptions};
use std::hash::BuildHasher;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use titanhold_intel_proto::{AgentStatus, TaskReportStatus};

static SPOOL_SEQ: AtomicU64 = AtomicU64::new(0);

/// Secret-free heartbeat record queued on disk during outbound outages.
///
/// `agent_id` and `agent_key` (`thk_*`) are NEVER persisted in spool files and are
/// re-attached from `0600 harness-key.json` when flushing upon reconnection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpooledHeartbeat {
    pub status: Option<AgentStatus>,
    pub quota_pct: Option<u8>,
    pub host_summary: String,
    pub current_task_id: Option<String>,
    pub captured_at: DateTime<Utc>,
}

/// Secret-free task progress report queued on disk during outbound outages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpooledTaskReport {
    pub task_id: String,
    pub status: TaskReportStatus,
    pub progress_pct: Option<u8>,
    pub summary: String,
    pub commit_sha64: Option<String>,
    pub pr_url: Option<String>,
    pub artifacts: Vec<String>,
    pub captured_at: DateTime<Utc>,
}

/// Secret-free envelope persisted inside the bounded offline disk spool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", rename_all = "snake_case")]
pub enum SpoolEnvelope {
    Heartbeat(SpooledHeartbeat),
    TaskReport(SpooledTaskReport),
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

/// Bounded FIFO disk spool protecting heartbeats and task reports during outages.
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

    /// Writes a secret-free envelope to the spool and evicts oldest entries if above capacity.
    pub fn enqueue(&self, envelope: &SpoolEnvelope) -> Result<PathBuf, SpoolError> {
        let ts = Utc::now().timestamp_millis();
        let pid = std::process::id();
        let seq = SPOOL_SEQ.fetch_add(1, Ordering::Relaxed);
        let rand = RandomState::new().hash_one((ts, pid, seq));
        let filename = format!("{ts:013}-{pid}-{seq:08}-{rand:016x}.json");
        let path = self.dir.join(&filename);
        let tmp_path = self
            .dir
            .join(format!(".tmp-{ts:013}-{pid}-{seq:08}-{rand:016x}"));

        let bytes = serde_json::to_vec(envelope)?;

        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
        }

        let mut file = open_opts.open(&tmp_path).map_err(|source| SpoolError::Io {
            path: tmp_path.clone(),
            source,
        })?;

        let write_res = (|| -> std::io::Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            Ok(())
        })();
        drop(file);
        if let Err(source) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(SpoolError::Io {
                path: tmp_path,
                source,
            });
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(source) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
                let _ = fs::remove_file(&tmp_path);
                return Err(SpoolError::Io {
                    path: tmp_path,
                    source,
                });
            }
        }

        if let Err(source) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(SpoolError::Io { path, source });
        }

        #[cfg(unix)]
        if let Ok(dir_handle) = fs::File::open(&self.dir) {
            let _ = dir_handle.sync_all();
        }

        self.enforce_capacity()?;
        Ok(path)
    }

    /// Loads up to `limit` valid queued entries in FIFO (oldest-first) order.
    ///
    /// Corrupt or unreadable `.json` entries are quarantined out of the queue so a single
    /// truncated file can never wedge delivery of subsequent valid entries.
    pub fn peek_oldest(&self, limit: usize) -> Result<Vec<(PathBuf, SpoolEnvelope)>, SpoolError> {
        let files = self.list_sorted_files()?;
        let mut items = Vec::new();
        for path in files {
            if items.len() >= limit {
                break;
            }
            let raw = match fs::read(&path) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!(
                        "{{\"level\":\"warn\",\"component\":\"titanhold-devd-spool\",\"event\":\"spool_read_error\",\"path\":{:?},\"error\":{:?}}}",
                        path.display().to_string(),
                        err.to_string()
                    );
                    let _ = self.quarantine(&path, "corrupt");
                    continue;
                }
            };
            let env: SpoolEnvelope = match serde_json::from_slice(&raw) {
                Ok(parsed) => parsed,
                Err(err) => {
                    eprintln!(
                        "{{\"level\":\"warn\",\"component\":\"titanhold-devd-spool\",\"event\":\"spool_corrupt_quarantined\",\"path\":{:?},\"error\":{:?}}}",
                        path.display().to_string(),
                        err.to_string()
                    );
                    let _ = self.quarantine(&path, "corrupt");
                    continue;
                }
            };
            items.push((path, env));
        }
        Ok(items)
    }

    /// Moves a corrupt or permanently rejected spool entry aside so it is no longer replayed.
    pub fn quarantine(&self, path: &Path, suffix: &str) -> Result<PathBuf, SpoolError> {
        let safe_suffix: String = suffix
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let ext = if safe_suffix.is_empty() {
            "corrupt"
        } else {
            &safe_suffix
        };
        let stem = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("entry.json");
        let seq = SPOOL_SEQ.fetch_add(1, Ordering::Relaxed);
        let target = self
            .dir
            .join(format!("{stem}.{}-{seq:08}.{ext}", std::process::id()));
        match fs::rename(path, &target) {
            Ok(()) => {
                self.prune_quarantined(ext);
                Ok(target)
            }
            Err(_) => {
                let _ = self.remove(path);
                Ok(path.to_path_buf())
            }
        }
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

    fn prune_quarantined(&self, ext: &str) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some(ext))
            .collect();
        let cap = self.max_entries.min(32);
        if files.len() > cap {
            files.sort();
            let overflow = files.len() - cap;
            for old_path in files.into_iter().take(overflow) {
                let _ = fs::remove_file(old_path);
            }
        }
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
    use tempfile::TempDir;

    fn sample_hb(label: &str) -> SpoolEnvelope {
        SpoolEnvelope::Heartbeat(SpooledHeartbeat {
            status: Some(AgentStatus::Online),
            quota_pct: Some(90),
            host_summary: format!("node {label}"),
            current_task_id: None,
            captured_at: Utc::now(),
        })
    }

    #[test]
    fn enqueue_evicts_oldest_and_drains_fifo_without_secrets() {
        let tmp = TempDir::new().unwrap();
        let spool = DiskSpool::open(tmp.path().to_path_buf(), 3).unwrap();

        spool.enqueue(&sample_hb("h1")).unwrap();
        spool.enqueue(&sample_hb("h2")).unwrap();
        spool.enqueue(&sample_hb("h3")).unwrap();
        let last = spool.enqueue(&sample_hb("h4")).unwrap();

        assert_eq!(spool.depth(), 3);
        let raw = fs::read_to_string(&last).unwrap();
        assert!(!raw.contains("thk_"));
        assert!(!raw.contains("agent_key"));

        let items = spool.peek_oldest(10).unwrap();
        let labels: Vec<String> = items
            .iter()
            .map(|(_, env)| match env {
                SpoolEnvelope::Heartbeat(hb) => hb.host_summary.clone(),
                SpoolEnvelope::TaskReport(_) => unreachable!(),
            })
            .collect();
        assert_eq!(labels, vec!["node h2", "node h3", "node h4"]);

        spool.remove(&items[0].0).unwrap();
        assert_eq!(spool.depth(), 2);
    }

    #[test]
    fn corrupt_head_entry_is_quarantined_without_wedging_spool() {
        let tmp = TempDir::new().unwrap();
        let spool = DiskSpool::open(tmp.path().to_path_buf(), 8).unwrap();

        let corrupt_path = tmp.path().join("0000000000001-0-00000000-deadbeef.json");
        fs::write(&corrupt_path, b"{truncated").unwrap();

        let valid_path = spool.enqueue(&sample_hb("healthy")).unwrap();
        let fname = valid_path.file_name().unwrap().to_str().unwrap();
        assert!(fname.contains(&format!("-{}-", std::process::id())));

        let items = spool.peek_oldest(4).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].0, valid_path);
        assert!(!corrupt_path.exists());
        assert_eq!(spool.depth(), 1);
    }
}
