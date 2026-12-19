use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use neteye_core::{BlocklistFeedInfo, parse_blocklist_text};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::current_unix_ms;
use crate::tls_dns::https_get_plain_text;

const FEED_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_FEED_DOWNLOAD_BYTES: u64 = 16 * 1024 * 1024;

/// Static definition of a curated, permissive-licensed community DNS blocklist feed.
#[derive(Debug, Clone, Copy)]
pub struct CuratedFeedSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub license: &'static str,
    pub source_url: &'static str,
    pub description: &'static str,
}

/// Curated opt-in community feeds (zero GPL/AGPL; fetched ONLY on explicit user action).
pub const CURATED_BLOCKLIST_FEEDS: &[CuratedFeedSpec] = &[
    CuratedFeedSpec {
        id: "hagezi-light",
        name: "HaGeZi Light (Ads & Trackers)",
        category: "ads_trackers",
        license: "MIT / Permissive",
        source_url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/light.txt",
        description: "Low false-positive everyday ad, telemetry, and tracking protection list.",
    },
    CuratedFeedSpec {
        id: "stevenblack-hosts",
        name: "StevenBlack Unified Hosts",
        category: "adware_malware",
        license: "MIT",
        source_url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        description: "Widely trusted unified adware and malware hosts blocklist.",
    },
    CuratedFeedSpec {
        id: "urlhaus-malware",
        name: "Abuse.ch URLhaus Malware",
        category: "malware",
        license: "CC0-1.0",
        source_url: "https://urlhaus.abuse.ch/downloads/hostfile/",
        description: "Active malware distribution domains curated by Abuse.ch.",
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CachedFeedMeta {
    id: String,
    domain_count: usize,
    sha256: String,
    updated_at_unix_ms: u64,
}

/// Manages offline caching and explicit opt-in HTTPS updates for curated community blocklists.
#[derive(Debug, Clone)]
pub struct BlocklistFeedStore {
    cache_dir: Option<PathBuf>,
}

impl BlocklistFeedStore {
    /// Creates a store backed by `$XDG_DATA_HOME/neteye/blocklists`.
    pub fn with_default_storage() -> Self {
        Self {
            cache_dir: default_blocklist_cache_dir(),
        }
    }

    /// Creates a store backed by an explicit directory (useful for isolated tests).
    pub fn with_cache_dir(dir: PathBuf) -> Self {
        Self {
            cache_dir: Some(dir),
        }
    }

    /// Creates an in-memory-only store that never touches disk.
    pub fn new_in_memory() -> Self {
        Self { cache_dir: None }
    }

    /// Lists all curated feeds enriched with local offline cache metadata.
    pub fn list_feeds(&self) -> Vec<BlocklistFeedInfo> {
        CURATED_BLOCKLIST_FEEDS
            .iter()
            .map(|spec| {
                let meta = self.read_meta(spec.id);
                BlocklistFeedInfo {
                    id: spec.id.to_string(),
                    name: spec.name.to_string(),
                    category: spec.category.to_string(),
                    license: spec.license.to_string(),
                    source_url: spec.source_url.to_string(),
                    description: spec.description.to_string(),
                    cached: meta.is_some(),
                    domain_count: meta.as_ref().map(|m| m.domain_count).unwrap_or(0),
                    sha256_preview: meta
                        .as_ref()
                        .map(|m| m.sha256.chars().take(12).collect::<String>()),
                    updated_at_unix_ms: meta.as_ref().map(|m| m.updated_at_unix_ms),
                }
            })
            .collect()
    }

    /// Loads all previously cached offline feed files into a deduplicated domain vector
    /// without making any network calls.
    pub fn load_all_cached_domains(&self) -> Vec<String> {
        let Some(dir) = &self.cache_dir else {
            return Vec::new();
        };
        let mut all = Vec::new();
        for spec in CURATED_BLOCKLIST_FEEDS {
            let txt_path = dir.join(format!("{}.txt", spec.id));
            if let Ok(content) = fs::read_to_string(txt_path) {
                all.extend(parse_blocklist_text(&content));
            }
        }
        all
    }

    /// Explicitly downloads a single curated feed over HTTPS (TLS), verifies non-empty valid
    /// domains, writes it to the local offline cache with SHA-256 metadata, and returns the
    /// parsed domains.
    pub fn fetch_and_cache_feed(&self, feed_id: &str) -> Result<(BlocklistFeedInfo, Vec<String>), String> {
        let spec = CURATED_BLOCKLIST_FEEDS
            .iter()
            .find(|s| s.id == feed_id)
            .ok_or_else(|| format!("Unknown curated blocklist feed '{feed_id}'."))?;

        let raw_text = https_get_plain_text(
            spec.source_url,
            FEED_DOWNLOAD_TIMEOUT,
            MAX_FEED_DOWNLOAD_BYTES,
        )?;
        self.save_feed_content(spec, &raw_text)
    }

    /// Parses, hashes, and persists already-retrieved feed content (also used in offline tests).
    pub fn save_feed_content(
        &self,
        spec: &CuratedFeedSpec,
        raw_text: &str,
    ) -> Result<(BlocklistFeedInfo, Vec<String>), String> {
        let domains = parse_blocklist_text(raw_text);
        if domains.is_empty() {
            return Err(format!(
                "Feed '{}' contained no valid blocklist domains.",
                spec.name
            ));
        }

        let sha256 = compute_sha256_hex(raw_text.as_bytes());
        let updated_at = current_unix_ms();
        let meta = CachedFeedMeta {
            id: spec.id.to_string(),
            domain_count: domains.len(),
            sha256: sha256.clone(),
            updated_at_unix_ms: updated_at,
        };

        if let Some(dir) = &self.cache_dir {
            fs::create_dir_all(dir)
                .map_err(|err| format!("Failed creating blocklist cache directory: {err}"))?;
            let normalized_dump = domains.join("\n");
            fs::write(dir.join(format!("{}.txt", spec.id)), normalized_dump)
                .map_err(|err| format!("Failed writing cached blocklist '{}': {err}", spec.id))?;
            if let Ok(meta_json) = serde_json::to_string_pretty(&meta) {
                let _ = fs::write(dir.join(format!("{}.meta.json", spec.id)), meta_json);
            }
        }

        let info = BlocklistFeedInfo {
            id: spec.id.to_string(),
            name: spec.name.to_string(),
            category: spec.category.to_string(),
            license: spec.license.to_string(),
            source_url: spec.source_url.to_string(),
            description: spec.description.to_string(),
            cached: true,
            domain_count: domains.len(),
            sha256_preview: Some(sha256.chars().take(12).collect()),
            updated_at_unix_ms: Some(updated_at),
        };
        Ok((info, domains))
    }

    fn read_meta(&self, feed_id: &str) -> Option<CachedFeedMeta> {
        let dir = self.cache_dir.as_ref()?;
        let meta_path = dir.join(format!("{feed_id}.meta.json"));
        let txt_path = dir.join(format!("{feed_id}.txt"));
        if !txt_path.exists() {
            return None;
        }
        let raw = fs::read_to_string(meta_path).ok()?;
        serde_json::from_str(&raw).ok()
    }
}

fn compute_sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn default_blocklist_cache_dir() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return Some(Path::new(&xdg).join("neteye").join("blocklists"));
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return Some(
            Path::new(&home)
                .join(".local")
                .join("share")
                .join("neteye")
                .join("blocklists"),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_lists_and_reloads_offline_cached_blocklist_feeds() {
        let dir = std::env::temp_dir().join(format!(
            "neteye-feeds-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let store = BlocklistFeedStore::with_cache_dir(dir.clone());
        let initial = store.list_feeds();
        assert_eq!(initial.len(), 3);
        assert!(initial.iter().all(|f| !f.cached));

        let sample = "0.0.0.0 ads.feed.example\n||tracker.feed.example^\n";
        let (info, domains) = store
            .save_feed_content(&CURATED_BLOCKLIST_FEEDS[0], sample)
            .expect("save feed content");
        assert!(info.cached);
        assert_eq!(info.domain_count, 2);
        assert_eq!(domains.len(), 2);
        assert!(info.sha256_preview.as_ref().is_some_and(|s| s.len() == 12));

        let after = store.list_feeds();
        assert!(after[0].cached);
        assert_eq!(after[0].domain_count, 2);

        let reloaded = store.load_all_cached_domains();
        assert_eq!(reloaded.len(), 2);
        assert!(reloaded.contains(&"ads.feed.example".to_string()));

        let _ = fs::remove_dir_all(&dir);
    }
}
