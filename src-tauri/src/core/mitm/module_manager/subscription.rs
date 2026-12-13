use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, ensure};
use serde::Serialize;
use serde_json::Value;

use super::{ApprovedModuleEntry, mitm_data_dir, read_approval_store};
use crate::{
    config::workspace::{active_workspace_snapshot, validate_workspace_asset_path},
    core::mitm::module_manifest::{CompiledModuleRewrites, RawScriptEntry, parse_and_compile_manifest, sha256_hex},
};

mod transport;

#[derive(Debug, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct ModuleSubscriptionPreview {
    pub id: String,
    pub name: String,
    pub version: String,
    pub manifest_sha256: String,
    pub approved_sha256: Option<String>,
    pub proposed_hostnames: Vec<String>,
    pub changes: Vec<SubscriptionChange>,
    pub unverified_assets: Vec<SubscriptionAsset>,
}

#[derive(Debug, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionChange {
    pub entry: String,
    pub status: SubscriptionChangeKind,
    pub fields: Vec<SubscriptionField>,
}

#[derive(Debug, PartialEq, Eq, Serialize, specta::Type)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionChangeKind {
    Added,
    Removed,
    Changed,
}

#[derive(Debug, Serialize, specta::Type)]
pub struct SubscriptionField {
    pub name: String,
    pub approved: Option<String>,
    pub candidate: Option<String>,
}

#[derive(Debug, Serialize, specta::Type)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionAsset {
    pub entry: String,
    pub path: String,
    pub approved_sha256: Option<String>,
}

type Fields = BTreeMap<String, Value>;
type Entries = BTreeMap<String, Fields>;

fn entry_key(phase: &str, id: &str) -> String {
    format!("{phase}/{}", id.split_once(':').map_or(id, |(_, local)| local))
}

fn add_entries<'a, T: Serialize + 'a>(
    entries: &mut Entries,
    phase: &str,
    items: impl IntoIterator<Item = &'a T>,
) -> Result<()> {
    for (index, item) in items.into_iter().enumerate() {
        let Value::Object(mut object) = serde_json::to_value(item)? else {
            anyhow::bail!("invalid module review record");
        };
        let id = object.remove("id").context("missing module review ID")?;
        let key = entry_key(phase, id.as_str().context("invalid module review ID")?);
        object.remove("source");
        let mut fields = Fields::from([("order".into(), Value::from(index + 1))]);
        for (name, value) in object {
            if name == "match"
                && let Value::Object(condition) = &value
            {
                for (k, v) in condition {
                    fields.insert(format!("match.{k}"), v.clone());
                }
            } else {
                fields.insert(name, value);
            }
        }
        ensure!(entries.insert(key, fields).is_none(), "duplicate review entry");
    }
    Ok(())
}

fn entries<'a>(
    rules: &CompiledModuleRewrites,
    scripts: impl IntoIterator<Item = &'a RawScriptEntry>,
) -> Result<Entries> {
    let mut all = Entries::new();
    add_entries(&mut all, "request-header", &rules.request)?;
    add_entries(&mut all, "response-header", &rules.response)?;
    add_entries(&mut all, "url", &rules.path)?;
    add_entries(&mut all, "response-body", &rules.body)?;
    add_entries(&mut all, "local-response", &rules.local)?;
    add_entries(&mut all, "script", scripts)?;
    Ok(all)
}

fn describe(name: &str, value: &Value) -> String {
    // Changes to payloads, arbitrary values and script arguments are visible
    // without returning those bytes (or a header value) through IPC.
    if matches!(name, "value" | "search" | "argument" | "headers") {
        let bytes = value.as_str().map_or_else(|| value.to_string(), str::to_owned);
        return format!("{} bytes · SHA256 {}", bytes.len(), sha256_hex(bytes.as_bytes()));
    }
    value.as_str().map_or_else(|| value.to_string(), str::to_owned)
}

// IDs shared by both revisions appear once, in the same order in every preview.
fn ordered_keys<'a, T>(left: &'a BTreeMap<String, T>, right: &'a BTreeMap<String, T>) -> BTreeSet<&'a String> {
    let mut keys = BTreeSet::new();
    keys.extend(left.keys());
    keys.extend(right.keys());
    keys
}

fn diff(old: &Entries, new: &Entries) -> Vec<SubscriptionChange> {
    let empty = Fields::new();
    let mut result = Vec::new();
    for key in ordered_keys(old, new) {
        let before = old.get(key);
        let after = new.get(key);
        let status = match (before, after) {
            (None, Some(_)) => SubscriptionChangeKind::Added,
            (Some(_), None) => SubscriptionChangeKind::Removed,
            _ if before == after => continue,
            _ => SubscriptionChangeKind::Changed,
        };
        let before = before.unwrap_or(&empty);
        let after = after.unwrap_or(&empty);
        let mut fields = Vec::new();
        for name in ordered_keys(before, after) {
            let (a, b) = (before.get(name), after.get(name));
            if a != b {
                fields.push(SubscriptionField {
                    name: name.clone(),
                    approved: a.map(|v| describe(name, v)),
                    candidate: b.map(|v| describe(name, v)),
                });
            }
        }
        result.push(SubscriptionChange {
            entry: key.clone(),
            status,
            fields,
        });
    }
    result
}

fn review(raw: &str, store: &super::ProfileApprovalStore) -> Result<ModuleSubscriptionPreview> {
    let parsed = parse_and_compile_manifest("subscription", raw).map_err(|d| {
        anyhow::anyhow!(
            "Invalid native module manifest{}: {}",
            d.line.map_or_else(String::new, |n| format!(" at line {n}")),
            d.message
        )
    })?;
    let manifest = &parsed.manifest;
    let approved: Option<&ApprovedModuleEntry> = store.modules.get(&manifest.id);
    let mut old = match approved {
        Some(base) => entries(&base.approved_rewrites, base.approved_scripts.iter().map(|p| &p.entry))?,
        None => Entries::new(),
    };
    let mut new = entries(&parsed.rewrites, &manifest.scripts)?;
    let mut unverified_assets = Vec::new();
    for script in &manifest.scripts {
        validate_workspace_asset_path(&script.script)?;
        let previous = approved.and_then(|b| b.approved_scripts.iter().find(|p| p.entry.id == script.id));
        unverified_assets.push(SubscriptionAsset {
            entry: entry_key("script", &script.id),
            path: script.script.clone(),
            approved_sha256: previous.map(|pin| pin.source_sha256.clone()),
        });
    }
    for (index, path) in &parsed.map_local_files {
        validate_workspace_asset_path(path)?;
        let rule = parsed
            .rewrites
            .local
            .get(*index)
            .context("invalid local response reference")?;
        let key = entry_key("local-response", &rule.id);
        let previous = approved.and_then(|b| b.approved_rewrites.local.iter().find(|r| r.id == rule.id));
        // The compiler leaves the map-local hash and length empty before asset
        // verification. Neither sentinel is evidence of a change in content.
        for map in [&mut old, &mut new] {
            if let Some(fields) = map.get_mut(&key) {
                fields.remove("bodySha256");
                fields.remove("bodyLen");
            }
        }
        unverified_assets.push(SubscriptionAsset {
            entry: key,
            path: path.clone(),
            approved_sha256: previous.map(|r| r.body_sha256.clone()),
        });
    }
    Ok(ModuleSubscriptionPreview {
        id: manifest.id.clone(),
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        manifest_sha256: sha256_hex(raw.as_bytes()),
        approved_sha256: approved.map(|b| b.approved_sha256.clone()),
        proposed_hostnames: manifest.mitm.as_ref().map_or_else(Vec::new, |m| m.hostnames.clone()),
        changes: diff(&old, &new),
        unverified_assets,
    })
}

fn review_in_dir(dir: &std::path::Path, profile_uid: &str, raw: &str) -> Result<ModuleSubscriptionPreview> {
    review(raw, &read_approval_store(dir, profile_uid)?)
}

static PREVIEW_SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

pub async fn preview(profile_uid: String, source: String) -> Result<ModuleSubscriptionPreview> {
    let dir = mitm_data_dir()?;
    let snap = active_workspace_snapshot();
    ensure!(
        snap.uid.as_deref() == Some(profile_uid.as_str()) && snap.root.is_some(),
        "active profile changed; reload modules"
    );
    let _permit = PREVIEW_SLOT
        .try_acquire()
        .context("a subscription preview is already running")?;
    let raw = transport::fetch(&source).await?;
    tokio::task::spawn_blocking(move || {
        ensure!(
            active_workspace_snapshot() == snap,
            "active profile changed; discard preview"
        );
        let view = review_in_dir(&dir, &profile_uid, &raw)?;
        ensure!(
            active_workspace_snapshot() == snap,
            "active profile changed; discard preview"
        );
        Ok(view)
    })
    .await?
}

#[cfg(test)]
mod tests;
