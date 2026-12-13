//! Two-phase activation in an existing, private module revision directory.
//! The caller must hold that profile's mutation lock and supply fresh identity
//! from its verified staged bytes. This helper is not registered as an app command.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use super::review_identity::ReviewIdentity;
use super::review_staging::{ReviewDecision, StagingPlanError, prepare_reviewed_staging};

const ACTIVE_FILE: &str = "active-revision";
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub(super) enum ApplyError {
    Review(StagingPlanError),
    MissingBaseline,
    BaselineChanged,
    AlreadyActive,
    Disk(io::Error),
    Switch(io::Error),
    Rollback { cause: io::Error, restore: io::Error },
}

/// Both methods must report only once the requested runtime state is confirmed.
pub(super) trait Activation {
    fn activate(&mut self, revision: &str) -> io::Result<()>;
    fn restore(&mut self, revision: &str) -> io::Result<()>;
}

fn reject_link(meta: &fs::Metadata) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::other("revision store reparse point"));
        }
    }
    if meta.file_type().is_symlink() {
        return Err(io::Error::other("revision store symlink"));
    }
    Ok(())
}

fn read_active(path: &Path) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    reject_link(&meta)?;
    if !meta.is_file() || meta.len() != 64 {
        return Err(io::Error::other("invalid active revision file"));
    }
    let mut bytes = Vec::with_capacity(65);
    File::open(path)?.take(65).read_to_end(&mut bytes)?;
    Ok(bytes)
}

struct StagedPointer(PathBuf);

impl Drop for StagedPointer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn stage_pointer(dir: &Path, digest: &str) -> io::Result<StagedPointer> {
    let n = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!(".active-revision-{}-{n}", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    let temporary = StagedPointer(path);
    let result = file.write_all(digest.as_bytes()).and_then(|()| file.sync_all());
    drop(file);
    result?;
    Ok(temporary)
}

fn restore_after_failure(
    runtime: &mut impl Activation,
    previous: &str,
    cause: io::Error,
    publication_failed: bool,
) -> ApplyError {
    if let Err(restore) = runtime.restore(previous) {
        return ApplyError::Rollback { cause, restore };
    }
    if publication_failed {
        ApplyError::Disk(cause)
    } else {
        ApplyError::Switch(cause)
    }
}

/// Preflight and stage before contacting the runtime. Persist the active
/// pointer only after activation is acknowledged. On failure restore the
/// previous runtime before returning, and leave its original pointer intact.
/// This path updates an existing approved version; first install is separate.
/// Process-crash recovery is not provided here.
pub(super) fn apply_in_owned_dir(
    dir: &Path,
    decision: ReviewDecision<'_>,
    staged: &ReviewIdentity<'_>,
    runtime: &mut impl Activation,
) -> Result<(), ApplyError> {
    let plan = prepare_reviewed_staging(decision, staged).map_err(ApplyError::Review)?;
    let revision = plan.identity();
    let previous = revision.baseline_sha256.ok_or(ApplyError::MissingBaseline)?;
    if previous == revision.revision_sha256 {
        return Err(ApplyError::AlreadyActive);
    }

    let meta = fs::symlink_metadata(dir).map_err(ApplyError::Disk)?;
    reject_link(&meta).map_err(ApplyError::Disk)?;
    if !meta.is_dir() {
        return Err(ApplyError::Disk(io::Error::other("invalid revision store")));
    }
    let active = dir.join(ACTIVE_FILE);
    if read_active(&active).map_err(ApplyError::Disk)? != previous.as_bytes() {
        return Err(ApplyError::BaselineChanged);
    }

    let pending = stage_pointer(dir, revision.revision_sha256).map_err(ApplyError::Disk)?;
    if let Err(cause) = runtime.activate(revision.revision_sha256) {
        return Err(restore_after_failure(runtime, previous, cause, false));
    }
    if let Err(cause) = fs::rename(&pending.0, active) {
        return Err(restore_after_failure(runtime, previous, cause, true));
    }
    Ok(())
}
