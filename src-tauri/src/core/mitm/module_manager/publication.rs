use super::{ErrorKind, Path, Result, ensure, write_atomic_private};
use anyhow::Context as _;

// Keep this in sync with MAX_MODULE_BUNDLE_BYTES in engines/whistle/rewrite-rules.cjs.
const MAX_MODULE_BUNDLE_BYTES: usize = 32 * 1024;

pub(super) fn check_snapshot_size(bytes: usize) -> Result<()> {
    ensure!(
        bytes <= MAX_MODULE_BUNDLE_BYTES,
        "compiled module snapshot exceeds size limit"
    );
    Ok(())
}

pub(super) fn replace_optional(path: &Path, bytes: Option<&[u8]>) -> Result<()> {
    if let Some(bytes) = bytes {
        return write_atomic_private(path, bytes);
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn commit_approval(store_path: &Path, next: &[u8], publish: impl FnOnce() -> Result<()>) -> Result<()> {
    let previous = match super::super::settings::read_bounded(store_path) {
        Ok(bytes) => Some(bytes),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == ErrorKind::NotFound) =>
        {
            None
        }
        Err(error) => return Err(error),
    };
    write_atomic_private(store_path, next)?;
    if let Err(publication_error) = publish() {
        if let Err(restore_error) = replace_optional(store_path, previous.as_deref()) {
            return Err(restore_error).with_context(|| {
                format!(
                    "could not restore the previous approval after snapshot publication failed: {publication_error:#}"
                )
            });
        }
        return Err(publication_error).context("snapshot publication failed; previous approval restored");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn oversized_snapshot_rejected_at_reader_boundary() {
        assert!(check_snapshot_size(32 * 1024).is_ok());
        assert!(check_snapshot_size(32 * 1024 + 1).is_err());
    }

    #[test]
    fn failed_publication_restores_original_or_absent_store() -> Result<()> {
        static RUN: AtomicUsize = AtomicUsize::new(0);
        let temp = std::env::temp_dir().join(format!(
            "netverge-publication-{}-{}",
            std::process::id(),
            RUN.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&temp)?;
        let store = temp.join("approval.json");
        let result = (|| -> Result<()> {
            assert!(commit_approval(&store, b"candidate", || anyhow::bail!("fixture failure")).is_err());
            assert!(!store.exists());
            write_atomic_private(&store, b"old")?;
            assert!(commit_approval(&store, b"candidate", || anyhow::bail!("fixture failure")).is_err());
            assert_eq!(std::fs::read(&store)?, b"old");
            Ok(())
        })();
        let _ = std::fs::remove_dir_all(temp);
        result
    }
}
