use crate::config::workspace::ensure_not_symlink_or_reparse;
use anyhow::{Context as _, Result, ensure};
use clash_verge_logging::{Type, logging};
use std::{
    fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
};

// Serialize local publication and compensation, without holding a lock while decompressing.
static PUBLISH: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

enum Undo {
    RemoveDirectory(PathBuf),
    RemoveFile(PathBuf),
    RestoreFile { original: PathBuf, destination: PathBuf },
}

impl Undo {
    fn apply(self) -> std::io::Result<()> {
        match self {
            Self::RemoveDirectory(path) => fs::remove_dir(path),
            Self::RemoveFile(path) => fs::remove_file(path),
            Self::RestoreFile { original, destination } => fs::rename(original, destination),
        }
    }
}

fn ensure_directory(home: &Path, relative: &Path, undo: &mut Vec<Undo>) -> Result<()> {
    let mut path = home.to_path_buf();
    for component in relative.components() {
        path.push(component);
        match fs::create_dir(&path) {
            Ok(()) => undo.push(Undo::RemoveDirectory(path.clone())),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                ensure_not_symlink_or_reparse(&path)?;
                ensure!(path.is_dir(), "restore expected a directory");
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn publish_file(staged: &Path, destination: PathBuf, scratch: &Path, undo: &mut Vec<Undo>) -> Result<()> {
    ensure_not_symlink_or_reparse(&destination)?;
    match fs::symlink_metadata(&destination) {
        Ok(metadata) => {
            ensure!(metadata.is_file(), "restore expected a regular file");
            // A rename alone may succeed on a non-writable file. Check write access without truncation.
            drop(fs::OpenOptions::new().write(true).open(&destination)?);
            #[cfg(unix)]
            fs::set_permissions(staged, metadata.permissions())?;
            let original = scratch.join(undo.len().to_string());
            fs::rename(&destination, &original)?;
            // Record the move before attempting the replacement: that rename can fail too.
            undo.push(Undo::RestoreFile {
                original,
                destination: destination.clone(),
            });
            fs::rename(staged, destination)?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::rename(staged, &destination)?;
            undo.push(Undo::RemoveFile(destination));
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn publish(home: &Path, scratch: &Path, paths: &[PathBuf], undo: &mut Vec<Undo>) -> Result<()> {
    let stage = scratch.join("incoming");
    for relative in paths {
        let staged = stage.join(relative);
        ensure_not_symlink_or_reparse(&staged)?;
        let metadata = fs::symlink_metadata(&staged)?;
        if metadata.is_dir() {
            ensure_directory(home, relative, undo)?;
        } else {
            ensure!(metadata.is_file(), "unexpected staged backup entry");
            let parent = relative.parent().context("missing backup entry parent")?;
            ensure_directory(home, parent, undo)?;
            publish_file(&staged, home.join(relative), scratch, undo)?;
        }
    }
    Ok(())
}

pub(super) fn entry_path(name: &str) -> Result<PathBuf> {
    let relative = Path::new(name);
    ensure!(
        !relative.as_os_str().is_empty() && relative.components().all(|part| matches!(part, Component::Normal(_))),
        "expected a relative backup entry"
    );
    Ok(relative.to_path_buf())
}

// This handles I/O errors during file publication, not crashes or subsequent runtime side effects.
pub(super) fn extract(home: &Path, paths: &[PathBuf], unpack: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    ensure_not_symlink_or_reparse(home)?;
    // Stage on the same volume. Never reuse a pre-existing directory or follow a link.
    let scratch = home.join(format!(".nvtmp-restore-{}", nanoid::nanoid!()));
    let mut directory = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        directory.mode(0o700);
    }
    directory.recursive(false).create(&scratch)?;
    let mut preserve = false;
    let result = (|| -> Result<()> {
        let stage = scratch.join("incoming");
        fs::create_dir(&stage)?;
        unpack(&stage)?;

        let _publish = PUBLISH.lock();
        let mut undo = Vec::new();
        if let Err(error) = publish(home, &scratch, paths, &mut undo) {
            let mut failure = None;
            for action in undo.into_iter().rev() {
                if let Err(err) = action.apply() {
                    failure.get_or_insert(err);
                }
            }
            if let Some(err) = failure {
                // A second I/O error must not delete the only remaining copy of an original file.
                preserve = true;
                return Err(error.context(format!(
                    "restore rollback incomplete ({err}); recovery files retained in {}",
                    scratch.display()
                )));
            }
            return Err(error);
        }
        Ok(())
    })();
    if !preserve && let Err(err) = fs::remove_dir_all(&scratch) {
        logging!(
            warn,
            Type::Backup,
            "Failed to clean local restore staging directory: {err:#}"
        );
    }
    result
}
