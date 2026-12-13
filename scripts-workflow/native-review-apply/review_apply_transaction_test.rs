#[path = "../../src-tauri/src/core/mitm/module_manager/subscription/review_apply_transaction.rs"]
mod review_apply_transaction;
#[path = "../../src-tauri/src/core/mitm/module_manager/subscription/review_identity.rs"]
mod review_identity;
#[path = "../../src-tauri/src/core/mitm/module_manager/subscription/review_staging.rs"]
mod review_staging;

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use review_apply_transaction::{Activation, ApplyError, apply_in_owned_dir};
use review_identity::{ReviewIdentity, ReviewIdentityError};
use review_staging::{ReviewDecision, StagingPlanError};

const OLD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEW: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OTHER: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn create() -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("nv-review-apply-{}-{n}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let fixture = Self(dir);
        fs::write(fixture.active(), OLD).unwrap();
        fixture
    }

    fn active(&self) -> PathBuf {
        self.0.join("active-revision")
    }

    fn assert_pointer(&self, expected: &str) {
        assert_eq!(fs::read(self.active()).unwrap(), expected.as_bytes());
        assert_eq!(fs::read_dir(&self.0).unwrap().count(), 1);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Faults {
    activation: bool,
    remove_pending: bool,
    restoration: bool,
}

struct IsolatedRuntime<'a> {
    dir: &'a Path,
    active: String,
    activations: u8,
    restores: u8,
    faults: Faults,
}

impl<'a> IsolatedRuntime<'a> {
    fn new(dir: &'a Path, faults: Faults) -> Self {
        Self {
            dir,
            active: OLD.to_owned(),
            activations: 0,
            restores: 0,
            faults,
        }
    }
}

impl Activation for IsolatedRuntime<'_> {
    fn activate(&mut self, revision: &str) -> io::Result<()> {
        assert_eq!(fs::read(self.dir.join("active-revision"))?, OLD.as_bytes());
        let staged = fs::read_dir(self.dir)?
            .filter_map(Result::ok)
            .find(|entry| entry.file_name().to_string_lossy().starts_with(".active-revision-"))
            .expect("temporary pointer must exist before activation");
        assert_eq!(fs::read(staged.path())?, revision.as_bytes());
        if self.faults.remove_pending {
            fs::remove_file(staged.path())?;
        }
        self.activations += 1;
        self.active = revision.to_owned();
        if self.faults.activation {
            return Err(io::Error::other("injected activation failure"));
        }
        Ok(())
    }

    fn restore(&mut self, revision: &str) -> io::Result<()> {
        self.restores += 1;
        if self.faults.restoration {
            return Err(io::Error::other("injected restoration failure"));
        }
        self.active = revision.to_owned();
        Ok(())
    }
}

fn approved() -> ReviewIdentity<'static> {
    ReviewIdentity {
        profile_uid: "profile-a",
        module_id: "module-a",
        manifest_sha256: OTHER,
        revision_sha256: NEW,
        baseline_sha256: Some(OLD),
    }
}

#[test]
fn validated_candidate_is_published_only_after_switch_acknowledgement() {
    let f = Fixture::create();
    let mut runtime = IsolatedRuntime::new(&f.0, Faults::default());
    apply_in_owned_dir(&f.0, ReviewDecision::Approved(approved()), &approved(), &mut runtime).unwrap();
    f.assert_pointer(NEW);
    assert_eq!(
        (runtime.active.as_str(), runtime.activations, runtime.restores),
        (NEW, 1, 0)
    );
}

#[test]
fn preview_changed_candidate_and_stale_baseline_leave_old_version_untouched() {
    let f = Fixture::create();
    let mut runtime = IsolatedRuntime::new(&f.0, Faults::default());
    assert!(matches!(
        apply_in_owned_dir(&f.0, ReviewDecision::PreviewOnly, &approved(), &mut runtime),
        Err(ApplyError::Review(StagingPlanError::ApprovalRequired))
    ));
    for (foreign, expected) in [
        (
            ReviewIdentity {
                profile_uid: "profile-b",
                ..approved()
            },
            ReviewIdentityError::ProfileChanged,
        ),
        (
            ReviewIdentity {
                module_id: "module-b",
                ..approved()
            },
            ReviewIdentityError::ModuleChanged,
        ),
    ] {
        assert!(matches!(
            apply_in_owned_dir(&f.0, ReviewDecision::Approved(approved()), &foreign, &mut runtime),
            Err(ApplyError::Review(StagingPlanError::IdentityMismatch(actual))) if actual == expected
        ));
    }
    let changed = ReviewIdentity {
        revision_sha256: OTHER,
        ..approved()
    };
    assert!(matches!(
        apply_in_owned_dir(&f.0, ReviewDecision::Approved(approved()), &changed, &mut runtime),
        Err(ApplyError::Review(StagingPlanError::IdentityMismatch(
            ReviewIdentityError::RevisionChanged
        )))
    ));
    let stale = ReviewIdentity {
        baseline_sha256: Some(OTHER),
        ..approved()
    };
    assert!(matches!(
        apply_in_owned_dir(&f.0, ReviewDecision::Approved(stale), &stale, &mut runtime),
        Err(ApplyError::BaselineChanged)
    ));
    f.assert_pointer(OLD);
    assert_eq!(
        (runtime.active.as_str(), runtime.activations, runtime.restores),
        (OLD, 0, 0)
    );
}

#[test]
fn failed_switch_restores_old_version_and_removes_pending_pointer() {
    let f = Fixture::create();
    let mut runtime = IsolatedRuntime::new(
        &f.0,
        Faults {
            activation: true,
            ..Faults::default()
        },
    );
    let result = apply_in_owned_dir(&f.0, ReviewDecision::Approved(approved()), &approved(), &mut runtime);
    assert!(matches!(result, Err(ApplyError::Switch(error)) if error.to_string() == "injected activation failure"));
    f.assert_pointer(OLD);
    assert_eq!(
        (runtime.active.as_str(), runtime.activations, runtime.restores),
        (OLD, 1, 1)
    );
}

#[test]
fn failed_atomic_publication_restores_runtime_and_keeps_old_disk_pointer() {
    let f = Fixture::create();
    let mut runtime = IsolatedRuntime::new(
        &f.0,
        Faults {
            remove_pending: true,
            ..Faults::default()
        },
    );
    let result = apply_in_owned_dir(&f.0, ReviewDecision::Approved(approved()), &approved(), &mut runtime);
    assert!(matches!(result, Err(ApplyError::Disk(error)) if error.kind() == io::ErrorKind::NotFound));
    f.assert_pointer(OLD);
    assert_eq!(
        (runtime.active.as_str(), runtime.activations, runtime.restores),
        (OLD, 1, 1)
    );
}

#[test]
fn double_failure_keeps_disk_pointer_and_reports_both_errors() {
    let f = Fixture::create();
    let mut runtime = IsolatedRuntime::new(
        &f.0,
        Faults {
            activation: true,
            restoration: true,
            ..Faults::default()
        },
    );
    let result = apply_in_owned_dir(&f.0, ReviewDecision::Approved(approved()), &approved(), &mut runtime);
    assert!(
        matches!(result, Err(ApplyError::Rollback { cause, restore }) if cause.to_string() == "injected activation failure" && restore.to_string() == "injected restoration failure")
    );
    f.assert_pointer(OLD);
    assert_eq!(runtime.restores, 1);
}
