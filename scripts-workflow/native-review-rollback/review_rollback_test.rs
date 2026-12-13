#[path = "../../src-tauri/src/core/mitm/module_manager/subscription/review_identity.rs"]
mod review_identity;
#[path = "../../src-tauri/src/core/mitm/module_manager/subscription/review_staging.rs"]
mod review_staging;
#[path = "../../src-tauri/src/core/mitm/module_manager/subscription/review_rollback.rs"]
mod review_rollback;

use review_identity::ReviewIdentity;
use review_rollback::{RetainedRevisions, RollbackSelectionError};
use review_staging::{ReviewDecision, prepare_reviewed_staging};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn record(revision_sha256: &'static str) -> ReviewIdentity<'static> {
    ReviewIdentity {
        profile_uid: "profile-a",
        module_id: "module-a",
        manifest_sha256: A,
        revision_sha256,
        baseline_sha256: None,
    }
}

fn retain(
    catalog: &mut RetainedRevisions<'static>,
    identity: ReviewIdentity<'static>,
) -> Result<(), RollbackSelectionError> {
    let plan = prepare_reviewed_staging(ReviewDecision::Approved(identity), &identity).unwrap();
    catalog.retain_approved(&plan)
}

#[test]
fn selects_exact_retained_approved_revision_without_mutation() {
    let mut catalog = RetainedRevisions::new(2);
    retain(&mut catalog, record(A)).unwrap();
    retain(&mut catalog, record(B)).unwrap();
    let current = record(C);
    assert_eq!(catalog.select(&current, C, A).unwrap().revision_sha256, A);
    assert_eq!(catalog.select(&current, C, B).unwrap().revision_sha256, B);
    assert_eq!(current.revision_sha256, C);
}

#[test]
fn refuses_preview_only_and_missing_target() {
    let mut catalog = RetainedRevisions::new(2);
    retain(&mut catalog, record(A)).unwrap();
    assert!(prepare_reviewed_staging(ReviewDecision::PreviewOnly, &record(B)).is_err());
    assert!(matches!(
        catalog.select(&record(C), C, B),
        Err(RollbackSelectionError::NotRetained)
    ));
}

#[test]
fn refuses_changed_current_active_target_and_invalid_current() {
    let catalog = RetainedRevisions::new(2);
    assert!(matches!(
        catalog.select(&record(C), B, A),
        Err(RollbackSelectionError::CurrentChanged)
    ));
    assert!(matches!(
        catalog.select(&record(C), C, C),
        Err(RollbackSelectionError::AlreadyActive)
    ));
    assert!(matches!(
        catalog.select(&record(""), "", A),
        Err(RollbackSelectionError::InvalidCurrent)
    ));
}

#[test]
fn refuses_foreign_profile_and_module() {
    let mut catalog = RetainedRevisions::new(2);
    retain(&mut catalog, record(A)).unwrap();
    let profile = ReviewIdentity { profile_uid: "profile-b", ..record(B) };
    let module = ReviewIdentity { module_id: "module-b", ..record(B) };
    for foreign in [profile, module] {
        assert_eq!(retain(&mut catalog, foreign), Err(RollbackSelectionError::WrongScope));
        assert!(matches!(
            catalog.select(&foreign, B, A),
            Err(RollbackSelectionError::NotRetained)
        ));
    }
}

#[test]
fn refuses_digest_alias_and_full_catalog_without_eviction() {
    let mut catalog = RetainedRevisions::new(1);
    retain(&mut catalog, record(A)).unwrap();
    retain(&mut catalog, record(A)).unwrap();
    let alias = ReviewIdentity { manifest_sha256: B, ..record(A) };
    assert_eq!(retain(&mut catalog, alias), Err(RollbackSelectionError::RevisionConflict));
    assert_eq!(retain(&mut catalog, record(B)), Err(RollbackSelectionError::RetentionFull));
    assert_eq!(catalog.select(&record(C), C, A).unwrap().manifest_sha256, A);
}
