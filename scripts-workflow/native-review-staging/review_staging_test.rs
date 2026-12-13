#[path = "../../src-tauri/src/core/mitm/module_manager/subscription/review_identity.rs"]
mod review_identity;
#[path = "../../src-tauri/src/core/mitm/module_manager/subscription/review_staging.rs"]
mod review_staging;

use review_identity::{ReviewIdentity, ReviewIdentityError};
use review_staging::{ReviewDecision, StagingPlanError, prepare_reviewed_staging};

const MANIFEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REVISION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BASELINE: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const OTHER: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn selected() -> ReviewIdentity<'static> {
    ReviewIdentity {
        profile_uid: "profile-a",
        module_id: "module-a",
        manifest_sha256: MANIFEST,
        revision_sha256: REVISION,
        baseline_sha256: Some(BASELINE),
    }
}

#[test]
fn preview_is_never_an_approved_staging_intent() {
    assert!(matches!(
        prepare_reviewed_staging(ReviewDecision::PreviewOnly, &selected()),
        Err(StagingPlanError::ApprovalRequired)
    ));
}

#[test]
fn preserves_only_the_explicitly_approved_revision() {
    let approved = selected();
    let plan = prepare_reviewed_staging(ReviewDecision::Approved(approved), &selected()).unwrap();
    let identity = plan.identity();
    assert_eq!(identity.profile_uid, "profile-a");
    assert_eq!(identity.module_id, "module-a");
    assert_eq!(identity.manifest_sha256, MANIFEST);
    assert_eq!(identity.revision_sha256, REVISION);
    assert_eq!(identity.baseline_sha256, Some(BASELINE));
}

#[test]
fn rejects_a_new_candidate_even_when_manifest_matches() {
    let current = ReviewIdentity { revision_sha256: OTHER, ..selected() };
    assert!(matches!(
        prepare_reviewed_staging(ReviewDecision::Approved(selected()), &current),
        Err(StagingPlanError::IdentityMismatch(ReviewIdentityError::RevisionChanged))
    ));
}

#[test]
fn rejects_an_approval_with_a_stale_baseline() {
    let current = ReviewIdentity { baseline_sha256: None, ..selected() };
    assert!(matches!(
        prepare_reviewed_staging(ReviewDecision::Approved(selected()), &current),
        Err(StagingPlanError::IdentityMismatch(ReviewIdentityError::BaselineChanged))
    ));
}
