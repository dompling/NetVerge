#[path = "../../src-tauri/src/core/mitm/module_manager/subscription/review_identity.rs"]
mod review_identity;

use review_identity::{ReviewIdentity, ReviewIdentityError, check_review_identity};

const MANIFEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const REVISION: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BASELINE: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const OTHER: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn approved() -> ReviewIdentity<'static> {
    ReviewIdentity {
        profile_uid: "profile-a",
        module_id: "module-a",
        manifest_sha256: MANIFEST,
        revision_sha256: REVISION,
        baseline_sha256: Some(BASELINE),
    }
}

#[test]
fn exact_identity_matches() {
    assert_eq!(check_review_identity(&approved(), &approved()), Ok(()));
}

#[test]
fn first_revision_without_baseline_matches() {
    let first = ReviewIdentity {
        baseline_sha256: None,
        ..approved()
    };
    assert_eq!(check_review_identity(&first, &first), Ok(()));
}

#[test]
fn rejects_profile_and_module_switches() {
    let review = approved();
    let mut current = review;
    current.profile_uid = "profile-b";
    assert_eq!(
        check_review_identity(&review, &current),
        Err(ReviewIdentityError::ProfileChanged)
    );
    current = review;
    current.module_id = "module-b";
    assert_eq!(
        check_review_identity(&review, &current),
        Err(ReviewIdentityError::ModuleChanged)
    );
}

#[test]
fn rejects_manifest_drift_and_assets_only_drift() {
    let review = approved();
    let mut current = review;
    current.manifest_sha256 = OTHER;
    assert_eq!(
        check_review_identity(&review, &current),
        Err(ReviewIdentityError::ManifestChanged)
    );
    current = review;
    current.revision_sha256 = OTHER;
    assert_eq!(
        check_review_identity(&review, &current),
        Err(ReviewIdentityError::RevisionChanged)
    );
}

#[test]
fn rejects_replaced_removed_and_new_baselines() {
    let review = approved();
    for baseline_sha256 in [Some(OTHER), None] {
        let current = ReviewIdentity { baseline_sha256, ..review };
        assert_eq!(
            check_review_identity(&review, &current),
            Err(ReviewIdentityError::BaselineChanged)
        );
    }
    let absent = ReviewIdentity { baseline_sha256: None, ..review };
    assert_eq!(
        check_review_identity(&absent, &review),
        Err(ReviewIdentityError::BaselineChanged)
    );
}

#[test]
fn rejects_unverified_candidate_invalid_baseline_and_blank_identity() {
    let review = approved();
    let mut current = review;
    current.revision_sha256 = "";
    assert_eq!(
        check_review_identity(&review, &current),
        Err(ReviewIdentityError::InvalidIdentity)
    );
    current = review;
    current.baseline_sha256 = Some("");
    assert_eq!(
        check_review_identity(&review, &current),
        Err(ReviewIdentityError::InvalidIdentity)
    );
    current = review;
    current.profile_uid = " ";
    assert_eq!(
        check_review_identity(&current, &review),
        Err(ReviewIdentityError::InvalidIdentity)
    );
}
