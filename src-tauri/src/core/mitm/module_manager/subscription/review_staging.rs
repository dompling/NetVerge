//! Offline staging intent. This module does not grant approval, fetch assets,
//! write files, or activate a revision. A future caller must source approval
//! from trusted state and hold the profile lock while staging.

use super::review_identity::{ReviewIdentity, ReviewIdentityError, check_review_identity};

pub(super) enum ReviewDecision<'a> {
    PreviewOnly,
    Approved(ReviewIdentity<'a>),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum StagingPlanError {
    ApprovalRequired,
    IdentityMismatch(ReviewIdentityError),
}

pub(super) struct StagingPlan<'a> {
    reviewed: ReviewIdentity<'a>,
}

impl<'a> StagingPlan<'a> {
    pub(super) fn identity(&self) -> &ReviewIdentity<'a> {
        &self.reviewed
    }
}

/// Build an intent for exactly the reviewed candidate, not for the latest
/// remote version. An intent must not be reused after releasing the lock.
pub(super) fn prepare_reviewed_staging<'a>(
    decision: ReviewDecision<'a>,
    current: &ReviewIdentity<'_>,
) -> Result<StagingPlan<'a>, StagingPlanError> {
    let ReviewDecision::Approved(reviewed) = decision else {
        return Err(StagingPlanError::ApprovalRequired);
    };
    check_review_identity(&reviewed, current).map_err(StagingPlanError::IdentityMismatch)?;
    Ok(StagingPlan { reviewed })
}
