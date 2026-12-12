#[cfg(all(test, windows))]
mod readonly_acceptance {
    use super::*;
    use MitmStoreMatch::{Absent, Present, Unknown};
    use MitmTrustAssessment::{ExplicitlyDistrusted, NotFoundInCheckedStores, PresentUnverified};

    #[test]
    fn windows_readonly_trust_matrix() -> Result<()> {
        let states = [Absent, Present, Unknown];
        let undenied = [
            [NotFoundInCheckedStores, PresentUnverified, MitmTrustAssessment::Unknown],
            [PresentUnverified, PresentUnverified, PresentUnverified],
            [MitmTrustAssessment::Unknown, PresentUnverified, MitmTrustAssessment::Unknown],
        ];
        let mut counts = [0; 4];
        for (i, user) in states.into_iter().enumerate() {
            for (j, system) in states.into_iter().enumerate() {
                for (denied, query_failed, override_expected) in [
                    (true, false, Some(ExplicitlyDistrusted)),
                    (true, true, Some(ExplicitlyDistrusted)),
                    (false, true, Some(MitmTrustAssessment::Unknown)),
                    (false, false, None),
                ] {
                    let result = membership_assessment(user, system, denied, query_failed);
                    assert_eq!(result, override_expected.unwrap_or(undenied[i][j]));
                    counts[match result {
                        ExplicitlyDistrusted => 0,
                        MitmTrustAssessment::Unknown => 1,
                        PresentUnverified => 2,
                        NotFoundInCheckedStores => 3,
                        _ => anyhow::bail!("Membership was promoted beyond a read-only assessment"),
                    }] += 1;
                }
            }
        }
        assert_eq!(counts, [18, 12, 5, 1]);
        println!("PASS: 36 decisions; 18 explicitly distrusted, 12 unknown, 5 present unverified, 1 not found");

        let ca = super::super::public_ca_from_der(include_str!("test-ca.der.b64").trim())?;
        let der = ca_der(&ca)?;
        for _ in 0..3 {
            let status = inspect_native(&der, ca.sha256_fingerprint.clone());
            assert_eq!(status.fingerprint.as_deref(), Some(ca.sha256_fingerprint.as_str()));
            assert_eq!(status.user_store, Absent);
            assert_eq!(status.system_store, Absent);
            assert!(matches!(status.assessment, NotFoundInCheckedStores | MitmTrustAssessment::Unknown));
            let wire = serde_json::to_value(&status)?;
            assert_eq!(wire["userStore"], "absent");
            assert_eq!(wire["systemStore"], "absent");
            assert_eq!(wire.as_object().map(|fields| fields.len()), Some(4));
        }
        println!("PASS: 3 native reads, fixture absent from both root stores; no trust-store changes requested");
        Ok(())
    }
}
