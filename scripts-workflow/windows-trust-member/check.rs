
#[cfg(all(test, windows))]
mod readonly_member_acceptance {
    use super::*;
    use base64::Engine as _;
    use sha2::Digest as _;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_SYSTEM_STORE_CURRENT_USER_ID, CERT_SYSTEM_STORE_LOCAL_MACHINE_ID,
        CERT_SYSTEM_STORE_LOCATION_SHIFT,
    };

    #[test]
    fn windows_public_root_membership_is_not_verified_trust() -> Result<()> {
        ensure!(std::env::var("RUNNER_ENVIRONMENT")? == "github-hosted");
        ensure!(std::env::var("GITHUB_REPOSITORY")? == "dompling/NetVerge");
        ensure!(std::env::var("GITHUB_REF")? == "refs/heads/test/windows-readonly-trust-status");

        let der = STANDARD.decode(std::env::var("NV_PUBLIC_ROOT_DER")?)?;
        let fingerprint: String = Sha256::digest(&der).iter().map(|b| format!("{b:02x}")).collect();
        ensure!(fingerprint == std::env::var("NV_PUBLIC_ROOT_SHA256")?);

        // The machine Root was independently selected by the read-only OS probe.
        // CurrentUser Root may inherit it; this is not proof of user ownership.
        let user = CERT_SYSTEM_STORE_CURRENT_USER_ID << CERT_SYSTEM_STORE_LOCATION_SHIFT;
        let machine = CERT_SYSTEM_STORE_LOCAL_MACHINE_ID << CERT_SYSTEM_STORE_LOCATION_SHIFT;
        let deny = [
            windows_store_match("Disallowed", user, &der),
            windows_store_match("Disallowed", machine, &der),
        ];
        let (expected, wire_value) = if deny == [MitmStoreMatch::Absent; 2] {
            (MitmTrustAssessment::PresentUnverified, "present_unverified")
        } else {
            // A missing deny store is NOT evidence that it contains no entries.
            ensure!(deny.contains(&MitmStoreMatch::Unknown) && !deny.contains(&MitmStoreMatch::Present));
            ensure!(std::env::var("NV_DENY_UNAVAILABLE")? == "yes");
            (MitmTrustAssessment::Unknown, "unknown")
        };
        for _ in 0..3 {
            let status = inspect_native(&der, fingerprint.clone());
            ensure!(status.fingerprint.as_deref() == Some(fingerprint.as_str()));
            ensure!(status.system_store == MitmStoreMatch::Present);
            ensure!(status.assessment == expected);
            let wire = serde_json::to_value(&status)?;
            ensure!(wire["systemStore"] == "present" && wire["assessment"] == wire_value);
            ensure!(wire.as_object().map(|obj| obj.len()) == Some(4));
        }
        println!("PASS: native_reads=3/3 system_root=present assessment={wire_value} promoted_to_verified=0");
        Ok(())
    }
}
