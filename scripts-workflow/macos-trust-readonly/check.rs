
#[cfg(all(test, target_os = "macos"))]
mod macos_readonly_acceptance {
    use super::{MitmStoreMatch, MitmTrustAssessment, ca_der, inspect_native};
    use anyhow::{Context as _, Result, ensure};
    use security_framework::trust_settings::{Domain, TrustSettings};
    use sha2::{Digest as _, Sha256};

    // Apple macOS 15 public root list: https://support.apple.com/en-us/121672
    const APPLE_G3: &str = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179";

    fn digest(der: &[u8]) -> String {
        Sha256::digest(der).iter().map(|b| format!("{b:02x}")).collect()
    }

    // Compare public certificate membership, not arbitrary keychains or private material.
    fn snapshot() -> Result<[Vec<String>; 3]> {
        let mut result = [Vec::new(), Vec::new(), Vec::new()];
        for (domain, hashes) in [Domain::User, Domain::Admin, Domain::System].into_iter().zip(&mut result) {
            for certificate in TrustSettings::new(domain).iter()? {
                hashes.push(digest(&certificate.to_der()));
            }
            hashes.sort_unstable();
        }
        Ok(result)
    }

    #[test]
    fn native_basic_x509_and_domain_membership() -> Result<()> {
        use MitmTrustAssessment::{RootPolicyAccepted, RootPolicyRejected, Unknown};
        let before = snapshot()?;
        let fixture = super::super::public_ca_from_der(include_str!("test-ca.der.b64").trim())?;
        let sample = ca_der(&fixture)?;
        let malformed = [0x01u8, 0x01, 0xff]; // ASN.1 BOOLEAN, never a certificate.
        let root = TrustSettings::new(Domain::System)
            .iter()?
            .map(|cert| cert.to_der())
            .find(|der| digest(der) == APPLE_G3)
            .context("Apple Root CA - G3 not present in the read-only System domain")?;
        ensure!(before[2].iter().any(|hash| hash == APPLE_G3), "root missing from snapshot");
        ensure!(before.iter().all(|domain| !domain.contains(&fixture.sha256_fingerprint)),
            "public-only fixture unexpectedly present in native trust settings");

        let mut checks = 0;
        for pass in 1..=2 {
            for (label, der, expected, wire) in [
                ("fixture", sample.as_slice(), RootPolicyRejected, "root_policy_rejected"),
                ("malformed", malformed.as_slice(), Unknown, "unknown"),
                ("apple_g3", root.as_slice(), RootPolicyAccepted, "root_policy_accepted"),
            ] {
                let hash = digest(der);
                let observed = inspect_native(der, hash.clone());
                let member = |domain: &[String]| {
                    if domain.contains(&hash) { MitmStoreMatch::Present } else { MitmStoreMatch::Absent }
                };
                // The status names map to User and Admin. System is a separate, built-in domain.
                assert_eq!(observed.user_store, member(&before[0]), "User domain: {label}");
                assert_eq!(observed.system_store, member(&before[1]), "Admin domain: {label}");
                assert_eq!(observed.fingerprint.as_deref(), Some(hash.as_str()));
                assert_eq!(observed.assessment, expected, "basic X.509: {label}");
                let json = serde_json::to_value(&observed)?;
                assert_eq!(json["assessment"].as_str(), Some(wire));
                assert_eq!(json["fingerprint"].as_str(), Some(hash.as_str()));
                println!("RESULT: pass={pass} input={label} assessment={wire} user={:?} admin={:?}",
                         observed.user_store, observed.system_store);
                checks += 1;
            }
        }
        ensure!(checks == 6, "missing native assessments");
        ensure!(snapshot()? == before, "public certificate membership changed during assessment");
        println!("PASS: native assessments=6 fixture_rejected=2 malformed_unknown=2 apple_g3_accepted=2");
        println!("PASS: public certificate membership unchanged User={} Admin={} System={}",
                 before[0].len(), before[1].len(), before[2].len());
        println!("PASS: basic X.509 root policy only; no leaf or hostname TLS claim");
        Ok(())
    }
}
