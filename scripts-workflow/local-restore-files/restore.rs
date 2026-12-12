
#[cfg(all(test, windows, feature = "netverge-windows-test"))]
mod netverge_local_restore_acceptance {
    use crate::{cmd::backup, config::{Config, profiles::PROFILE_WRITE_LOCK}, utils::dirs};
    use anyhow::{ensure, Result};
    use std::{env, fs, os::windows::fs::OpenOptionsExt, path::PathBuf, time::Duration};

    struct OwnedFixture(PathBuf);
    impl Drop for OwnedFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn local_restore_file_phase() -> Result<()> {
        ensure!(env::var("RUNNER_ENVIRONMENT")? == "github-hosted");
        ensure!(env::var("NETVERGE_TEST_DISPOSABLE")? == "yes");
        ensure!(env::var("GITHUB_REPOSITORY")? == "dompling/NetVerge");
        ensure!(env::var("GITHUB_REF")? == "refs/heads/test/windows-local-backup-archive");
        ensure!(env::var_os("NETVERGE_MITM_ROUTE_DEV_CONFIG").is_none());
        ensure!(dirs::APP_ID == "io.github.dompling.netverge.mitm-test");
        let home = dirs::app_home_dir()?;
        ensure!(home == PathBuf::from(env::var("APPDATA")?).join(dirs::APP_ID));
        ensure!(!home.try_exists()?);
        fs::create_dir(&home)?;
        let guard = OwnedFixture(home.clone());
        let profiles = dirs::app_profiles_dir()?;
        let backup_dir = dirs::local_backup_dir()?;
        ensure!(backup_dir.parent() == Some(home.as_path()));
        ensure!(profiles == home.join("profiles"));
        let expected: [(&str, &[u8]); 7] = [
            ("profiles/plain.yaml", b"name: saved\n"),
            ("profiles/Lsample/config.yaml", b"mode: rule\n"),
            ("profiles/Lsample/notes/sample.txt", b"recovered synthetic note\n"),
            ("config.yaml", b"mode: rule\n"),
            ("verge.yaml", b"language: en\n"),
            ("dns_config.yaml", b"enable: false\n"),
            ("profiles.yaml", b"current: Lsample\nitems: []\n"),
        ];
        fs::create_dir_all(profiles.join("Lsample").join("notes"))?;
        for (path, bytes) in expected {
            fs::write(home.join(path), bytes)?;
        }
        // Native backup creation here supplies the recovery input; no upload or WebDAV.
        backup::create_local_backup().await.map_err(|e| anyhow::anyhow!("{e}"))?;
        let files = backup::list_local_backup().await.map_err(|e| anyhow::anyhow!("{e}"))?;
        ensure!(files.len() == 1);
        let name = files[0].filename.as_str().to_owned();
        let archive = backup_dir.join(&name);
        ensure!(archive.parent() == Some(backup_dir.as_path()));
        let initial_zip = fs::read(&archive)?;
        for (path, _) in expected {
            fs::remove_file(home.join(path))?;
        }
        fs::remove_dir(profiles.join("Lsample").join("notes"))?;
        let newer: [(&str, &[u8]); 4] = [
            ("config.yaml", b"mode: direct\n"),
            ("verge.yaml", b"language: fr\n"),
            ("profiles.yaml", b"items: []\n"),
            ("profiles/plain.yaml", b"name: newer\n"),
        ];
        for (path, bytes) in newer {
            fs::write(home.join(path), bytes)?;
        }
        let sentinel = home.join("keep.local");
        fs::write(&sentinel, b"unrelated local state")?;
        let draft = Config::verge().await;
        ensure!(draft.latest_arc().language.as_deref() == Some("fr"));
        let unchanged = || -> Result<()> {
            for (path, bytes) in newer {
                ensure!(fs::read(home.join(path))?.as_slice() == bytes);
            }
            ensure!(!profiles.join("Lsample").join("config.yaml").try_exists()?);
            ensure!(!profiles.join("Lsample").join("notes").try_exists()?);
            ensure!(fs::read(&sentinel)?.as_slice() == b"unrelated local state");
            Ok(())
        };
        unchanged()?;
        // At this pinned blob the restore awaits PROFILE_WRITE_LOCK after extracting.
        // Finalization itself requires the config write lock. Keep BOTH held across
        // the whole operation, including dropping its non-spawned, owned future.
        {
            let _profile_guard = PROFILE_WRITE_LOCK.lock().await;
            let _config_guard = Config::lock_config_write().await;
            ensure!(backup::restore_local_backup("missing.zip".to_owned()).await.is_err());
            unchanged()?;
            fs::write(backup_dir.join("empty.zip"), b"")?;
            ensure!(backup::restore_local_backup("empty.zip".to_owned()).await.is_err());
            unchanged()?;
            println!("PASS: missing and empty local archives rejected; changed files, absent nested files and unrelated local state preserved");

            let mut restore = Box::pin(backup::restore_local_backup(name));
            let observer = async {
                loop {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    // Confirm extraction has written ALL changed and missing files
                    // and closed its reader. Timeouts are failures, never evidence.
                    if expected.iter().all(|(path, bytes)| {
                        fs::read(home.join(path)).is_ok_and(|v| v.as_slice() == *bytes)
                    }) && fs::OpenOptions::new().read(true).share_mode(0).open(&archive).is_ok() {
                        break;
                    }
                }
            };
            tokio::select! {
                biased;
                _ = &mut restore => anyhow::bail!("restore returned before the locked file phase was verified"),
                result = tokio::time::timeout(Duration::from_secs(30), observer) => result?,
            }
            drop(restore);
            ensure!(PROFILE_WRITE_LOCK.try_lock().is_err());
            ensure!(Config::try_lock_config_write().is_err());
            ensure!(draft.latest_arc().language.as_deref() == Some("fr"));
            ensure!(fs::read(&sentinel)?.as_slice() == b"unrelated local state");
            ensure!(fs::read(&archive)? == initial_zip);
            // Check the product home before OwnedFixture can remove any evidence.
            let mut leftovers = 0usize;
            for entry in fs::read_dir(&home)? {
                if entry?.file_name().to_string_lossy().starts_with(".nvtmp-restore-") {
                    leftovers += 1;
                }
            }
            ensure!(leftovers == 0, "found {leftovers} restore staging entries after successful local file restore");
            println!("PASS: successful local file restore; .nvtmp-restore-* entries before fixture teardown={leftovers}");
            println!("PASS: native restore wrote 7 expected files (4 replacements, 3 recreated), including a missing nested directory; archive and unrelated state unchanged");
            println!("PASS: dropped native restore future while both write guards remained held; memory stayed fr, disk restored en; no runtime finalization");
        }
        drop(guard);
        ensure!(!home.try_exists()?);
        println!("PASS: disposable restore identity and synthetic backups removed");
        Ok(())
    }
}
