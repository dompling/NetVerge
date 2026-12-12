
#[cfg(all(test, windows, feature = "netverge-windows-test"))]
mod netverge_restored_memory_acceptance {
    use crate::{cmd::backup, config::{Config, IVerge, profiles::PROFILE_WRITE_LOCK, workspace::active_workspace_snapshot}, core::CoreManager, utils::dirs};
    use anyhow::{ensure, Result};
    use std::{env, fs, path::PathBuf, time::Duration};

    struct OwnedFixture(PathBuf);
    impl Drop for OwnedFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn restored_memory_before_os_apply() -> Result<()> {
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
        let profile_path = home.join("profiles.yaml");
        let config_path = home.join("config.yaml");
        let verge_path = home.join("verge.yaml");
        let set_local = |uid: &str, language: &str, mode: &str| -> Result<()> {
            let dir = profiles.join(uid);
            fs::create_dir_all(&dir)?;
            fs::write(dir.join("config.yaml"), b"proxies: []\nrules:\n  - MATCH,REJECT\n")?;
            fs::write(&profile_path, format!("current: {uid}\nitems:\n  - uid: {uid}\n    type: local\n    name: Memory Test\n    file: {uid}/config.yaml\n"))?;
            fs::write(&config_path, format!("mode: {mode}\nallow-lan: false\ntun: {{enable: false}}\ndns: {{enable: false}}\n"))?;
            fs::write(&verge_path, format!("language: {language}\nenable_system_proxy: false\nenable_tun_mode: false\nenable_dns_settings: false\nenable_proxy_guard: false\nauto_check_update: false\n"))?;
            Ok(())
        };
        set_local("Lsaved", "en", "rule")?;
        backup::create_local_backup().await.map_err(|e| anyhow::anyhow!("{e}"))?;
        let files = backup::list_local_backup().await.map_err(|e| anyhow::anyhow!("{e}"))?;
        ensure!(files.len() == 1);
        let name = files[0].filename.as_str().to_owned();
        let archive = backup_dir.join(&name);
        ensure!(archive.parent() == Some(backup_dir.as_path()));
        let original_zip = fs::read(&archive)?;
        // Read the *actual* entry before allowing the restore future to run. Refuse
        // any alternate control path: with false the pinned code must await the
        // lifecycle lock after applying the three drafts and before OS effects.
        {
            let mut zip = zip::ZipArchive::new(fs::File::open(&archive)?)?;
            let saved: IVerge = serde_yaml_ng::from_reader(zip.by_name("verge.yaml")?)?;
            ensure!(saved.enable_system_proxy == Some(false));
            ensure!(saved.enable_tun_mode == Some(false));
            ensure!(saved.enable_dns_settings == Some(false));
            ensure!(saved.auto_check_update == Some(false));
        }
        set_local("Lbefore", "fr", "direct")?;
        let before = fs::read(profiles.join("Lbefore/config.yaml"))?;
        let verge = Config::verge().await;
        let clash = Config::clash().await;
        let items = Config::profiles().await;
        ensure!(verge.data_arc().language.as_deref() == Some("fr"));
        ensure!(clash.data_arc().get_mode().as_deref() == Some("direct"));
        ensure!(items.data_arc().current.as_deref() == Some("Lbefore"));
        ensure!(active_workspace_snapshot().uid.as_deref() == Some("Lbefore"));

        // This is a single owned future, never a detached task. The pinned restore
        // body cannot reach proxy_control::apply, refresh_guard or patch_verge
        // without first taking this very same mutex (feat/backup.rs:63-82).
        let manager = CoreManager::global();
        let lifecycle = manager.lifecycle_lock.lock().await;
        let mut restore = Box::pin(backup::restore_local_backup(name));
        let observer = async {
            loop {
                if verge.data_arc().language.as_deref() == Some("en") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        };
        tokio::select! {
            biased;
            _ = &mut restore => anyhow::bail!("unexpected completion before the held lifecycle boundary"),
            result = tokio::time::timeout(Duration::from_secs(30), observer) => result?,
        }
        ensure!(PROFILE_WRITE_LOCK.try_lock().is_err());
        ensure!(Config::try_lock_config_write().is_err());
        ensure!(manager.lifecycle_lock.try_lock().is_err());
        drop(restore);
        ensure!(PROFILE_WRITE_LOCK.try_lock().is_ok());
        ensure!(Config::try_lock_config_write().is_ok());
        ensure!(manager.lifecycle_lock.try_lock().is_err());
        println!("PASS: both write locks released after dropping the owned restore future; lifecycle guard still held before OS effects");

        let mem = verge.data_arc();
        ensure!(mem.language.as_deref() == Some("en") && mem.enable_system_proxy == Some(false));
        ensure!(mem.enable_tun_mode == Some(false) && mem.enable_dns_settings == Some(false));
        ensure!(clash.data_arc().get_mode().as_deref() == Some("rule"));
        ensure!(items.data_arc().current.as_deref() == Some("Lsaved"));
        let disk: IVerge = serde_yaml_ng::from_slice(&fs::read(&verge_path)?)?;
        ensure!(disk.language == mem.language && disk.enable_system_proxy == Some(false));
        println!("PASS: native restore applied 3/3 in-memory configurations: language fr->en, mode direct->rule, selected profile Lbefore->Lsaved");
        let ws = active_workspace_snapshot();
        ensure!(ws.uid.as_deref() == Some("Lsaved"));
        ensure!(ws.root == Some(profiles.join("Lsaved")));
        ensure!(fs::read(profiles.join("Lbefore/config.yaml"))? == before);
        ensure!(fs::read(&archive)? == original_zip);
        println!("PASS: single local workspace selected and original backup unchanged; TUN, system proxy and DNS settings remain disabled");
        drop(lifecycle);
        drop(guard);
        ensure!(!home.try_exists()?);
        println!("PASS: disposable memory-test profile and synthetic backup removed");
        Ok(())
    }
}
