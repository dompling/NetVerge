use crate::core::mitm::{self, MitmPublicCa, MitmStatus};
use clash_verge_logging::{Type, logging};

/// Read-only MITM state; no configuration or process changes.
#[tauri::command]
#[specta::specta]
pub fn get_mitm_status() -> MitmStatus {
    mitm::status()
}

/// Save the guarded service preference for the next complete app start.
#[tauri::command]
#[specta::specta]
pub async fn set_mitm_service_mode(enabled: bool) -> super::CmdResult<()> {
    use super::StringifyErr as _;
    logging!(info, Type::Cmd, "[MITM] service preference requested: {enabled}");
    let result = mitm::route_runtime::set_service_preference(enabled).await;
    match &result {
        Ok(()) => {
            logging!(info, Type::Cmd, "[MITM] service preference persisted: {enabled}");
        }
        Err(error) => {
            logging!(
                warn,
                Type::Cmd,
                "[MITM] service preference save failed ({enabled}): {error:#}"
            );
        }
    }
    result.stringify_err()
}

#[tauri::command]
#[specta::specta]
pub fn get_response_header_rules() -> super::CmdResult<Vec<mitm::rewrite::ResponseHeaderRule>> {
    use super::StringifyErr as _;
    mitm::rewrite::read(mitm::rewrite::Direction::Response).stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn save_response_header_rules(
    expected: Vec<mitm::rewrite::ResponseHeaderRule>,
    rules: Vec<mitm::rewrite::ResponseHeaderRule>,
) -> super::CmdResult<()> {
    use super::StringifyErr as _;
    mitm::rewrite::save(mitm::rewrite::Direction::Response, expected, rules)
        .await
        .stringify_err()
}

#[tauri::command]
#[specta::specta]
pub fn get_response_header_hits() -> Option<u32> {
    mitm::route_runtime::response_header_hits()
}

#[tauri::command]
#[specta::specta]
pub fn get_request_header_rules() -> super::CmdResult<Vec<mitm::rewrite::ResponseHeaderRule>> {
    use super::StringifyErr as _;
    mitm::rewrite::read(mitm::rewrite::Direction::Request).stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn save_request_header_rules(
    expected: Vec<mitm::rewrite::ResponseHeaderRule>,
    rules: Vec<mitm::rewrite::ResponseHeaderRule>,
) -> super::CmdResult<()> {
    use super::StringifyErr as _;
    mitm::rewrite::save(mitm::rewrite::Direction::Request, expected, rules)
        .await
        .stringify_err()
}

#[tauri::command]
#[specta::specta]
pub fn get_request_header_hits() -> Option<u32> {
    mitm::route_runtime::request_header_hits()
}

#[tauri::command]
#[specta::specta]
pub fn get_url_path_rules() -> super::CmdResult<Vec<mitm::rewrite::UrlPathRule>> {
    use super::StringifyErr as _;
    mitm::rewrite::read_path().stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn save_url_path_rules(
    expected: Vec<mitm::rewrite::UrlPathRule>,
    rules: Vec<mitm::rewrite::UrlPathRule>,
) -> super::CmdResult<()> {
    use super::StringifyErr as _;
    mitm::rewrite::save_path(expected, rules).await.stringify_err()
}

#[tauri::command]
#[specta::specta]
pub fn get_url_path_hits() -> Option<u32> {
    mitm::route_runtime::url_path_hits()
}

#[tauri::command]
#[specta::specta]
pub fn get_response_body_rules() -> super::CmdResult<Vec<mitm::rewrite::ResponseBodyRule>> {
    use super::StringifyErr as _;
    mitm::rewrite::read_body().stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn save_response_body_rules(
    expected: Vec<mitm::rewrite::ResponseBodyRule>,
    rules: Vec<mitm::rewrite::ResponseBodyRule>,
) -> super::CmdResult<()> {
    use super::StringifyErr as _;
    mitm::rewrite::save_body(expected, rules).await.stringify_err()
}

#[tauri::command]
#[specta::specta]
pub fn get_response_body_hits() -> Option<u32> {
    mitm::route_runtime::response_body_hits()
}

#[tauri::command]
#[specta::specta]
pub fn get_mitm_recent_requests() -> Vec<mitm::route_runtime::RecentRequest> {
    mitm::route_runtime::recent_requests()
}

#[tauri::command]
#[specta::specta]
pub fn get_mitm_rewrite_diagnostics() -> Vec<mitm::route_runtime::RewritePhaseDiagnostic> {
    mitm::route_runtime::rewrite_diagnostics()
}

#[tauri::command]
#[specta::specta]
pub async fn get_mitm_profile_modules() -> super::CmdResult<mitm::module_manager::ProfileModulesView> {
    use super::StringifyErr as _;
    mitm::module_manager::get_profile_modules().await.stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn preview_mitm_module_subscription(
    profile_uid: String,
    source: String,
) -> super::CmdResult<mitm::module_manager::subscription::ModuleSubscriptionPreview> {
    use super::StringifyErr as _;
    mitm::module_manager::subscription::preview(profile_uid, source)
        .await
        .stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn set_mitm_module_approval(
    profile_uid: String,
    module_id: String,
    expected_sha256: String,
    enabled: bool,
) -> super::CmdResult<mitm::module_manager::ProfileModulesView> {
    use super::StringifyErr as _;
    mitm::module_manager::set_module_approval(profile_uid, module_id, expected_sha256, enabled)
        .await
        .stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn revert_mitm_module_approval(
    profile_uid: String,
    module_id: String,
    expected_sha256: String,
) -> super::CmdResult<mitm::module_manager::ProfileModulesView> {
    use super::StringifyErr as _;
    mitm::module_manager::revert_module_approval(profile_uid, module_id, expected_sha256)
        .await
        .stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn set_mitm_script_authorization(
    profile_uid: String,
    module_id: String,
    expected_sha256: String,
    authorized: bool,
) -> super::CmdResult<mitm::module_manager::ProfileModulesView> {
    use super::StringifyErr as _;
    mitm::module_manager::set_script_authorization(profile_uid, module_id, expected_sha256, authorized)
        .await
        .stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn replay_mitm_request(
    id: u32,
    completed_at: String,
    expected_method: String,
    expected_url: String,
) -> super::CmdResult<u16> {
    use super::StringifyErr as _;
    mitm::route_runtime::replay_request(id, completed_at, expected_method, expected_url)
        .await
        .stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn arm_mitm_response_preview() -> super::CmdResult<()> {
    use super::StringifyErr as _;
    mitm::route_runtime::arm_response_preview().await.stringify_err()
}

#[tauri::command]
#[specta::specta]
pub async fn clear_mitm_recent_requests() -> super::CmdResult<()> {
    use super::StringifyErr as _;
    mitm::route_runtime::clear_recent_requests().await.stringify_err()
}

/// Returns the last verified public CA only. Never installs trust or exports a private key.
#[tauri::command]
#[specta::specta]
pub fn get_mitm_public_ca() -> Option<MitmPublicCa> {
    mitm::public_ca()
}

/// Inspect the exact public CA in the native stores without modifying trust.
#[tauri::command]
#[specta::specta]
pub async fn get_mitm_trust_status() -> mitm::trust::MitmTrustStatus {
    mitm::trust::inspect().await
}

/// Save the verified public CA using an explicit native save dialog.
#[tauri::command]
#[specta::specta]
pub async fn export_mitm_public_ca() -> super::CmdResult<bool> {
    use super::StringifyErr as _;
    mitm::trust::export().await.stringify_err()
}

/// Open the native certificate manager after explicit confirmation; never changes trust.
#[tauri::command]
#[specta::specta]
pub async fn open_mitm_certificate_manager(expected_fingerprint: String) -> super::CmdResult<bool> {
    use super::StringifyErr as _;
    mitm::trust::open_manager(expected_fingerprint).await.stringify_err()
}

/// Read restart-scoped local MITM settings and applied-profile policy choices.
#[tauri::command]
#[specta::specta]
pub async fn get_mitm_config() -> super::CmdResult<mitm::settings::MitmConfigView> {
    use super::StringifyErr as _;
    mitm::settings::inspect().await.stringify_err()
}

/// Stage local MITM configuration after native confirmation; no live activation.
#[tauri::command]
#[specta::specta]
pub async fn save_mitm_config(
    expected_revision: String,
    candidate: mitm::MitmSettings,
) -> super::CmdResult<Option<mitm::settings::MitmConfigView>> {
    use super::StringifyErr as _;
    mitm::settings::save(expected_revision, candidate).await.stringify_err()
}
