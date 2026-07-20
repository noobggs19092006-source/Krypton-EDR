pub mod api;
pub mod auth;
pub mod config;
pub mod database;
pub mod dsl;
pub mod engine;
pub mod hunting;
pub mod ml;
pub mod monitors;
pub mod playbook;
pub mod reporting;
pub mod siem;
pub mod threat_response;
pub mod cloud;

use std::sync::Arc;

fn hostname() -> Option<String> {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
}
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager,
};
use tracing::{error, info};

use crate::config::AppConfig;
use crate::database::Database;
use crate::engine::DetectionEngine;
use crate::ml::MlEngine;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt::init();

    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            info!("Krypton backend starting...");

            // System Tray setup
            let quit_i = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let show_i = MenuItem::with_id(app, "show", "Open Dashboard", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &quit_i])?;

            let _tray = TrayIconBuilder::new()
                .tooltip("Krypton")
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "quit" => { app.exit(0); }
                    "show" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event {
                        let app = tray.app_handle();
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                })
                .build(app)?;

            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                // Resolve paths
                let data_dir = match app_handle.path().app_data_dir() {
                    Ok(p) => p,
                    Err(e) => { error!("Cannot resolve app data dir: {e}"); return; }
                };
                let db_path     = data_dir.join("krypton.db");
                let models_dir  = data_dir.join("models");

                // Create required directories
                for dir in [data_dir.as_path(), models_dir.as_path()] {
                    if let Err(e) = std::fs::create_dir_all(dir) {
                        error!("Cannot create directory {:?}: {e}", dir);
                        return;
                    }
                }

                // Initialise DB
                let pool = match database::init_db(&db_path).await {
                    Ok(p) => { info!("Database ready at {db_path:?}"); p }
                    Err(e) => { error!("Database init failed: {e}"); return; }
                };

                let db = Arc::new(Database::new(pool));

                // Load persisted config (or use defaults)
                let app_config = match db.get_config().await {
                    Ok(config) => {
                        info!("Config loaded from database");
                        config
                    }
                    Err(e) => {
                        info!("No persisted config found, using defaults ({e})");
                        AppConfig::default()
                    }
                };

                // Initialise ML engine (loads ONNX models if present, else stub)
                let ml = Arc::new(MlEngine::new(&models_dir));
                info!("ML engine status: {:?}", ml.status());

                // Initialise composite detection engine with config
                let engine = Arc::new(DetectionEngine::new(db.clone(), ml.clone(), app_config, app_handle.clone()).await);

                // Register state for Tauri commands
                app_handle.manage(db.clone());
                app_handle.manage(ml);
                app_handle.manage(engine.clone());

                // Start background monitors
                monitors::start_all_monitors(engine);

                // Start cloud synchronization task
                let device_id = format!("krypton-{}", hostname().unwrap_or_else(|| "unknown".into()));
                cloud::start_cloud_sync(db.clone(), device_id);
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            api::get_dashboard_stats,
            api::get_threats,
            api::get_whitelist,
            api::add_whitelist,
            api::remove_whitelist,
            api::quick_scan,
            api::get_ml_status,
            api::get_network_stats,
            api::save_config,
            api::load_config,
            api::get_audit_logs,
            api::get_users,
            api::check_permission,
            api::get_threat_intel_stats,
            api::get_device_info,
            api::get_hardening_recommendations,
            api::execute_hunting_query,
            api::save_siem_config,
            api::get_siem_config,
            api::test_siem_connection,
            api::forward_threats_to_siem,
            api::health_check,
            api::readiness_check,
            api::get_metrics,
            api::export_csv_report,
            api::export_soc2_report,
            api::schedule_report,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
