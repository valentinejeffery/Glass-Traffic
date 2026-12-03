#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod capture;
mod config;
mod firewall;
mod osint;
mod state;
mod stats;
mod tray;
mod types;
mod ui;

use crate::capture::HybridCapture;
use crate::config::AppConfig;
use crate::osint::{OsintConfig, OsintEngine};
use crate::state::TelemetryState;
use crate::ui::GlassTraceApp;
use clap::Parser;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "packetatlas",
    version,
    about = "PacketAtlas — Native network traffic monitor & live OSINT geo-telemetry"
)]
struct Args {
    /// Disable live ip-api.com / AbuseIPDB / VirusTotal HTTP lookups and use offline GeoIP fallback
    #[arg(long, default_value_t = false)]
    offline: bool,

    /// Optional AbuseIPDB v2 API key for threat reputation scoring
    #[arg(long, env = "ABUSEIPDB_API_KEY")]
    abuseipdb_key: Option<String>,

    /// Optional VirusTotal v3 API key for IP reputation scoring
    #[arg(long, env = "VT_API_KEY")]
    vt_key: Option<String>,

    /// Start hidden in the Windows System Tray (used by Start with Windows)
    #[arg(long, default_value_t = false)]
    minimized: bool,

    /// Run a brief headless telemetry verification tick and exit (for CLI/CI checks)
    #[arg(long, default_value_t = false)]
    smoke_test: bool,
}

fn main() -> eframe::Result<()> {
    let args = Args::parse();

    // If PacketAtlas is already running (e.g. minimized to tray), restore that live session
    // instead of spawning a second instance.
    if !args.smoke_test && crate::tray::focus_existing_instance() {
        return Ok(());
    }

    let cfg = AppConfig::load_or_default();

    let abuseipdb_key = args
        .abuseipdb_key
        .or_else(|| (!cfg.abuseipdb_key.trim().is_empty()).then(|| cfg.abuseipdb_key.clone()));
    let vt_key = args
        .vt_key
        .or_else(|| (!cfg.vt_key.trim().is_empty()).then(|| cfg.vt_key.clone()));

    let osint = Arc::new(OsintEngine::new(OsintConfig {
        offline: args.offline,
        abuseipdb_key,
        vt_key,
    }));

    let mut initial_state = TelemetryState::new();
    initial_state.alert_rules = cfg.alert_rules.clone();
    initial_state.tray_notifications = cfg.tray_notifications;
    let has_saved_origin = if let (Some(lat), Some(lon)) = (cfg.home_lat, cfg.home_lon) {
        let label = cfg
            .home_label
            .clone()
            .unwrap_or_else(|| format!("{:.2}, {:.2}", lat, lon));
        initial_state.set_home_origin(lat, lon, label);
        true
    } else {
        false
    };

    let state = Arc::new(RwLock::new(initial_state));

    if args.smoke_test {
        let mut live = HybridCapture::new();
        let (flows, rx, tx, backend) = live.poll_tick(&osint);
        if let Ok(mut guard) = state.write() {
            guard.ingest_tick(flows, rx, tx, backend);
            let snap = guard.snapshot();
            println!(
                "PacketAtlas smoke-test OK | backend={} | flows={} (in={}, out={}, listen={}) | rx={} B/s | tx={} B/s | alerts={} | osint_cache={}",
                snap.backend.backend_name,
                snap.flows.len(),
                snap.inbound_count,
                snap.outbound_count,
                snap.listening_count,
                snap.current_rx_bps,
                snap.current_tx_bps,
                snap.alerts.len(),
                osint.cache_len()
            );
        }
        return Ok(());
    }

    // Auto-detect PC origin on startup if online and no saved origin is configured
    if !args.offline && !has_saved_origin {
        let state_geo = Arc::clone(&state);
        thread::spawn(move || {
            if let Some((lat, lon, label)) = crate::osint::detect_local_geoip() {
                if let Ok(mut guard) = state_geo.write() {
                    guard.set_home_origin(lat, lon, label);
                }
            }
        });
    }

    // Spawn 1-second background live telemetry collector thread
    let state_bg = Arc::clone(&state);
    let osint_bg = Arc::clone(&osint);
    thread::Builder::new()
        .name("packetatlas-collector".into())
        .spawn(move || {
            let mut live_capture = HybridCapture::new();
            loop {
                let (flows, rx_bps, tx_bps, backend) = live_capture.poll_tick(&osint_bg);
                if let Ok(mut guard) = state_bg.write() {
                    guard.ingest_tick(flows, rx_bps, tx_bps, backend);
                }
                thread::sleep(Duration::from_secs(1));
            }
        })
        .expect("failed to spawn collector thread");

    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_title("PacketAtlas — Network Traffic & OSINT Geo-Telemetry")
        .with_inner_size([1440.0, 880.0])
        .with_min_inner_size([1024.0, 660.0]);

    if let Ok(icon) =
        eframe::icon_data::from_png_bytes(include_bytes!("../assets/packetatlas_icon.png"))
    {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let start_minimized = args.minimized;
    eframe::run_native(
        "PacketAtlas",
        native_options,
        Box::new(move |cc| {
            Ok(Box::new(GlassTraceApp::new(
                cc,
                state,
                osint,
                cfg,
                start_minimized,
            )))
        }),
    )
}
