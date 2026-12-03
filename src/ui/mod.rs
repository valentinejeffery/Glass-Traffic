pub mod bandwidth_graph;
pub mod panels;
pub mod settings_view;
pub mod stats_view;
pub mod world_map;

use crate::config::{apply_start_with_windows, AppConfig};
use crate::firewall::FirewallManager;
use crate::osint::{detect_local_geoip, OsintEngine};
use crate::state::TelemetryState;
use crate::stats::{ExportCategory, ExportFormat};
use crate::tray::TrayHandle;
use crate::types::{format_bytes, format_rate};
use crate::ui::bandwidth_graph::draw_bandwidth_graph;
use crate::ui::panels::{
    draw_apps_panel, draw_dir_arrow, draw_flows_table, draw_right_panel, DirectionFilter,
    FirewallAction, ProtoFilter, RightTab,
};
use crate::ui::settings_view::{draw_settings_view, SettingsAction, SettingsUiState};
use crate::ui::stats_view::{draw_stats_view, StatsUiState};
use crate::ui::world_map::{draw_world_map, MapStyle, MapViewState, ORIGIN_PRESETS};
use eframe::egui::{self, Color32, RichText, Stroke};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MainView {
    LiveMonitor,
    Statistics,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTheme {
    ObsidianNavy,
    CharcoalBlack,
}

impl AppTheme {
    fn label(&self) -> &'static str {
        match self {
            AppTheme::ObsidianNavy => "Obsidian",
            AppTheme::CharcoalBlack => "Charcoal",
        }
    }

    fn as_config_str(&self) -> &'static str {
        match self {
            AppTheme::ObsidianNavy => "obsidian",
            AppTheme::CharcoalBlack => "charcoal",
        }
    }

    fn panel_bg(&self) -> Color32 {
        match self {
            AppTheme::ObsidianNavy => Color32::from_rgb(11, 16, 26),
            AppTheme::CharcoalBlack => Color32::from_rgb(20, 20, 22),
        }
    }

    fn central_bg(&self) -> Color32 {
        match self {
            AppTheme::ObsidianNavy => Color32::from_rgb(8, 12, 21),
            AppTheme::CharcoalBlack => Color32::from_rgb(14, 14, 16),
        }
    }

    fn border_col(&self) -> Color32 {
        match self {
            AppTheme::ObsidianNavy => Color32::from_rgb(30, 41, 59),
            AppTheme::CharcoalBlack => Color32::from_rgb(44, 44, 50),
        }
    }
}

pub struct GlassTraceApp {
    state: Arc<RwLock<TelemetryState>>,
    osint: Arc<OsintEngine>,
    tray: TrayHandle,
    config: AppConfig,
    settings_ui: SettingsUiState,
    firewall: FirewallManager,
    start_minimized: bool,
    allow_exit: bool,
    hidden_to_tray: bool,
    main_view: MainView,
    theme: AppTheme,
    stats_ui: StatsUiState,
    start_time: Instant,
    selected_app: Option<String>,
    selected_ip: Option<String>,
    dir_filter: DirectionFilter,
    proto_filter: ProtoFilter,
    search: String,
    right_tab: RightTab,
    map_view: MapViewState,
    show_origin_window: bool,
    custom_origin_label: String,
    custom_origin_lat: String,
    custom_origin_lon: String,
    toast_msg: Option<(String, Instant)>,
}

impl GlassTraceApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        state: Arc<RwLock<TelemetryState>>,
        osint: Arc<OsintEngine>,
        config: AppConfig,
        start_minimized: bool,
    ) -> Self {
        let initial_theme = if config.theme == "obsidian" {
            AppTheme::ObsidianNavy
        } else {
            AppTheme::CharcoalBlack
        };
        apply_theme(&cc.egui_ctx, initial_theme);
        let tray = TrayHandle::start(cc.egui_ctx.clone());
        let (lat, lon, label) = state
            .read()
            .map(|g| (g.home_lat, g.home_lon, g.home_label.clone()))
            .unwrap_or((39.8, -98.5, "Default Origin (US)".to_string()));
        let mut map_view = MapViewState::default();
        if config.map_style == "satellite" {
            map_view.style = MapStyle::Satellite;
        }
        let settings_ui = SettingsUiState::from_config(&config);
        let firewall = FirewallManager::load_or_default();
        Self {
            state,
            osint,
            tray,
            config,
            settings_ui,
            firewall,
            start_minimized,
            allow_exit: false,
            hidden_to_tray: false,
            main_view: MainView::LiveMonitor,
            theme: initial_theme,
            stats_ui: StatsUiState::default(),
            start_time: Instant::now(),
            selected_app: None,
            selected_ip: None,
            dir_filter: DirectionFilter::All,
            proto_filter: ProtoFilter::All,
            search: String::new(),
            right_tab: RightTab::Alerts,
            map_view,
            show_origin_window: false,
            custom_origin_label: label,
            custom_origin_lat: format!("{:.4}", lat),
            custom_origin_lon: format!("{:.4}", lon),
            toast_msg: None,
        }
    }

    fn show_toast(&mut self, msg: String) {
        self.toast_msg = Some((msg, Instant::now()));
    }
}

impl eframe::App for GlassTraceApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Start minimized to tray when launched with --minimized (e.g. Start with Windows)
        if self.start_minimized {
            self.start_minimized = false;
            if self.tray.supported {
                self.tray.hide_main_window();
                self.hidden_to_tray = true;
                ctx.request_repaint_after(Duration::from_millis(500));
                return;
            }
        }

        // Handle native system tray commands (even while window is hidden)
        if self.tray.take_show() {
            self.hidden_to_tray = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        if self.tray.take_toggle_pause() {
            if let Ok(mut guard) = self.state.write() {
                guard.paused = !guard.paused;
            }
        }
        if self.tray.take_quit() {
            if let Ok(mut guard) = self.state.write() {
                guard.stats.save_to_disk();
            }
            self.allow_exit = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        // Intercept native window close (X) -> minimize to system tray so background recording continues
        if ctx.input(|i| i.viewport().close_requested()) {
            if self.tray.supported && !self.allow_exit {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.tray.hide_main_window();
                self.hidden_to_tray = true;
                return;
            } else if let Ok(mut guard) = self.state.write() {
                guard.stats.save_to_disk();
            }
        }

        // Low-overhead wakeups while hidden to tray, smooth ~30 FPS while visible
        if self.hidden_to_tray {
            ctx.request_repaint_after(Duration::from_millis(500));
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(33));

        let (snap, is_paused) = {
            let guard = self.state.read().expect("state lock poisoned");
            (guard.snapshot(), guard.paused)
        };

        let mut toggle_pause = false;
        let mut hide_to_tray = false;
        let mut export_csv = false;
        let mut export_json = false;
        let mut stats_export_req: Option<(ExportCategory, ExportFormat)> = None;
        let mut clear_alerts = false;
        let mut new_origin_update: Option<(f32, f32, String)> = None;
        let mut fw_action: Option<FirewallAction> = None;
        let mut settings_action: Option<SettingsAction> = None;

        let panel_bg = self.theme.panel_bg();
        let central_bg = self.theme.central_bg();
        let border_col = self.theme.border_col();
        let mut toggle_theme = false;

        // Top Command & KPI Bar
        egui::TopBottomPanel::top("top_bar")
            .frame(
                egui::Frame::none()
                    .fill(panel_bg)
                    .stroke(Stroke::new(1.0_f32, border_col))
                    .inner_margin(egui::Margin::symmetric(12.0, 8.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    // Brand
                    ui.label(
                        RichText::new("PacketAtlas")
                            .strong()
                            .size(16.0)
                            .color(Color32::from_rgb(34, 211, 238)),
                    );
                    ui.separator();

                    // Main view switcher
                    if ui
                        .selectable_label(self.main_view == MainView::LiveMonitor, "Live monitor")
                        .clicked()
                    {
                        self.main_view = MainView::LiveMonitor;
                    }
                    if ui
                        .selectable_label(self.main_view == MainView::Statistics, "Statistics")
                        .clicked()
                    {
                        self.main_view = MainView::Statistics;
                    }
                    if ui
                        .selectable_label(self.main_view == MainView::Settings, "Settings")
                        .clicked()
                    {
                        self.main_view = MainView::Settings;
                    }

                    ui.separator();

                    // Live status indicator + Pause/Resume (real state: reflects paused bool)
                    let (status_txt, status_col) = if is_paused {
                        ("Paused", Color32::from_rgb(245, 158, 11))
                    } else {
                        ("Live", Color32::from_rgb(16, 185, 129))
                    };
                    ui.label(RichText::new(status_txt).strong().size(11.5).color(status_col));

                    if ui
                        .button(if is_paused { "Resume" } else { "Pause" })
                        .clicked()
                    {
                        toggle_pause = true;
                    }

                    ui.separator();

                    // KPI pills with crisp vector arrows
                    kpi_arrow_pill(
                        ui,
                        "In",
                        false,
                        &format_rate(snap.current_rx_bps),
                        Color32::from_rgb(34, 211, 238),
                    );
                    kpi_arrow_pill(
                        ui,
                        "Out",
                        true,
                        &format_rate(snap.current_tx_bps),
                        Color32::from_rgb(168, 85, 247),
                    );

                    // Session total pill with vector arrows
                    egui::Frame::none()
                        .fill(ui.visuals().faint_bg_color)
                        .stroke(Stroke::new(
                            1.0_f32,
                            ui.visuals().widgets.noninteractive.bg_stroke.color,
                        ))
                        .rounding(5.0)
                        .inner_margin(egui::Margin::symmetric(8.0, 4.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                ui.label(
                                    RichText::new("Session")
                                        .size(10.0)
                                        .color(Color32::from_rgb(100, 116, 139)),
                                );
                                draw_dir_arrow(ui, false, Color32::from_rgb(34, 211, 238));
                                ui.label(
                                    RichText::new(format_bytes(snap.session_rx_bytes))
                                        .strong()
                                        .monospace()
                                        .size(11.0)
                                        .color(Color32::from_rgb(34, 211, 238)),
                                );
                                ui.add_space(4.0);
                                draw_dir_arrow(ui, true, Color32::from_rgb(168, 85, 247));
                                ui.label(
                                    RichText::new(format_bytes(snap.session_tx_bytes))
                                        .strong()
                                        .monospace()
                                        .size(11.0)
                                        .color(Color32::from_rgb(168, 85, 247)),
                                );
                            });
                        });

                    kpi_pill(
                        ui,
                        "Flows",
                        &format!(
                            "{} in / {} out / {} listen",
                            snap.inbound_count, snap.outbound_count, snap.listening_count
                        ),
                        Color32::from_rgb(56, 189, 248),
                    );
                    kpi_pill(
                        ui,
                        "Countries",
                        &format!("{}", snap.unique_countries),
                        Color32::from_rgb(16, 185, 129),
                    );
                });

                // Second row: PC Origin, Export CSV/JSON, Theme, Minimize to Tray + status toast
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button(format!("Origin: {}", snap.home_label))
                        .clicked()
                    {
                        self.show_origin_window = !self.show_origin_window;
                        self.custom_origin_label = snap.home_label.clone();
                        self.custom_origin_lat = format!("{:.4}", snap.home_lat);
                        self.custom_origin_lon = format!("{:.4}", snap.home_lon);
                    }
                    if ui.button("Export CSV").clicked() {
                        export_csv = true;
                    }
                    if ui.button("Export JSON").clicked() {
                        export_json = true;
                    }
                    if ui.button(format!("Theme: {}", self.theme.label())).clicked() {
                        toggle_theme = true;
                    }
                    if ui.button("Minimize to tray").clicked() {
                        hide_to_tray = true;
                    }

                    if let Some((ref msg, when)) = self.toast_msg {
                        if when.elapsed() < Duration::from_secs(5) {
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new(msg)
                                            .strong()
                                            .size(11.0)
                                            .color(Color32::from_rgb(16, 185, 129)),
                                    );
                                },
                            );
                        }
                    }
                });
            });

        // Floating PC Origin Selector Window
        if self.show_origin_window {
            let mut open = self.show_origin_window;
            egui::Window::new("Set PC origin")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .default_width(360.0)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        if ui.button("Auto-detect").clicked() {
                            let state_clone = Arc::clone(&self.state);
                            thread::spawn(move || {
                                if let Some((lat, lon, label)) = detect_local_geoip() {
                                    if let Ok(mut g) = state_clone.write() {
                                        g.set_home_origin(lat, lon, label);
                                    }
                                }
                            });
                            self.show_toast("Detecting PC location...".to_string());
                        }
                        if ui.button("Pick on map").clicked() {
                            self.map_view.picking_origin = true;
                            self.show_origin_window = false;
                        }
                    });

                    ui.separator();
                    ui.label(
                        RichText::new("Presets")
                            .strong()
                            .size(11.0)
                            .color(Color32::from_rgb(148, 163, 184)),
                    );
                    ui.horizontal_wrapped(|ui| {
                        for &(name, lat, lon) in ORIGIN_PRESETS {
                            if ui.small_button(name).clicked() {
                                new_origin_update = Some((lat, lon, name.to_string()));
                                self.custom_origin_label = name.to_string();
                                self.custom_origin_lat = format!("{:.4}", lat);
                                self.custom_origin_lon = format!("{:.4}", lon);
                            }
                        }
                    });

                    ui.separator();
                    ui.label(
                        RichText::new("Coordinates")
                            .strong()
                            .size(11.0)
                            .color(Color32::from_rgb(148, 163, 184)),
                    );
                    egui::Grid::new("origin_custom_grid")
                        .num_columns(2)
                        .spacing([8.0, 4.0])
                        .show(ui, |ui| {
                            ui.label("Label:");
                            ui.text_edit_singleline(&mut self.custom_origin_label);
                            ui.end_row();
                            ui.label("Latitude (-60..84):");
                            ui.text_edit_singleline(&mut self.custom_origin_lat);
                            ui.end_row();
                            ui.label("Longitude (-180..180):");
                            ui.text_edit_singleline(&mut self.custom_origin_lon);
                            ui.end_row();
                        });

                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Apply").clicked() {
                            if let (Ok(lat), Ok(lon)) = (
                                self.custom_origin_lat.trim().parse::<f32>(),
                                self.custom_origin_lon.trim().parse::<f32>(),
                            ) {
                                let lbl = if self.custom_origin_label.trim().is_empty() {
                                    format!("{:.2}, {:.2}", lat, lon)
                                } else {
                                    self.custom_origin_label.trim().to_string()
                                };
                                new_origin_update = Some((lat, lon, lbl));
                            } else {
                                self.show_toast("Invalid latitude or longitude number".to_string());
                            }
                        }
                        if ui.button("Reset zoom").clicked() {
                            self.map_view.reset();
                        }
                    });
                });
            if !open {
                self.show_origin_window = false;
            }
        }

        match self.main_view {
            MainView::LiveMonitor => {
                // Left Sidebar: Per-Application Breakdown
                egui::SidePanel::left("apps_panel")
                    .resizable(true)
                    .default_width(240.0)
                    .min_width(185.0)
                    .frame(
                        egui::Frame::none()
                            .fill(panel_bg)
                            .stroke(Stroke::new(1.0_f32, border_col))
                            .inner_margin(8.0),
                    )
                    .show(ctx, |ui| {
                        draw_apps_panel(ui, &snap.apps, &mut self.selected_app);
                    });

                // Right Sidebar: Live OSINT Feed & Deep Endpoint Inspector
                egui::SidePanel::right("osint_panel")
                    .resizable(true)
                    .default_width(310.0)
                    .min_width(240.0)
                    .frame(
                        egui::Frame::none()
                            .fill(panel_bg)
                            .stroke(Stroke::new(1.0_f32, border_col))
                            .inner_margin(8.0),
                    )
                    .show(ctx, |ui| {
                        if let Some(act) = draw_right_panel(
                            ui,
                            &mut self.right_tab,
                            &snap.alerts,
                            &snap.flows,
                            &mut self.selected_ip,
                            &self.osint,
                            &mut clear_alerts,
                        ) {
                            fw_action = Some(act);
                        }
                    });

                // Center Workspace: Map Mode Bar + World Map + Bandwidth Wave Graph + Flows Table
                egui::CentralPanel::default()
                    .frame(
                        egui::Frame::none()
                            .fill(central_bg)
                            .inner_margin(8.0),
                    )
                    .show(ctx, |ui| {
                        // Map / Satellite toggle (U1: no eyebrow label)
                        ui.horizontal(|ui| {
                            if ui
                                .selectable_label(
                                    self.map_view.style == MapStyle::VectorMap,
                                    "Map",
                                )
                                .clicked()
                            {
                                self.map_view.style = MapStyle::VectorMap;
                                self.config.map_style = "map".to_string();
                                let _ = self.config.save();
                            }
                            if ui
                                .selectable_label(
                                    self.map_view.style == MapStyle::Satellite,
                                    "Satellite",
                                )
                                .clicked()
                            {
                                self.map_view.style = MapStyle::Satellite;
                                self.config.map_style = "satellite".to_string();
                                let _ = self.config.save();
                            }
                            if self.map_view.zoom > 1.05 {
                                ui.separator();
                                if ui.small_button("Reset zoom").clicked() {
                                    self.map_view.reset();
                                }
                            }
                        });
                        ui.add_space(4.0);

                        let total_h = ui.available_height();
                        let map_h = (total_h * 0.42).clamp(220.0, 380.0);

                        ui.allocate_ui(egui::Vec2::new(ui.available_width(), map_h), |ui| {
                            let prev_ip = self.selected_ip.clone();
                            if let Some((lat, lon)) = draw_world_map(
                                ui,
                                &snap.flows,
                                snap.home_lat,
                                snap.home_lon,
                                &snap.home_label,
                                &mut self.selected_ip,
                                &mut self.map_view,
                                self.theme == AppTheme::CharcoalBlack,
                                self.start_time.elapsed().as_secs_f64(),
                            ) {
                                let lbl = format!("Custom ({:.2}, {:.2})", lat, lon);
                                new_origin_update = Some((lat, lon, lbl));
                            }
                            if self.selected_ip != prev_ip && self.selected_ip.is_some() {
                                self.right_tab = RightTab::Inspector;
                            }
                        });

                        ui.add_space(8.0);
                        draw_bandwidth_graph(ui, &snap.history);
                        ui.add_space(8.0);

                        if let Some(act) = draw_flows_table(
                            ui,
                            &snap.flows,
                            &mut self.dir_filter,
                            &mut self.proto_filter,
                            &self.selected_app,
                            &mut self.search,
                            &mut self.selected_ip,
                            &mut self.right_tab,
                        ) {
                            fw_action = Some(act);
                        }
                    });
            }
            MainView::Statistics => {
                egui::CentralPanel::default()
                    .frame(
                        egui::Frame::none()
                            .fill(central_bg)
                            .inner_margin(12.0),
                    )
                    .show(ctx, |ui| {
                        if let Ok(guard) = self.state.read() {
                            stats_export_req =
                                draw_stats_view(ui, &guard.stats, &snap.flows, &mut self.stats_ui);
                        }
                    });
            }
            MainView::Settings => {
                egui::CentralPanel::default()
                    .frame(
                        egui::Frame::none()
                            .fill(central_bg)
                            .inner_margin(12.0),
                    )
                    .show(ctx, |ui| {
                        settings_action = draw_settings_view(
                            ui,
                            &mut self.config,
                            &mut self.settings_ui,
                            &self.firewall,
                        );
                    });
            }
        }

        // Apply state mutations outside the read lock
        if toggle_theme {
            self.theme = match self.theme {
                AppTheme::CharcoalBlack => AppTheme::ObsidianNavy,
                AppTheme::ObsidianNavy => AppTheme::CharcoalBlack,
            };
            apply_theme(ctx, self.theme);
            self.config.theme = self.theme.as_config_str().to_string();
            let _ = self.config.save();
        }
        if hide_to_tray {
            self.tray.hide_main_window();
            self.hidden_to_tray = true;
        }
        if let Some((lat, lon, label)) = new_origin_update {
            if let Ok(mut guard) = self.state.write() {
                guard.set_home_origin(lat, lon, label.clone());
            }
            self.config.home_lat = Some(lat);
            self.config.home_lon = Some(lon);
            self.config.home_label = Some(label.clone());
            let _ = self.config.save();
            self.show_toast(format!("PC origin set to {}", label));
        }
        if let Some(act) = fw_action {
            let res = match act {
                FirewallAction::BlockIp(ip) => self.firewall.block_ip(&ip),
                FirewallAction::BlockApp { path, name } => self.firewall.block_app(&path, &name),
            };
            match res {
                Ok(msg) | Err(msg) => self.show_toast(msg),
            }
        }
        if let Some(act) = settings_action {
            match act {
                SettingsAction::SaveSettings => {
                    self.osint.update_keys(
                        Some(self.config.abuseipdb_key.clone()),
                        Some(self.config.vt_key.clone()),
                    );
                    if let Ok(mut guard) = self.state.write() {
                        guard.alert_rules = self.config.alert_rules.clone();
                        guard.tray_notifications = self.config.tray_notifications;
                    }
                    let startup_res = apply_start_with_windows(self.config.start_with_windows);
                    let save_res = self.config.save();
                    match (save_res, startup_res) {
                        (Ok(()), Ok(())) => self.show_toast("Settings saved".to_string()),
                        (Err(e), _) => self.show_toast(format!("Save failed: {}", e)),
                        (Ok(()), Err(e)) => {
                            self.show_toast(format!("Saved, startup update failed: {}", e))
                        }
                    }
                }
                SettingsAction::UnblockRule(rule_name) => match self.firewall.unblock(&rule_name) {
                    Ok(msg) | Err(msg) => self.show_toast(msg),
                },
            }
        }
        if toggle_pause {
            if let Ok(mut guard) = self.state.write() {
                guard.paused = !guard.paused;
            }
        }
        if clear_alerts {
            if let Ok(mut guard) = self.state.write() {
                guard.clear_alerts();
            }
        }
        if let Some((cat, fmt)) = stats_export_req {
            let res = self
                .state
                .read()
                .ok()
                .map(|g| g.stats.export_category(cat, fmt, &snap.flows));
            match res {
                Some(Ok(p)) => self.show_toast(format!("Exported {}", p.display())),
                Some(Err(e)) => self.show_toast(format!("Export failed: {}", e)),
                None => {}
            }
        }
        if export_csv {
            let res = self.state.read().ok().map(|g| g.export_csv());
            match res {
                Some(Ok(p)) => self.show_toast(format!("Saved {}", p.display())),
                Some(Err(e)) => self.show_toast(format!("CSV export failed: {}", e)),
                None => {}
            }
        }
        if export_json {
            let res = self.state.read().ok().map(|g| g.export_json());
            match res {
                Some(Ok(p)) => self.show_toast(format!("Saved {}", p.display())),
                Some(Err(e)) => self.show_toast(format!("JSON export failed: {}", e)),
                None => {}
            }
        }
    }
}

fn kpi_pill(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    egui::Frame::none()
        .fill(ui.visuals().faint_bg_color)
        .stroke(Stroke::new(
            1.0_f32,
            ui.visuals().widgets.noninteractive.bg_stroke.color,
        ))
        .rounding(5.0)
        .inner_margin(egui::Margin::symmetric(8.0, 3.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(label)
                        .size(10.0)
                        .color(Color32::from_rgb(100, 116, 139)),
                );
                ui.label(RichText::new(value).strong().monospace().size(11.5).color(color));
            });
        });
}

fn kpi_arrow_pill(ui: &mut egui::Ui, label: &str, pointing_up: bool, value: &str, color: Color32) {
    egui::Frame::none()
        .fill(ui.visuals().faint_bg_color)
        .stroke(Stroke::new(
            1.0_f32,
            ui.visuals().widgets.noninteractive.bg_stroke.color,
        ))
        .rounding(5.0)
        .inner_margin(egui::Margin::symmetric(8.0, 3.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 3.0;
                draw_dir_arrow(ui, pointing_up, color);
                ui.label(
                    RichText::new(label)
                        .size(10.0)
                        .color(Color32::from_rgb(100, 116, 139)),
                );
                ui.label(RichText::new(value).strong().monospace().size(11.5).color(color));
            });
        });
}

fn apply_theme(ctx: &egui::Context, theme: AppTheme) {
    let mut visuals = egui::Visuals::dark();
    visuals.override_text_color = Some(Color32::from_rgb(226, 232, 240));
    match theme {
        AppTheme::CharcoalBlack => {
            visuals.window_fill = Color32::from_rgb(20, 20, 22);
            visuals.panel_fill = Color32::from_rgb(20, 20, 22);
            visuals.faint_bg_color = Color32::from_rgb(26, 26, 30);
            visuals.extreme_bg_color = Color32::from_rgb(14, 14, 16);

            visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(26, 26, 30);
            visuals.widgets.noninteractive.weak_bg_fill = Color32::from_rgb(26, 26, 30);
            visuals.widgets.noninteractive.bg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(44, 44, 50));
            visuals.widgets.noninteractive.fg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(212, 212, 216));

            visuals.widgets.inactive.bg_fill = Color32::from_rgb(34, 34, 40);
            visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(34, 34, 40);
            visuals.widgets.inactive.bg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(56, 56, 64));
            visuals.widgets.inactive.fg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(228, 228, 231));

            visuals.widgets.hovered.bg_fill = Color32::from_rgb(48, 48, 56);
            visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(48, 48, 56);
            visuals.widgets.hovered.bg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(34, 211, 238));
            visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);

            visuals.widgets.active.bg_fill = Color32::from_rgb(22, 78, 99);
            visuals.widgets.active.weak_bg_fill = Color32::from_rgb(22, 78, 99);
            visuals.widgets.active.bg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(34, 211, 238));
            visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);

            visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(34, 211, 238, 42);
            visuals.selection.stroke = Stroke::new(1.0_f32, Color32::from_rgb(34, 211, 238));
        }
        AppTheme::ObsidianNavy => {
            visuals.window_fill = Color32::from_rgb(11, 16, 26);
            visuals.panel_fill = Color32::from_rgb(11, 16, 26);
            visuals.faint_bg_color = Color32::from_rgb(15, 23, 38);
            visuals.extreme_bg_color = Color32::from_rgb(8, 12, 21);

            visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(15, 23, 38);
            visuals.widgets.noninteractive.weak_bg_fill = Color32::from_rgb(15, 23, 38);
            visuals.widgets.noninteractive.bg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(30, 41, 59));
            visuals.widgets.noninteractive.fg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(203, 213, 225));

            visuals.widgets.inactive.bg_fill = Color32::from_rgb(20, 30, 48);
            visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(20, 30, 48);
            visuals.widgets.inactive.bg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(45, 62, 88));
            visuals.widgets.inactive.fg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(226, 232, 240));

            visuals.widgets.hovered.bg_fill = Color32::from_rgb(30, 45, 72);
            visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(30, 45, 72);
            visuals.widgets.hovered.bg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(34, 211, 238));
            visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);

            visuals.widgets.active.bg_fill = Color32::from_rgb(14, 66, 90);
            visuals.widgets.active.weak_bg_fill = Color32::from_rgb(14, 66, 90);
            visuals.widgets.active.bg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(34, 211, 238));
            visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);

            visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(34, 211, 238, 45);
            visuals.selection.stroke = Stroke::new(1.0_f32, Color32::from_rgb(34, 211, 238));
        }
    }
    ctx.set_visuals(visuals);
}
