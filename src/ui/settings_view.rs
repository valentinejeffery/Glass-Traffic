use crate::config::AppConfig;
use crate::firewall::FirewallManager;
use eframe::egui::{self, Color32, RichText, Stroke};

pub struct SettingsUiState {
    pub watched_countries_input: String,
    pub watched_ports_input: String,
    pub upload_spike_input: String,
}

impl SettingsUiState {
    pub fn from_config(cfg: &AppConfig) -> Self {
        let countries = cfg.alert_rules.watched_countries.join(", ");
        let ports = cfg
            .alert_rules
            .watched_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        Self {
            watched_countries_input: countries,
            watched_ports_input: ports,
            upload_spike_input: format!("{:.1}", cfg.alert_rules.upload_spike_mb_per_sec),
        }
    }
}

pub enum SettingsAction {
    SaveSettings,
    UnblockRule(String),
}

pub fn draw_settings_view(
    ui: &mut egui::Ui,
    cfg: &mut AppConfig,
    ui_state: &mut SettingsUiState,
    firewall: &FirewallManager,
) -> Option<SettingsAction> {
    let mut action = None;
    let card_bg = ui.visuals().faint_bg_color;
    let card_border = ui.visuals().widgets.noninteractive.bg_stroke.color;

    egui::ScrollArea::vertical()
        .id_salt("settings_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // Startup & Notifications
            egui::Frame::none()
                .fill(card_bg)
                .stroke(Stroke::new(1.0_f32, card_border))
                .rounding(6.0_f32)
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("Startup and notifications")
                            .strong()
                            .size(13.0)
                            .color(Color32::from_rgb(34, 211, 238)),
                    );
                    ui.add_space(8.0);
                    ui.checkbox(
                        &mut cfg.start_with_windows,
                        "Start with Windows (minimized to tray)",
                    );
                    ui.add_space(4.0);
                    ui.checkbox(
                        &mut cfg.tray_notifications,
                        "Show tray notifications for high-risk endpoints and rule matches",
                    );
                });

            ui.add_space(12.0);

            // Threat Intel API Keys
            egui::Frame::none()
                .fill(card_bg)
                .stroke(Stroke::new(1.0_f32, card_border))
                .rounding(6.0_f32)
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("Threat intel API keys")
                            .strong()
                            .size(13.0)
                            .color(Color32::from_rgb(34, 211, 238)),
                    );
                    ui.add_space(8.0);
                    egui::Grid::new("api_keys_grid")
                        .num_columns(2)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("AbuseIPDB v2 key");
                            ui.add(
                                egui::TextEdit::singleline(&mut cfg.abuseipdb_key)
                                    .password(true)
                                    .desired_width(340.0),
                            );
                            ui.end_row();

                            ui.label("VirusTotal v3 key");
                            ui.add(
                                egui::TextEdit::singleline(&mut cfg.vt_key)
                                    .password(true)
                                    .desired_width(340.0),
                            );
                            ui.end_row();
                        });
                });

            ui.add_space(12.0);

            // Custom Alert Rules
            egui::Frame::none()
                .fill(card_bg)
                .stroke(Stroke::new(1.0_f32, card_border))
                .rounding(6.0_f32)
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("Alert rules")
                            .strong()
                            .size(13.0)
                            .color(Color32::from_rgb(34, 211, 238)),
                    );
                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        ui.checkbox(
                            &mut cfg.alert_rules.alert_on_high_risk,
                            "High-risk endpoints (>= 60)",
                        );
                        ui.add_space(16.0);
                        ui.checkbox(
                            &mut cfg.alert_rules.alert_on_proxy,
                            "Proxy and Tor relays",
                        );
                    });
                    ui.add_space(8.0);

                    egui::Grid::new("alert_rules_grid")
                        .num_columns(2)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Watched countries (ISO codes)");
                            ui.add(
                                egui::TextEdit::singleline(&mut ui_state.watched_countries_input)
                                    .hint_text("RU, KP, CN")
                                    .desired_width(260.0),
                            );
                            ui.end_row();

                            ui.label("Watched ports");
                            ui.add(
                                egui::TextEdit::singleline(&mut ui_state.watched_ports_input)
                                    .hint_text("22, 3389, 445")
                                    .desired_width(260.0),
                            );
                            ui.end_row();

                            ui.label("Upload spike threshold (MB/s, 0 off)");
                            ui.add(
                                egui::TextEdit::singleline(&mut ui_state.upload_spike_input)
                                    .desired_width(100.0),
                            );
                            ui.end_row();
                        });

                    ui.add_space(12.0);
                    if ui.button("Save settings").clicked() {
                        cfg.alert_rules.watched_countries = ui_state
                            .watched_countries_input
                            .split(',')
                            .map(|s| s.trim().to_uppercase())
                            .filter(|s| s.len() == 2)
                            .collect();
                        cfg.alert_rules.watched_ports = ui_state
                            .watched_ports_input
                            .split(',')
                            .filter_map(|s| s.trim().parse::<u16>().ok())
                            .collect();
                        cfg.alert_rules.upload_spike_mb_per_sec = ui_state
                            .upload_spike_input
                            .trim()
                            .parse::<f32>()
                            .unwrap_or(0.0)
                            .max(0.0);
                        action = Some(SettingsAction::SaveSettings);
                    }
                });

            ui.add_space(12.0);

            // Windows Firewall Blocked Rules
            egui::Frame::none()
                .fill(card_bg)
                .stroke(Stroke::new(1.0_f32, card_border))
                .rounding(6.0_f32)
                .inner_margin(12.0)
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!("Firewall blocks ({})", firewall.rules.len()))
                            .strong()
                            .size(13.0)
                            .color(Color32::from_rgb(239, 68, 68)),
                    );
                    ui.add_space(8.0);

                    if firewall.rules.is_empty() {
                        ui.label(
                            RichText::new(
                                "No blocked IPs or apps. Right-click a flow or open Inspector to block.",
                            )
                            .color(Color32::from_rgb(148, 163, 184)),
                        );
                    } else {
                        egui::Grid::new("fw_rules_grid")
                            .num_columns(4)
                            .striped(true)
                            .spacing([14.0, 6.0])
                            .show(ui, |ui| {
                                for h in ["Type", "Target", "Blocked", "Action"] {
                                    ui.label(
                                        RichText::new(h)
                                            .strong()
                                            .size(11.0)
                                            .color(Color32::from_rgb(148, 163, 184)),
                                    );
                                }
                                ui.end_row();

                                for r in &firewall.rules {
                                    ui.label(r.kind.label());
                                    ui.label(RichText::new(&r.target).monospace());
                                    ui.label(&r.created_at);
                                    if ui.small_button("Unblock").clicked() {
                                        action = Some(SettingsAction::UnblockRule(
                                            r.rule_name.clone(),
                                        ));
                                    }
                                    ui.end_row();
                                }
                            });
                    }
                });
        });

    action
}
