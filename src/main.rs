//! Tor Control — egui front end for the existing Tor daemon, a Psiphon-over-Tor egress and the
//! bundled Mihomo TUN engine (with a fail-closed WFP kill switch).
//!
//! Controls: the large status circle (start/stop Tor, including a verified external Tor), the
//! Tunnel/Engine switch (Mihomo TUN), the Psiphon switch, the Psiphon country selector, a settings
//! button (routing rules), the traffic statistics strip and the counter reset button.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod admin;
mod applog;
mod bidi;
mod config;
mod controller;
mod egress;
mod engine;
mod i18n;
mod killswitch;
mod psiphon;
mod settings;
mod state;
mod stats;
mod tor;
mod tray;
mod update;
mod usage;
mod winproxy;

use std::f32::consts::{FRAC_PI_2, PI, TAU};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use eframe::egui;
use egui::epaint::Mesh;
use egui::{
    Align2, Color32, CornerRadius, FontFamily, FontId, Galley, Painter, Pos2, Rect, Sense, Shape,
    Stroke, StrokeKind, Vec2,
};

use config::AppConfig;
use controller::{Command, TorPhase, ViewState};
use stats::{format_bytes, format_speed, TrafficCounters};
use tray::TrayState;

/// Minimum logical window size used as the resize floor; the 380x640 design scales with the
/// window so the effective minimum grows with the current zoom factor.
const MIN_WINDOW_W: f32 = 300.0;
const MIN_WINDOW_H: f32 = 506.0;

const WINDOW_W: f32 = 380.0;
const WINDOW_H: f32 = 640.0;
/// How often the app looks for a newer GitHub release in the background.
const UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

// ---------------------------------------------------------------------------------------------
// Palette
// ---------------------------------------------------------------------------------------------

const BG_F: [f32; 3] = [13.0 / 255.0, 16.0 / 255.0, 21.0 / 255.0];
const CARD_F: [f32; 3] = [22.0 / 255.0, 27.0 / 255.0, 35.0 / 255.0];
const CARD_BORDER_F: [f32; 3] = [35.0 / 255.0, 43.0 / 255.0, 56.0 / 255.0];
const PANEL_F: [f32; 3] = [27.0 / 255.0, 35.0 / 255.0, 47.0 / 255.0];
const PANEL_HOVER_F: [f32; 3] = [32.0 / 255.0, 42.0 / 255.0, 56.0 / 255.0];
const PANEL_BORDER_F: [f32; 3] = [40.0 / 255.0, 50.0 / 255.0, 65.0 / 255.0];
const PANEL_BORDER_HOVER_F: [f32; 3] = [52.0 / 255.0, 66.0 / 255.0, 85.0 / 255.0];

const WHITE: [f32; 3] = [1.0, 1.0, 1.0];
const BLACK: [f32; 3] = [0.0, 0.0, 0.0];

const TEXT_MAIN: [f32; 3] = [0.91, 0.93, 0.96];
const TEXT_DETAIL: [f32; 3] = [0.62, 0.67, 0.74];
const TEXT_HINT: [f32; 3] = [0.45, 0.50, 0.57];
const TEXT_LABEL: [f32; 3] = [0.49, 0.54, 0.61];
const NOTICE_INFO: [f32; 3] = [0.60, 0.66, 0.74];
const NOTICE_ERROR: [f32; 3] = [0.96, 0.48, 0.48];

fn phase_color(phase: &TorPhase) -> [f32; 3] {
    match phase {
        TorPhase::Stopped => [0.66, 0.55, 0.57],
        TorPhase::Connecting { .. } | TorPhase::Reconnecting { .. } => [0.95, 0.72, 0.29],
        TorPhase::Connected => [0.24, 0.86, 0.59],
        TorPhase::Stopping => [0.56, 0.62, 0.74],
        TorPhase::Error(_) => [0.95, 0.43, 0.43],
    }
}

fn phase_key(phase: &TorPhase) -> u8 {
    match phase {
        TorPhase::Stopped => 0,
        TorPhase::Connecting { .. } => 1,
        TorPhase::Connected => 2,
        TorPhase::Stopping => 3,
        TorPhase::Error(_) => 4,
        TorPhase::Reconnecting { .. } => 5,
    }
}

// ---------------------------------------------------------------------------------------------
// Color helpers
// ---------------------------------------------------------------------------------------------

fn rgba(color: [f32; 3], alpha: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(
        (color[0].clamp(0.0, 1.0) * 255.0).round() as u8,
        (color[1].clamp(0.0, 1.0) * 255.0).round() as u8,
        (color[2].clamp(0.0, 1.0) * 255.0).round() as u8,
        (alpha.clamp(0.0, 1.0) * 255.0).round() as u8,
    )
}

fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    [
        a[0] + (b[0] - a[0]) * t,
        a[1] + (b[1] - a[1]) * t,
        a[2] + (b[2] - a[2]) * t,
    ]
}

fn scale(c: [f32; 3], k: f32) -> [f32; 3] {
    [c[0] * k, c[1] * k, c[2] * k]
}


// ---------------------------------------------------------------------------------------------
// Typography
// ---------------------------------------------------------------------------------------------

const SEMIBOLD: &str = "semibold";

fn font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(SEMIBOLD.into()))
}

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts
            .font_data
            .insert("segoe-ui".to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe-ui".to_owned());
    }
    // Persian/Arabic glyph fallback. Segoe UI lacks the Arabic script; Tahoma ships with
    // Windows and covers Persian letters and shaping.
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\tahoma.ttf") {
        fonts.font_data.insert(
            "tahoma-fallback".to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        let proportional = fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default();
        if proportional.is_empty() {
            proportional.push("tahoma-fallback".to_owned());
        } else {
            proportional.insert(1, "tahoma-fallback".to_owned());
        }
        // The log viewer uses the monospace family; give it the same Persian fallback.
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push("tahoma-fallback".to_owned());
    }
    let bold_face = std::fs::read(r"C:\Windows\Fonts\seguisb.ttf")
        .or_else(|_| std::fs::read(r"C:\Windows\Fonts\segoeuib.ttf"));
    let bold_name = match bold_face {
        Ok(bytes) => {
            fonts.font_data.insert(
                "segoe-semibold".to_owned(),
                Arc::new(egui::FontData::from_owned(bytes)),
            );
            "segoe-semibold".to_owned()
        }
        Err(_) => fonts
            .families
            .get(&FontFamily::Proportional)
            .and_then(|names| names.first().cloned())
            .unwrap_or_else(|| "Ubuntu-Light".to_owned()),
    };
    let mut chain = vec![bold_name];
    if let Some(proportional) = fonts.families.get(&FontFamily::Proportional) {
        chain.extend(proportional.iter().cloned());
    }
    fonts.families.insert(FontFamily::Name(SEMIBOLD.into()), chain);
    ctx.set_fonts(fonts);
}

fn configure(ctx: &egui::Context) {
    install_fonts(ctx);
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = rgba(BG_F, 1.0);
    visuals.window_fill = rgba(BG_F, 1.0);
    visuals.extreme_bg_color = Color32::from_rgb(15, 19, 25);
    visuals.widgets.inactive.bg_fill = rgba(PANEL_F, 1.0);
    visuals.widgets.hovered.bg_fill = rgba(PANEL_HOVER_F, 1.0);
    visuals.widgets.active.bg_fill = rgba(PANEL_HOVER_F, 1.0);
    visuals.selection.bg_fill = Color32::from_rgb(45, 110, 95);
    ctx.set_visuals(visuals);
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    });
}

// ---------------------------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------------------------

fn main() {
    // Test-only overrides forwarded by an unelevated parent before relaunching elevated.
    admin::absorb_relaunch_env();
    // Load the config first so the application log lives in the per-user state directory.
    let cfg = AppConfig::load();
    applog::init(cfg.app_log_file());
    applog::alog!(
        "app start: version {} (pid {})",
        env!("CARGO_PKG_VERSION"),
        std::process::id()
    );
    applog::alog!(
        "state dir: {} · socks port {} · tor {}",
        cfg.state_dir.display(),
        cfg.socks_port,
        cfg.tor_exe.display()
    );

    // The Mihomo TUN engine, the WFP kill switch and firewall rules need administrator rights.
    // On this machine elevation is silent; elsewhere the user gets the normal UAC prompt.
    if !admin::is_admin() {
        if admin::relaunch_elevated() {
            applog::alog!("not elevated - relaunched with administrator rights");
            return;
        }
        applog::alog!("not elevated - continuing without administrator rights");
    } else {
        applog::alog!("running with administrator rights");
    }

    let instance_lock = match TcpListener::bind(("127.0.0.1", config::instance_lock_port())) {
        Ok(listener) => listener,
        Err(_) => {
            applog::alog!(
                "another instance is running (lock port {}) - exiting",
                config::instance_lock_port()
            );
            show_message(
                "Tor Control",
                "Tor Control is already running.\n\nOnly one instance can run at a time so that two \
                 copies never compete for Tor, Psiphon or the Mihomo tunnel.",
                false,
            );
            return;
        }
    };
    let counters = Arc::new(TrafficCounters::default());
    // Traffic totals persist across restarts; only the reset button clears them.
    let saved = stats::load_traffic(&cfg.traffic_file());
    counters.down.store(saved.down, Ordering::Relaxed);
    counters.up.store(saved.up, Ordering::Relaxed);
    counters
        .tunnel_down
        .store(saved.tunnel_down, Ordering::Relaxed);
    counters.tunnel_up.store(saved.tunnel_up, Ordering::Relaxed);
    let app_counters = Arc::clone(&counters);
    let tray_state = Arc::new(TrayState::default());
    let window_icon = Arc::new(egui::IconData {
        rgba: include_bytes!("../assets/icon_64.rgba").to_vec(),
        width: 64,
        height: 64,
    });
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Tor Control")
            .with_icon(window_icon)
            .with_inner_size([WINDOW_W, WINDOW_H])
            .with_min_inner_size([MIN_WINDOW_W, MIN_WINDOW_H])
            .with_resizable(true),
        ..Default::default()
    };

    let result = eframe::run_native(
        "Tor Control",
        options,
        Box::new(move |cc| {
            configure(&cc.egui_ctx);
            let (cmd_tx, view_rx, handle) = controller::spawn(
                cfg.clone(),
                cc.egui_ctx.clone(),
                counters,
                Arc::clone(&tray_state),
            );
            tray::spawn(cc.egui_ctx.clone(), tray_state, cmd_tx.clone());
            Ok(Box::new(TorControlApp::new(
                cfg,
                cmd_tx,
                view_rx,
                handle,
                app_counters,
            )))
        }),
    );

    drop(instance_lock);
    if let Err(err) = result {
        applog::alog!("eframe error: {err}");
        show_message(
            "Tor Control",
            &format!("Tor Control could not start its window.\n\n{err}"),
            true,
        );
    }
    applog::alog!("app closed");
}

fn show_message(title: &str, text: &str, error: bool) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND, MB_TOPMOST,
    };
    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }
    let text = wide(text);
    let title = wide(title);
    let icon = if error { MB_ICONERROR } else { MB_ICONINFORMATION };
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | icon | MB_SETFOREGROUND | MB_TOPMOST,
        );
    }
}

// ---------------------------------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum CircleAction {
    Start,
    Stop,
    None,
}

struct Ripple {
    age: f32,
    color: [f32; 3],
}

struct TorControlApp {
    cmd_tx: Sender<Command>,
    view_rx: Receiver<ViewState>,
    view: ViewState,
    controller: Option<JoinHandle<()>>,
    shutdown_done: bool,
    counters: Arc<TrafficCounters>,

    settings_open: bool,
    settings_tab: usize,
    app_input: String,
    tor_app_input: String,
    domain_input: String,
    block_input: String,

    /// Logs tab: which source is shown (0 = Tor · Psiphon, 1 = App) and its scroll state.
    log_source: usize,
    log_scroll: f32,
    log_pin_bottom: bool,
    log_rows: Vec<String>,
    log_text: String,
    log_copied_at: Option<Instant>,
    /// Per-file byte offset set by the clear button ([tor, psiphon, app]) - only bytes
    /// written after the offset are shown. The files themselves are never touched.
    log_clear_after: [Option<u64>; 3],
    log_loaded: bool,
    log_refresh: Instant,
    /// Vertical scroll of the Usage table.
    usage_scroll: f32,
    /// Per-list scroll offsets of the settings lists (keyed by their id).
    list_scroll: std::collections::HashMap<String, f32>,
    /// Help modal opened from the icon next to the settings gear.
    help_open: bool,
    help_scroll: f32,
    /// The window is moved to the bottom-right corner once, on the first frame where its
    /// real outer size is known.
    positioned: bool,
    tor_log: PathBuf,
    psiphon_log: PathBuf,
    app_log: PathBuf,
    last_phase_text: String,
    last_notice: Option<String>,

    hidden_to_tray: bool,
    region_open: bool,
    region_scroll: f32,

    time: f32,
    color: [f32; 3],
    hover_circle: f32,
    hover_proxy: f32,
    hover_psiphon: f32,
    hover_home: f32,
    hover_share: f32,
    hover_gear: f32,
    hover_reset: f32,
    switch_t: f32,
    psiphon_t: f32,
    home_t: f32,
    share_t: f32,
    ripple: Option<Ripple>,
    last_phase: u8,

    last_stat_time: Instant,
    last_down: u64,
    last_up: u64,
    speed_down: f32,
    speed_up: f32,
    /// Cumulative counter samples over the last second, for a stable average speed.
    speed_samples: std::collections::VecDeque<(Instant, u64, u64)>,
    /// When the egress IP currently shown was first seen (the circle's timer) and how many
    /// distinct IPs have been seen since Tor connected.
    ip_seen: Option<(String, Instant)>,
    ip_count: u32,
    /// Home IP configuration inputs of the settings screen (loaded when it opens).
    home_fields_loaded: bool,
    home_kind_input: String,
    home_server_input: String,
    home_user_input: String,
    home_pass_input: String,
    home_chain_input: bool,
    share_port_input: String,
    share_user_input: String,
    share_pass_input: String,

    /// Self-update: worker channel, current state, confirmation dialog and schedule.
    update_tx: Sender<update::UpdateEvent>,
    update_rx: Receiver<update::UpdateEvent>,
    update_status: update::UpdateStatus,
    update_modal: bool,
    update_next_check: Instant,
    hover_update: f32,
    pending_close: bool,
}

impl TorControlApp {
    fn new(
        cfg: AppConfig,
        cmd_tx: Sender<Command>,
        view_rx: Receiver<ViewState>,
        handle: JoinHandle<()>,
        counters: Arc<TrafficCounters>,
    ) -> Self {
        let view = ViewState::initial(cfg.socks_port);
        let color = phase_color(&view.phase);
        let (saved_down, saved_up) = counters.snapshot();
        let tor_log = cfg.tor_log_file();
        let psiphon_log = cfg.psiphon_log_file();
        let app_log = cfg.app_log_file();
        let (update_tx, update_rx) = mpsc::channel::<update::UpdateEvent>();
        Self {
            cmd_tx,
            view_rx,
            view,
            controller: Some(handle),
            shutdown_done: false,
            counters,
            settings_open: false,
            settings_tab: 0,
            app_input: String::new(),
            tor_app_input: String::new(),
            domain_input: String::new(),
            block_input: String::new(),
            log_source: 0,
            log_scroll: 0.0,
            log_pin_bottom: true,
            log_rows: Vec::new(),
            log_text: String::new(),
            log_copied_at: None,
            log_clear_after: [None; 3],
            log_loaded: false,
            log_refresh: Instant::now(),
            usage_scroll: 0.0,
            list_scroll: std::collections::HashMap::new(),
            help_open: false,
            help_scroll: 0.0,
            positioned: false,
            tor_log,
            psiphon_log,
            app_log,
            last_phase_text: String::new(),
            last_notice: None,
            hidden_to_tray: false,
            region_open: false,
            region_scroll: 0.0,
            time: 0.0,
            color,
            hover_circle: 0.0,
            hover_proxy: 0.0,
            hover_psiphon: 0.0,
            hover_home: 0.0,
            hover_share: 0.0,
            hover_gear: 0.0,
            hover_reset: 0.0,
            switch_t: 0.0,
            psiphon_t: 1.0,
            home_t: 0.0,
            share_t: 0.0,
            ripple: None,
            last_phase: 0,
            last_stat_time: Instant::now(),
            last_down: saved_down,
            last_up: saved_up,
            speed_down: 0.0,
            speed_up: 0.0,
            speed_samples: std::collections::VecDeque::new(),
            ip_seen: None,
            ip_count: 0,
            home_fields_loaded: false,
            home_kind_input: "socks5".to_string(),
            home_server_input: String::new(),
            home_user_input: String::new(),
            home_pass_input: String::new(),
            home_chain_input: false,
            share_port_input: "19075".to_string(),
            share_user_input: String::new(),
            share_pass_input: String::new(),
            update_tx: update_tx.clone(),
            update_rx,
            update_status: update::UpdateStatus::Idle,
            update_modal: false,
            update_next_check: Instant::now() + Duration::from_secs(2),
            hover_update: 0.0,
            pending_close: false,
        }
    }

    fn poll_views(&mut self) {
        while let Ok(view) = self.view_rx.try_recv() {
            let key = phase_key(&view.phase);
            if key != self.last_phase {
                if matches!(
                    view.phase,
                    TorPhase::Connected | TorPhase::Error(_) | TorPhase::Stopped
                ) {
                    self.ripple = Some(Ripple {
                        age: 0.0,
                        color: phase_color(&view.phase),
                    });
                }
                self.last_phase = key;
            }
            self.view = view;

            // Mirror the important state transitions into the application log.
            let phase_text = format!("{:?}", self.view.phase);
            if phase_text != self.last_phase_text {
                applog::alog!("tor phase: {phase_text}");
                self.last_phase_text = phase_text;
            }
            match &self.view.notice {
                Some(notice) => {
                    if self.last_notice.as_deref() != Some(notice.text.as_str()) {
                        applog::alog!(
                            "notice{}: {}",
                            if notice.error { " (error)" } else { "" },
                            notice.text
                        );
                        self.last_notice = Some(notice.text.clone());
                    }
                }
                None => self.last_notice = None,
            }
        }
    }

    /// Rebuilds the Logs tab rows from the selected source (Tor · Psiphon or App).
    fn reload_logs(&mut self) {
        self.log_refresh = Instant::now();
        let text = match self.log_source {
            0 => format!(
                "===== tor.log =====\n{}\n\n===== psiphon.log =====\n{}",
                tail_text(&self.tor_log, self.log_clear_after[0], 240),
                tail_text(&self.psiphon_log, self.log_clear_after[1], 120),
            ),
            _ => format!(
                "===== app.log =====\n{}",
                tail_text(&self.app_log, self.log_clear_after[2], 300)
            ),
        };
        self.log_rows = wrap_log_rows(&text.replace('\t', "    "), LOG_ROW_CHARS, LOG_MAX_ROWS);
        self.log_text = text;
        self.log_loaded = true;
    }

    fn initiate_shutdown(&mut self) {
        if self.shutdown_done {
            return;
        }
        self.shutdown_done = true;
        let (ack_tx, ack_rx) = mpsc::channel::<()>();
        if self.cmd_tx.send(Command::Shutdown(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(30));
        }
        if let Some(handle) = self.controller.take() {
            let _ = handle.join();
        }
    }

    // ---- Self-update -------------------------------------------------------------------------

    fn request_update_check(&mut self, ctx: &egui::Context) {
        if self.update_status.is_busy()
            || matches!(self.update_status, update::UpdateStatus::Checking)
        {
            return;
        }
        self.update_status = update::UpdateStatus::Checking;
        self.update_next_check = Instant::now() + UPDATE_CHECK_INTERVAL;
        applog::alog!("update: checking for a newer release");
        update::spawn_check(self.update_tx.clone());
        ctx.request_repaint();
    }

    fn start_update_download(&mut self, info: update::UpdateInfo, ctx: &egui::Context) {
        if self.update_status.is_busy()
            || matches!(self.update_status, update::UpdateStatus::Checking)
        {
            return;
        }
        applog::alog!(
            "update: downloading v{} ({}, {} bytes)",
            info.version,
            info.asset_name,
            info.size
        );
        self.update_status = update::UpdateStatus::Downloading {
            downloaded: 0,
            total: info.size,
            info: info.clone(),
        };
        update::spawn_download(self.update_tx.clone(), info);
        ctx.request_repaint();
    }

    fn poll_update(&mut self, ctx: &egui::Context) {
        while let Ok(event) = self.update_rx.try_recv() {
            match event {
                update::UpdateEvent::Checked(Ok(None)) => {
                    applog::alog!("update: already on the latest version (v{})", update::CURRENT_VERSION);
                    self.update_status = update::UpdateStatus::UpToDate;
                    self.update_next_check = Instant::now() + UPDATE_CHECK_INTERVAL;
                }
                update::UpdateEvent::Checked(Ok(Some(info))) => {
                    applog::alog!(
                        "update: v{} available ({}, {} bytes)",
                        info.version,
                        info.asset_name,
                        info.size
                    );
                    self.update_status = update::UpdateStatus::Available(info);
                    self.update_next_check = Instant::now() + UPDATE_CHECK_INTERVAL;
                }
                update::UpdateEvent::Checked(Err(message)) => {
                    applog::alog!("update: check failed: {message}");
                    let info = self.update_status.info().cloned();
                    self.update_status = update::UpdateStatus::Failed { message, info };
                    self.update_next_check = Instant::now() + Duration::from_secs(3600);
                }
                update::UpdateEvent::Progress { downloaded, total } => {
                    if let update::UpdateStatus::Downloading { info, .. } = &self.update_status {
                        self.update_status = update::UpdateStatus::Downloading {
                            info: info.clone(),
                            downloaded,
                            total,
                        };
                    }
                }
                update::UpdateEvent::Downloaded(Ok(path)) => {
                    if let Some(info) = self.update_status.info().cloned() {
                        self.finish_update_download(info, path);
                    }
                }
                update::UpdateEvent::Downloaded(Err(message)) => {
                    applog::alog!("update: download failed: {message}");
                    let info = self.update_status.info().cloned();
                    self.update_status = update::UpdateStatus::Failed { message, info };
                }
            }
        }
        ctx.request_repaint_after(Duration::from_millis(200));
    }

    /// Called once the Setup executable was downloaded and verified. Starts the detached helper
    /// first (so a spawn failure leaves the app running), then shuts Tor/Mihomo down cleanly and
    /// asks the window to close; the helper installs the new version and relaunches the app.
    fn finish_update_download(&mut self, info: update::UpdateInfo, path: PathBuf) {
        applog::alog!(
            "update: v{} downloaded and verified ({})",
            info.version,
            path.display()
        );
        self.update_status = update::UpdateStatus::Ready { info: info.clone() };
        match update::launch_installer_after_exit(&path, std::process::id()) {
            Ok(()) => {
                applog::alog!("update: installer helper started; shutting down cleanly");
                self.initiate_shutdown();
                tray::remove();
                self.pending_close = true;
            }
            Err(message) => {
                applog::alog!("update: cannot start installer helper: {message}");
                self.update_status = update::UpdateStatus::Failed {
                    message,
                    info: Some(info),
                };
            }
        }
    }

    fn update_speeds(&mut self) -> (u64, u64) {
        let (down, up) = self.counters.snapshot();
        let now = Instant::now();
        // Counters were reset: old samples would produce a bogus negative delta.
        if self.speed_samples.back().map_or(false, |(_, d, u)| down < *d || up < *u) {
            self.speed_samples.clear();
        }
        self.speed_samples.push_back((now, down, up));
        // Keep ~1 s of history: the displayed speed is the average over that window,
        // which stays readable instead of flickering with every frame.
        while self.speed_samples.len() > 2
            && now.duration_since(self.speed_samples[1].0) >= Duration::from_millis(1000)
        {
            self.speed_samples.pop_front();
        }
        let (t0, d0, u0) = *self.speed_samples.front().unwrap();
        let dt = now.duration_since(t0).as_secs_f32();
        if dt >= 0.2 {
            self.speed_down = (down.saturating_sub(d0)) as f32 / dt;
            self.speed_up = (up.saturating_sub(u0)) as f32 / dt;
        }
        if self.speed_down < 2.0 {
            self.speed_down = 0.0;
        }
        if self.speed_up < 2.0 {
            self.speed_up = 0.0;
        }
        self.last_down = down;
        self.last_up = up;
        self.last_stat_time = now;
        (down, up)
    }

    /// How long the currently displayed egress IP has been stable (resets on change) and how
    /// many distinct IPs were seen since Tor connected (reset when Tor stops).
    fn track_ip(&mut self, view: &ViewState) -> (Option<Duration>, u32) {
        if !matches!(view.phase, TorPhase::Connected) {
            self.ip_seen = None;
            self.ip_count = 0;
            return (None, 0);
        }
        let Some(ip) = view.egress_ip.as_ref() else {
            return (None, self.ip_count);
        };
        match &self.ip_seen {
            Some((seen, at)) if seen == ip => (Some(at.elapsed()), self.ip_count),
            _ => {
                self.ip_seen = Some((ip.clone(), Instant::now()));
                self.ip_count += 1;
                (Some(Duration::ZERO), self.ip_count)
            }
        }
    }

    fn draw(&mut self, ui: &mut egui::Ui) {
        self.poll_views();
        let view = self.view.clone();
        let ctx = ui.ctx().clone();
        self.poll_update(&ctx);
        if matches!(
            self.update_status,
            update::UpdateStatus::Idle | update::UpdateStatus::UpToDate
        ) && Instant::now() >= self.update_next_check
        {
            self.request_update_check(&ctx);
        }

        // Open at the bottom-right corner of the primary monitor (4 px from the taskbar and
        // the right edge) - done on the first frame whose real outer size is known, because
        // the exact window size depends on DPI and window decorations.
        if !self.positioned {
            let ppp = ctx.pixels_per_point();
            if let (Some(corner), Some(outer)) = (
                work_area_corner(ppp),
                ctx.input(|i| i.viewport().outer_rect),
            ) {
                ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(Pos2::new(
                    corner.x - outer.width() - 4.0,
                    corner.y - outer.height() - 4.0,
                )));
                self.positioned = true;
            }
        }

        // Minimized to the taskbar → hide the window. The tray icon stays and a double-click on
        // it restores the window.
        if ctx.input(|i| i.viewport().minimized.unwrap_or(false)) {
            if !self.hidden_to_tray {
                self.hidden_to_tray = true;
                tray::hide_main_window();
            }
            return;
        }
        self.hidden_to_tray = false;

        // Scale the fixed 380x640 design to the window size so resizing scales everything
        // proportionally (aspect ratio preserved, design centered in the window).
        let native = ctx
            .native_pixels_per_point()
            .unwrap_or_else(|| ctx.pixels_per_point() / ctx.zoom_factor().max(0.01))
            .max(0.1);
        let screen_w = ctx.viewport_rect().width();
        let screen_h = ctx.viewport_rect().height();
        if screen_w > 1.0 && screen_h > 1.0 {
            let phys_w = screen_w * ctx.pixels_per_point();
            let phys_h = screen_h * ctx.pixels_per_point();
            let current = ctx.zoom_factor();
            let desired = (phys_w / (native * WINDOW_W))
                .min(phys_h / (native * WINDOW_H))
                .clamp(0.4, 3.0);
            if (desired - current).abs() > 0.004 * current.max(0.1) {
                ctx.set_zoom_factor(desired);
                ctx.request_repaint();
                return;
            }
        }

        let dt = ctx.input(|i| i.stable_dt).clamp(0.0005, 0.05);
        self.time += dt;

        if self.settings_open {
            self.region_open = false;
            self.draw_settings(ui, &view);
            return;
        }

        let area = ui.max_rect();
        let stage = Rect::from_center_size(area.center(), Vec2::new(WINDOW_W, WINDOW_H));
        let card = stage.shrink(14.0);
        let cx = stage.center().x;
        let circle_center = Pos2::new(cx, card.top() + 140.0);
        // Panel order requested by the user: tunnel engine, Psiphon, home IP.
        let proxy_panel = Rect::from_min_max(
            Pos2::new(card.left() + 18.0, card.top() + 388.0),
            Pos2::new(card.right() - 18.0, card.top() + 442.0),
        );
        let psiphon_panel = Rect::from_min_max(
            Pos2::new(card.left() + 18.0, card.top() + 448.0),
            Pos2::new(card.right() - 18.0, card.top() + 496.0),
        );
        let home_panel = Rect::from_min_max(
            Pos2::new(card.left() + 18.0, card.top() + 502.0),
            Pos2::new(card.center().x - 4.0, card.top() + 550.0),
        );
        let share_panel = Rect::from_min_max(
            Pos2::new(card.center().x + 4.0, card.top() + 502.0),
            Pos2::new(card.right() - 18.0, card.top() + 550.0),
        );
        let gear_center = Pos2::new(card.right() - 28.0, card.top() + 28.0);
        let gear_hit = Rect::from_center_size(gear_center, Vec2::splat(34.0));
        let help_center = Pos2::new(gear_center.x - 30.0, gear_center.y);
        let help_hit = Rect::from_center_size(help_center, Vec2::splat(30.0));
        // Update icon on the opposite (left) side of the header.
        let update_center = Pos2::new(card.left() + 28.0, card.top() + 28.0);
        let update_hit = Rect::from_center_size(update_center, Vec2::splat(34.0));
        let reset_center = Pos2::new(cx + 116.0, card.top() + 272.0);
        let reset_hit = Rect::from_center_size(reset_center, Vec2::new(28.0, 22.0));

        // Psiphon country selector: a pill left of the Psiphon switch and its popup above it.
        let psiphon_switch_left = psiphon_panel.right() - 67.0;
        let region_pill = Rect::from_center_size(
            Pos2::new(psiphon_switch_left - 8.0 - 31.0, psiphon_panel.center().y),
            Vec2::new(62.0, 24.0),
        );
        let mut region_items: Vec<String> = Vec::with_capacity(view.psiphon_regions.len() + 2);
        region_items.push(String::new()); // Auto
        region_items.extend(view.psiphon_regions.iter().cloned());
        if !view.psiphon_region.is_empty()
            && !region_items.iter().any(|c| c == &view.psiphon_region)
        {
            region_items.push(view.psiphon_region.clone());
        }
        let region_row_h = 24.0_f32;
        let popup_w = 214.0_f32;
        let region_visible_rows = (region_items.len() as f32).min(9.0);
        let region_list_h = region_visible_rows * region_row_h;
        let popup_h = region_list_h + 8.0;
        let popup_rect = Rect::from_min_max(
            Pos2::new(psiphon_panel.right() - popup_w, psiphon_panel.top() - 6.0 - popup_h),
            Pos2::new(psiphon_panel.right(), psiphon_panel.top() - 6.0),
        );
        let max_scroll = ((region_items.len() as f32) * region_row_h - region_list_h).max(0.0);

        // --- Interaction ---------------------------------------------------------------------
        let action = circle_action(&view);
        let can_toggle_proxy = view.tunnel_on
            || view.tunnel_pending
            || (matches!(view.phase, TorPhase::Connected) && !view.busy);
        let can_toggle_psiphon = !view.busy
            && !view.tunnel_pending
            && !view.psiphon_switching
            && (matches!(view.phase, TorPhase::Connected)
                || (view.tunnel_on && view.psiphon_enabled));
        let can_pick_region = !view.busy && !view.tunnel_pending && !view.psiphon_switching;
        let can_toggle_home = !view.busy && !view.tunnel_pending;
        let can_toggle_share = !view.busy && !view.tunnel_pending;

        let circle_hit = Rect::from_center_size(circle_center, Vec2::splat(2.0 * 82.0));
        let circle_resp = ui.interact(circle_hit, egui::Id::unique("tc-circle"), Sense::click());
        let proxy_resp = ui.interact(proxy_panel, egui::Id::unique("tc-proxy"), Sense::click());
        let psiphon_resp = ui.interact(psiphon_panel, egui::Id::unique("tc-psiphon"), Sense::click());
        let home_resp = ui.interact(home_panel, egui::Id::unique("tc-home"), Sense::click());
        let share_resp = ui.interact(share_panel, egui::Id::unique("tc-share"), Sense::click());
        let gear_resp = ui.interact(gear_hit, egui::Id::unique("tc-gear"), Sense::click());
        let help_resp = ui.interact(help_hit, egui::Id::unique("tc-help-btn"), Sense::click());
        let update_resp = ui.interact(update_hit, egui::Id::unique("tc-update-btn"), Sense::click());
        let reset_resp = ui.interact(reset_hit, egui::Id::unique("tc-reset"), Sense::click());
        let pill_resp = ui.interact(region_pill, egui::Id::unique("tc-region-pill"), Sense::click());

        let pointer_pos = ctx.input(|i| i.pointer.hover_pos());
        let click_pos = if ctx.input(|i| i.pointer.primary_clicked()) {
            pointer_pos
        } else {
            None
        };
        let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));

        let region_was_open = self.region_open;
        let mut selected_region: Option<String> = None;
        if region_was_open {
            if max_scroll > 0.0 && pointer_pos.map_or(false, |p| popup_rect.contains(p)) {
                let wheel = ctx.input(|i| i.smooth_scroll_delta.y);
                self.region_scroll = (self.region_scroll - wheel).clamp(0.0, max_scroll);
            }
            self.region_scroll = self.region_scroll.clamp(0.0, max_scroll);
            if escape {
                self.region_open = false;
            } else if let Some(pos) = click_pos {
                if popup_rect.contains(pos) {
                    let rel = pos.y - (popup_rect.top() + 4.0) + self.region_scroll;
                    let idx = (rel / region_row_h).floor();
                    if idx >= 0.0 {
                        let idx = idx as usize;
                        if idx < region_items.len() {
                            selected_region = Some(region_items[idx].clone());
                            self.region_open = false;
                        }
                    }
                } else {
                    // A click outside closes the popup and never reaches the controls below.
                    self.region_open = false;
                }
            }
        } else if pill_resp.clicked() && can_pick_region {
            self.region_open = true;
            self.region_scroll = 0.0;
        }
        let region_popup_open = self.region_open;
        let interactive = !region_was_open && !self.help_open && !self.update_modal;
        // Remembered before this frame's clicks run: an outside click only closes a modal
        // that was already open (otherwise the opening click would close it again).
        let help_was_open = self.help_open;
        let update_was_open = self.update_modal;

        let pill_hovered = interactive
            && can_pick_region
            && pointer_pos.map_or(false, |p| region_pill.contains(p));
        let circle_hovered = interactive && action != CircleAction::None && circle_resp.hovered();
        let proxy_hovered = interactive && can_toggle_proxy && proxy_resp.hovered();
        let psiphon_hovered =
            interactive && can_toggle_psiphon && psiphon_resp.hovered() && !pill_hovered;
        let home_hovered = interactive && can_toggle_home && home_resp.hovered();
        let share_hovered = interactive && can_toggle_share && share_resp.hovered();
        let gear_hovered = interactive && gear_resp.hovered();
        let update_closed = matches!(self.update_status, update::UpdateStatus::Idle)
            || matches!(self.update_status, update::UpdateStatus::UpToDate)
            || matches!(self.update_status, update::UpdateStatus::Failed { .. })
            || self.update_status.available_version().is_some();
        let update_hovered = interactive && !self.update_status.is_busy() && update_closed && update_resp.hovered();
        let reset_hovered = interactive && reset_resp.hovered();
        let popup_row_hovered = region_was_open
            && pointer_pos.map_or(false, |p| {
                if !popup_rect.contains(p) {
                    return false;
                }
                let rel = p.y - (popup_rect.top() + 4.0) + self.region_scroll;
                let idx = (rel / region_row_h).floor();
                idx >= 0.0 && (idx as usize) < region_items.len()
            });

        if interactive {
            if circle_resp.clicked() {
                match action {
                    CircleAction::Start => {
                        let _ = self.cmd_tx.send(Command::StartTor);
                    }
                    CircleAction::Stop => {
                        let _ = self.cmd_tx.send(Command::StopTor);
                    }
                    CircleAction::None => {}
                }
            }
            if proxy_resp.clicked() && can_toggle_proxy {
                let _ = self.cmd_tx.send(Command::SetTunnel(!view.tunnel_on));
            }
            if psiphon_resp.clicked() && can_toggle_psiphon && !pill_hovered && !pill_resp.clicked()
            {
                let _ = self.cmd_tx.send(Command::SetPsiphon(!view.psiphon_enabled));
            }
            if home_resp.clicked() && can_toggle_home {
                let _ = self.cmd_tx.send(Command::SetHomeIp(!view.home_ip_enabled));
            }
            if share_resp.clicked() && can_toggle_share {
                let _ = self.cmd_tx.send(Command::SetShareConfig {
                    enabled: !view.share_enabled,
                    port: view.share_port,
                    user: view.share_user.clone(),
                    pass: view.share_pass.clone(),
                });
            }
            if gear_resp.clicked() {
                self.settings_open = true;
                self.region_open = false;
            }
            if help_resp.clicked() {
                self.help_open = !self.help_open;
                self.help_scroll = 0.0;
            }
            if update_resp.clicked() && !self.update_status.is_busy() {
                self.update_modal = true;
                self.region_open = false;
                self.help_open = false;
                if matches!(
                    self.update_status,
                    update::UpdateStatus::Idle | update::UpdateStatus::UpToDate
                ) {
                    self.request_update_check(&ctx);
                }
            }
            if reset_resp.clicked() {
                let _ = self.cmd_tx.send(Command::ResetTraffic);
                self.counters.reset();
                self.last_down = 0;
                self.last_up = 0;
                self.speed_down = 0.0;
                self.speed_up = 0.0;
                self.last_stat_time = Instant::now();
            }
        }
        if let Some(code) = selected_region {
            if code != view.psiphon_region {
                let _ = self.cmd_tx.send(Command::SetPsiphonRegion(code));
            }
        }
        if circle_hovered
            || proxy_hovered
            || psiphon_hovered
            || gear_hovered
            || update_hovered
            || reset_hovered
            || pill_hovered
            || popup_row_hovered
            || home_hovered
            || share_hovered
        {
            ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
        }

        // --- Animation -----------------------------------------------------------------------
        let target_color = phase_color(&view.phase);
        let color_k = 1.0 - (-dt * 7.0).exp();
        for channel in 0..3 {
            self.color[channel] += (target_color[channel] - self.color[channel]) * color_k;
            if (target_color[channel] - self.color[channel]).abs() < 0.002 {
                self.color[channel] = target_color[channel];
            }
        }
        if let Some(ripple) = &mut self.ripple {
            ripple.age += dt;
            if ripple.age > 0.95 {
                self.ripple = None;
            }
        }
        let hover_k = 1.0 - (-dt * 12.0).exp();
        let hc_target = if circle_hovered { 1.0 } else { 0.0 };
        let hp_target = if proxy_hovered { 1.0 } else { 0.0 };
        let hs_target = if psiphon_hovered { 1.0 } else { 0.0 };
        let hh_target = if home_hovered { 1.0 } else { 0.0 };
        let hsh_target = if share_hovered { 1.0 } else { 0.0 };
        let hg_target = if gear_hovered { 1.0 } else { 0.0 };
        let hu_target = if update_hovered { 1.0 } else { 0.0 };
        let hr_target = if reset_hovered { 1.0 } else { 0.0 };
        self.hover_circle += (hc_target - self.hover_circle) * hover_k;
        self.hover_proxy += (hp_target - self.hover_proxy) * hover_k;
        self.hover_psiphon += (hs_target - self.hover_psiphon) * hover_k;
        self.hover_home += (hh_target - self.hover_home) * hover_k;
        self.hover_share += (hsh_target - self.hover_share) * hover_k;
        self.hover_gear += (hg_target - self.hover_gear) * hover_k;
        self.hover_update += (hu_target - self.hover_update) * hover_k;
        self.hover_reset += (hr_target - self.hover_reset) * hover_k;

        let switch_target = if view.tunnel_on { 1.0 } else { 0.0 };
        self.switch_t += (switch_target - self.switch_t) * (1.0 - (-dt * 14.0).exp());
        if (switch_target - self.switch_t).abs() < 0.002 {
            self.switch_t = switch_target;
        }
        let psiphon_target = if view.psiphon_enabled { 1.0 } else { 0.0 };
        self.psiphon_t += (psiphon_target - self.psiphon_t) * (1.0 - (-dt * 14.0).exp());
        if (psiphon_target - self.psiphon_t).abs() < 0.002 {
            self.psiphon_t = psiphon_target;
        }
        let home_target = if view.home_ip_enabled { 1.0 } else { 0.0 };
        self.home_t += (home_target - self.home_t) * (1.0 - (-dt * 14.0).exp());
        if (home_target - self.home_t).abs() < 0.002 {
            self.home_t = home_target;
        }
        let share_target = if view.share_enabled { 1.0 } else { 0.0 };
        self.share_t += (share_target - self.share_t) * (1.0 - (-dt * 14.0).exp());
        if (share_target - self.share_t).abs() < 0.002 {
            self.share_t = share_target;
        }

        let (down, up) = self.update_speeds();

        // --- Paint ---------------------------------------------------------------------------
        let fa = view.language == "fa";
        let painter = ui.painter_at(stage);
        let color = self.color;
        let time = self.time;
        let hover_circle = self.hover_circle;
        let hover_proxy = self.hover_proxy;
        let hover_psiphon = self.hover_psiphon;
        let hover_home = self.hover_home;
        let hover_share = self.hover_share;
        let hover_gear = self.hover_gear;
        let hover_update = self.hover_update;
        let hover_reset = self.hover_reset;
        let switch_t = self.switch_t;
        let psiphon_t = self.psiphon_t;
        let home_t = self.home_t;
        let share_t = self.share_t;
        let ripple = self.ripple.as_ref().map(|r| (r.age, r.color));

        // Card
        painter.rect_filled(card, CornerRadius::same(24), rgba(CARD_F, 1.0));
        painter.rect_stroke(
            card,
            CornerRadius::same(24),
            Stroke::new(1.0, rgba(CARD_BORDER_F, 1.0)),
            StrokeKind::Inside,
        );

        // Header + settings gear
        paint_text(&painter,
            Pos2::new(cx, card.top() + 28.0),
            Align2::CENTER_CENTER,
            "TOR CONTROL",
            semibold(12.0),
            rgba(TEXT_LABEL, 1.0),
        );
        if hover_gear > 0.01 {
            painter.circle_filled(gear_center, 15.0, rgba(WHITE, 0.055 * hover_gear));
        }
        let gear_color = mix(TEXT_DETAIL, TEXT_MAIN, hover_gear);
        for i in 0..8 {
            let a = i as f32 * TAU / 8.0 + 0.2;
            let dir = Vec2::new(a.cos(), a.sin());
            painter.line_segment(
                [gear_center + dir * 6.3, gear_center + dir * 9.2],
                Stroke::new(2.6, rgba(gear_color, 1.0)),
            );
        }
        painter.circle_stroke(gear_center, 5.4, Stroke::new(2.0, rgba(gear_color, 1.0)));
        painter.circle_filled(gear_center, 2.0, rgba(gear_color, 1.0));

        // Help icon: a softly blinking blue "?" left of the gear.
        {
            let blink = 0.52 + 0.30 * (time * 2.4).sin();
            let help_col = rgba([0.45, 0.62, 1.0], blink.clamp(0.18, 0.9));
            painter.circle_stroke(help_center, 8.5, Stroke::new(1.5, help_col));
            paint_text(&painter,
                help_center,
                Align2::CENTER_CENTER,
                "?",
                semibold(11.0),
                help_col,
            );
        }

        // Update icon: left side of the header, opposite the help/gear icons. When a newer
        // release is known it turns yellow with a badge dot and a yellow version pill.
        {
            let update_yellow = [0.95, 0.80, 0.32];
            let has_update = self.update_status.available_version().is_some();
            let failed = matches!(self.update_status, update::UpdateStatus::Failed { .. });
            if hover_update > 0.01 {
                painter.circle_filled(update_center, 15.0, rgba(WHITE, 0.055 * hover_update));
            }
            let base = if has_update {
                update_yellow
            } else if matches!(self.update_status, update::UpdateStatus::Checking) {
                [0.62, 0.74, 0.96]
            } else if failed {
                [0.70, 0.44, 0.44]
            } else {
                mix(TEXT_DETAIL, TEXT_MAIN, hover_update)
            };
            let icon_col = mix(base, WHITE, 0.25 * hover_update);
            let start = 0.65_f32;
            let sweep = 4.55_f32;
            let radius = 6.2_f32;
            stroke_arc(
                &painter,
                update_center,
                radius,
                start,
                sweep,
                Stroke::new(1.7, rgba(icon_col, 1.0)),
            );
            let end_angle = start + sweep;
            let p = update_center + Vec2::new(end_angle.cos(), end_angle.sin()) * radius;
            let tangent = Vec2::new(-end_angle.sin(), end_angle.cos());
            let radial = Vec2::new(end_angle.cos(), end_angle.sin());
            let tip = p + tangent * 3.1;
            painter.line_segment(
                [p + radial * 2.2, tip],
                Stroke::new(1.7, rgba(icon_col, 1.0)),
            );
            painter.line_segment(
                [p - radial * 2.2, tip],
                Stroke::new(1.7, rgba(icon_col, 1.0)),
            );

            let badge_label = match &self.update_status {
                update::UpdateStatus::Available(info) | update::UpdateStatus::Ready { info, .. } => {
                    Some(format!("v{}", info.version))
                }
                update::UpdateStatus::Downloading { downloaded, total, .. } => {
                    let pct = if *total > 0 {
                        ((*downloaded as f64 / *total as f64) * 100.0).floor() as u32
                    } else {
                        0
                    };
                    Some(format!("{pct}%"))
                }
                _ => None,
            };
            if let Some(label) = badge_label {
                let yellow = rgba(update_yellow, 1.0);
                let badge = update_center + Vec2::new(7.6, -7.4);
                painter.circle_filled(badge, 3.4, yellow);
                painter.circle_filled(badge, 1.2, rgba(CARD_F, 1.0));
                let galley = painter.layout_no_wrap(label, semibold(9.5), yellow);
                let pill = Rect::from_min_size(
                    Pos2::new(update_center.x + 15.0, update_center.y - 9.0),
                    Vec2::new(galley.size().x + 14.0, 18.0),
                );
                painter.rect_filled(pill, CornerRadius::same(9), rgba(update_yellow, 0.14));
                painter.rect_stroke(
                    pill,
                    CornerRadius::same(9),
                    Stroke::new(1.0, rgba(update_yellow, 0.55)),
                    StrokeKind::Inside,
                );
                painter.galley(
                    Pos2::new(
                        pill.center().x - galley.size().x * 0.5,
                        pill.center().y - galley.size().y * 0.5,
                    ),
                    galley,
                    yellow,
                );
            }

            if update_resp.hovered() {
                let tip: String = match &self.update_status {
                    update::UpdateStatus::Available(info) => {
                        if fa {
                            format!("نسخه جدید v{} موجود است · برای به‌روزرسانی کلیک کنید", info.version)
                        } else {
                            format!("New version v{} is available · click to update", info.version)
                        }
                    }
                    update::UpdateStatus::Downloading { .. } => {
                        if fa { "در حال دانلود به‌روزرسانی…".to_string() } else { "Downloading update…".to_string() }
                    }
                    update::UpdateStatus::Checking => {
                        if fa { "در حال بررسی به‌روزرسانی…".to_string() } else { "Checking for updates…".to_string() }
                    }
                    update::UpdateStatus::Failed { .. } => {
                        if fa {
                            "به‌روزرسانی ناموفق بود · برای مشاهده جزئیات کلیک کنید".to_string()
                        } else {
                            "Update failed · click to see details".to_string()
                        }
                    }
                    _ => {
                        if fa { "بررسی به‌روزرسانی".to_string() } else { "Check for updates".to_string() }
                    }
                };
                update_resp.clone().on_hover_text(tip);
            }
        }

        let (ip_age, ip_count) = self.track_ip(&view);
        paint_circle(
            &painter,
            &view,
            circle_center,
            color,
            time,
            hover_circle,
            ripple,
            ip_age,
            ip_count,
        );

        // Traffic statistics strip under the circle: ping/jitter · down · up · total.
        let stat_speed = rgba(TEXT_MAIN, 0.92);
        let stat_vol = rgba(TEXT_DETAIL, 0.92);
        let ping_x = cx - 116.0;
        let col_x = [cx - 39.0, cx + 38.0, cx + 116.0];
        let speed_y = card.top() + 236.0;
        let vol_y = card.top() + 255.0;
        // Ping (top) and jitter (bottom), left of the speed columns. Click re-measures.
        let ping_hit = Rect::from_min_max(
            Pos2::new(ping_x - 34.0, speed_y - 10.0),
            Pos2::new(ping_x + 34.0, vol_y + 10.0),
        );
        let ping_resp = ui.interact(ping_hit, egui::Id::unique("tc-ping"), Sense::click());
        if ping_resp.clicked() {
            let _ = self.cmd_tx.send(Command::ProbeLatency);
        }
        if ping_resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let ping_hover_k = if ping_resp.hovered() { 1.0 } else { 0.0 };
        paint_text(&painter,
            Pos2::new(ping_x, speed_y),
            Align2::CENTER_CENTER,
            match view.ping_ms {
                Some(ms) => format!("{ms} ms"),
                None => "— ms".to_string(),
            },
            semibold(12.0),
            rgba(mix(TEXT_DETAIL, TEXT_MAIN, ping_hover_k), 0.95),
        );
        paint_text(&painter,
            Pos2::new(ping_x, vol_y),
            Align2::CENTER_CENTER,
            match view.jitter_ms {
                Some(ms) => format!("±{ms} ms"),
                None => "±— ms".to_string(),
            },
            font(10.0),
            rgba(TEXT_HINT, 1.0),
        );
        paint_text(&painter,
            Pos2::new(col_x[0], speed_y),
            Align2::CENTER_CENTER,
            format!("↓ {}", format_speed(self.speed_down)),
            semibold(13.0),
            stat_speed,
        );
        paint_text(&painter,
            Pos2::new(col_x[0], vol_y),
            Align2::CENTER_CENTER,
            format_bytes(down),
            font(11.0),
            stat_vol,
        );
        paint_text(&painter,
            Pos2::new(col_x[1], speed_y),
            Align2::CENTER_CENTER,
            format!("↑ {}", format_speed(self.speed_up)),
            semibold(13.0),
            stat_speed,
        );
        paint_text(&painter,
            Pos2::new(col_x[1], vol_y),
            Align2::CENTER_CENTER,
            format_bytes(up),
            font(11.0),
            stat_vol,
        );
        paint_text(&painter,
            Pos2::new(col_x[2], speed_y),
            Align2::CENTER_CENTER,
            format!("Σ {}", format_bytes(down.saturating_add(up))),
            semibold(13.0),
            stat_speed,
        );
        let (tdown, tup) = self.counters.tunnel_snapshot();
        paint_text(&painter,
            Pos2::new(col_x[2], vol_y),
            Align2::CENTER_CENTER,
            format!("T {}", format_bytes(tdown.saturating_add(tup))),
            font(11.0),
            stat_vol,
        );
        // Tooltips: the two totals mean different things.
        let total_hit = Rect::from_center_size(Pos2::new(col_x[2], speed_y), Vec2::new(86.0, 18.0));
        ui.interact(total_hit, egui::Id::unique("tc-total-tip"), Sense::hover())
            .on_hover_text(if fa {
                "تمام حجم مصرفی · همهٔ ترافیک عبوری از میهومو (تانل و مستقیم)"
            } else {
                "All traffic · everything that passed through Mihomo (tunneled and direct)"
            });
        let tunnel_hit = Rect::from_center_size(Pos2::new(col_x[2], vol_y), Vec2::new(86.0, 16.0));
        ui.interact(tunnel_hit, egui::Id::unique("tc-tunnel-tip"), Sense::hover())
            .on_hover_text(if fa {
                "حجم عبوری از تور/سایفون · آنچه یک بار از سیستم خارج می‌شود و ISP حساب می‌کند"
            } else {
                "Through Tor/Psiphon · leaves the system once, what the ISP counts"
            });
        // Reset counters: plain circular-arrow icon, no label.
        if hover_reset > 0.01 {
            painter.circle_filled(reset_center, 11.0, rgba(WHITE, 0.06 * hover_reset));
        }
        let reset_color = mix(TEXT_HINT, TEXT_MAIN, hover_reset);
        let reset_stroke = Stroke::new(1.6, rgba(reset_color, 1.0));
        let reset_start = -1.05_f32;
        let reset_sweep = 4.5_f32;
        stroke_arc(
            &painter,
            reset_center,
            5.4,
            reset_start,
            reset_sweep,
            reset_stroke,
        );
        let end_angle = reset_start + reset_sweep;
        let end_point = reset_center + Vec2::new(end_angle.cos(), end_angle.sin()) * 5.4;
        let tangent = Vec2::new(-end_angle.sin(), end_angle.cos());
        let radial = Vec2::new(end_angle.cos(), end_angle.sin());
        let tip = end_point + tangent * 3.2;
        painter.line_segment([end_point + radial * 2.3, tip], Stroke::new(1.6, rgba(reset_color, 1.0)));
        painter.line_segment([end_point - radial * 2.3, tip], Stroke::new(1.6, rgba(reset_color, 1.0)));

        // Status title
        let status = match &view.phase {
            TorPhase::Stopped => {
                if fa { "تور قطع است" } else { "Tor Disconnected" }
            }
            TorPhase::Connecting { .. } => {
                if fa { "در حال اتصال…" } else { "Connecting…" }
            }
            TorPhase::Reconnecting { .. } => {
                if fa { "در حال اتصال مجدد…" } else { "Reconnecting…" }
            }
            TorPhase::Connected => {
                if fa { "تور متصل است" } else { "Tor Connected" }
            }
            TorPhase::Stopping => {
                if fa { "در حال توقف…" } else { "Stopping…" }
            }
            TorPhase::Error(_) => {
                if fa { "خطای تور" } else { "Tor Error" }
            }
        };
        paint_text(&painter,
            Pos2::new(cx, card.top() + 296.0),
            Align2::CENTER_CENTER,
            status,
            semibold(22.0),
            rgba(mix(color, WHITE, 0.56), 1.0),
        );

        // Detail (wrapped, up to 4 lines, vertically centered in its slot)
        let detail_rect = Rect::from_min_max(
            Pos2::new(card.left() + 14.0, card.top() + 304.0),
            Pos2::new(card.right() - 14.0, card.top() + 356.0),
        );
        let detail = detail_text(&view, fa);
        let detail_color = rgba(TEXT_DETAIL, 1.0);
        let detail_galley = wrapped_galley(ui, &detail, font(12.5), detail_color, detail_rect.width(), 4);
        let detail_y = detail_rect.top() + ((detail_rect.height() - detail_galley.size().y) * 0.5).max(0.0);
        let detail_x = detail_rect.center().x - detail_galley.rect.center().x;
        painter.galley(Pos2::new(detail_x, detail_y), detail_galley, detail_color);

        // Hint
        paint_text(&painter,
            Pos2::new(cx, card.top() + 375.0),
            Align2::CENTER_CENTER,
            hint_text(&view, fa),
            font(11.5),
            rgba(TEXT_HINT, 1.0),
        );

        // Tunnel / Mihomo engine panel
        let proxy_dim = if can_toggle_proxy { 0.0 } else { 1.0 };
        paint_panel(
            &painter,
            proxy_panel,
            hover_proxy,
            if fa { "موتور تونل" } else { "Tunnel Engine" },
            &proxy_subtitle(&view, can_toggle_proxy, fa),
            proxy_dim,
        );
        paint_switch(&painter, proxy_panel, switch_t, proxy_dim);

        // Psiphon panel
        let psiphon_dim = if can_toggle_psiphon { 0.0 } else { 1.0 };
        paint_panel(
            &painter,
            psiphon_panel,
            hover_psiphon,
            if fa { "سایفون" } else { "Psiphon" },
            &psiphon_subtitle(&view, fa),
            psiphon_dim,
        );
        paint_switch(&painter, psiphon_panel, psiphon_t, psiphon_dim);

        // Home IP panel (residential proxy egress), half width next to Share.
        let home_dim = if can_toggle_home { 0.0 } else { 1.0 };
        let home_subtitle = if !view.home_ip_configured {
            if fa {
                "در تنظیمات".to_string()
            } else {
                "Set in Settings".to_string()
            }
        } else if view.home_ip_chain_tor {
            if fa {
                "از مسیر تور".to_string()
            } else {
                "via Tor".to_string()
            }
        } else if fa {
            "آماده".to_string()
        } else {
            "Ready".to_string()
        };
        paint_half_panel(
            &painter,
            home_panel,
            hover_home,
            if fa { "IP خانگی" } else { "Home IP" },
            &home_subtitle,
            home_dim,
            false,
        );
        paint_switch_rect(&painter, compact_switch_rect(home_panel), home_t, home_dim);

        // Share panel: LAN proxy toggle; the current LAN address:port is shown tiny below.
        let share_dim = if can_toggle_share { 0.0 } else { 1.0 };
        let share_addr = format!(
            "{}:{}",
            view.share_lan_ip.as_deref().unwrap_or("—"),
            view.share_port
        );
        paint_half_panel(
            &painter,
            share_panel,
            hover_share,
            if fa { "اشتراک" } else { "Share" },
            &share_addr,
            share_dim,
            true,
        );
        paint_switch_rect(&painter, compact_switch_rect(share_panel), share_t, share_dim);

        // Psiphon country selector pill (left of the Psiphon switch).
        let pill_dim = if can_pick_region { 0.0 } else { 1.0 };
        let pill_active = region_popup_open;
        let pill_h = if pill_hovered { 1.0 } else { 0.0 };
        let pill_fill = if pill_active {
            [30.0 / 255.0, 74.0 / 255.0, 64.0 / 255.0]
        } else {
            mix([16.0 / 255.0, 21.0 / 255.0, 28.0 / 255.0], PANEL_HOVER_F, pill_h)
        };
        let pill_border = if pill_active {
            [0.24, 0.72, 0.58]
        } else {
            mix(PANEL_BORDER_F, PANEL_BORDER_HOVER_F, pill_h)
        };
        let pill_fade = 1.0 - 0.55 * pill_dim;
        painter.rect_filled(region_pill, CornerRadius::same(8), rgba(pill_fill, pill_fade));
        painter.rect_stroke(
            region_pill,
            CornerRadius::same(8),
            Stroke::new(1.0, rgba(pill_border, pill_fade)),
            StrokeKind::Inside,
        );
        let pill_text = if pill_active {
            mix(TEXT_MAIN, [0.72, 0.95, 0.87], 1.0)
        } else {
            mix(TEXT_DETAIL, TEXT_MAIN, pill_h)
        };
        let region_pill_text = region_label(&view, fa);
        paint_text(&painter,
            Pos2::new(region_pill.left() + 10.0, region_pill.center().y - 0.5),
            Align2::LEFT_CENTER,
            region_pill_text.as_str(),
            semibold(11.0),
            rgba(pill_text, pill_fade),
        );
        let chev = Pos2::new(region_pill.right() - 11.0, region_pill.center().y + 0.5);
        let chev_col = rgba(mix(pill_text, WHITE, 0.1), pill_fade);
        let chev_dy = if pill_active { -1.7 } else { 1.7 };
        painter.line_segment(
            [chev + Vec2::new(-3.4, -chev_dy), chev + Vec2::new(0.0, chev_dy)],
            Stroke::new(1.5, chev_col),
        );
        painter.line_segment(
            [chev + Vec2::new(0.0, chev_dy), chev + Vec2::new(3.4, -chev_dy)],
            Stroke::new(1.5, chev_col),
        );

        // Notice (or a compact live engine status line while the tunnel is on)
        if let Some(notice) = &view.notice {
            let notice_rect = Rect::from_min_max(
                Pos2::new(card.left() + 18.0, card.top() + 556.0),
                Pos2::new(card.right() - 18.0, card.top() + 604.0),
            );
            let notice_color = if notice.error {
                rgba(NOTICE_ERROR, 1.0)
            } else {
                rgba(NOTICE_INFO, 1.0)
            };
            let notice_galley = wrapped_galley(
                ui,
                &i18n::localize_notice(&notice.text, fa),
                font(12.0),
                notice_color,
                notice_rect.width(),
                4,
            );
            let notice_y = notice_rect.top() + ((notice_rect.height() - notice_galley.size().y) * 0.5).max(0.0);
            let notice_x = notice_rect.center().x - notice_galley.rect.center().x;
            painter.galley(Pos2::new(notice_x, notice_y), notice_galley, notice_color);
        } else if view.tunnel_on {
            let status_rect = Rect::from_min_max(
                Pos2::new(card.left() + 18.0, card.top() + 530.0),
                Pos2::new(card.right() - 18.0, card.top() + 594.0),
            );
            let (status_text, status_color) = if view.engine_running {
                (
                    if fa {
                        format!(
                            "TUN میهومو فعال · {} · کلید قطع {}",
                            tunnel_egress_label(&view, fa),
                            if view.kill_switch_armed { "مسلح" } else { "غیرمسلح" }
                        )
                    } else {
                        format!(
                            "Mihomo TUN active · {} · kill switch {}",
                            tunnel_egress_label(&view, fa),
                            if view.kill_switch_armed { "armed" } else { "NOT armed" }
                        )
                    },
                    [0.36, 0.80, 0.62],
                )
            } else if view.engine_restarting {
                (
                    if fa {
                        "حالت بسته: موتور میهومو در حال راه‌اندازی مجدد است؛ ترافیک خارج از تونل مسدود می‌شود"
                    } else {
                        "Fail-closed: Mihomo engine is restarting; non-tunnel traffic is blocked"
                    }
                    .to_string(),
                    NOTICE_ERROR,
                )
            } else {
                (
                    if fa {
                        "حالت بسته: موتور میهومو آماده نیست؛ ترافیک خارج از تونل مسدود می‌شود"
                    } else {
                        "Fail-closed: Mihomo engine is not ready; non-tunnel traffic is blocked"
                    }
                    .to_string(),
                    NOTICE_ERROR,
                )
            };
            let status_color = rgba(status_color, 0.95);
            let galley = wrapped_galley(
                ui,
                &status_text,
                semibold(11.5),
                status_color,
                status_rect.width(),
                3,
            );
            let y = status_rect.top() + ((status_rect.height() - galley.size().y) * 0.5).max(0.0);
            let x = status_rect.center().x - galley.rect.center().x;
            painter.galley(Pos2::new(x, y), galley, status_color);
        }

        // Psiphon country popup, drawn above the rest of the stage.
        if region_popup_open {
            let hover_pos = ui.input(|i| i.pointer.hover_pos());
            painter.rect_filled(
                popup_rect.translate(Vec2::new(0.0, 4.0)).expand(3.0),
                CornerRadius::same(15),
                rgba(BLACK, 0.30),
            );
            painter.rect_filled(
                popup_rect,
                CornerRadius::same(12),
                rgba([19.0 / 255.0, 24.0 / 255.0, 32.0 / 255.0], 1.0),
            );
            painter.rect_stroke(
                popup_rect,
                CornerRadius::same(12),
                Stroke::new(1.0, rgba([50.0 / 255.0, 62.0 / 255.0, 80.0 / 255.0], 1.0)),
                StrokeKind::Inside,
            );
            let list_top = popup_rect.top() + 4.0;
            let list_bottom = popup_rect.bottom() - 4.0;
            let clipped = painter.with_clip_rect(Rect::from_min_max(
                Pos2::new(popup_rect.left() + 2.0, list_top),
                Pos2::new(popup_rect.right() - 2.0, list_bottom),
            ));
            for (i, code) in region_items.iter().enumerate() {
                let y = list_top + i as f32 * region_row_h - self.region_scroll;
                if y + region_row_h <= list_top || y >= list_bottom {
                    continue;
                }
                let row = Rect::from_min_size(
                    Pos2::new(popup_rect.left() + 5.0, y),
                    Vec2::new(popup_w - 10.0, region_row_h),
                );
                let hovered = row.contains(hover_pos.unwrap_or(Pos2::new(-1.0, -1.0)));
                let selected = *code == view.psiphon_region;
                if hovered {
                    clipped.rect_filled(row, CornerRadius::same(7), rgba(PANEL_HOVER_F, 1.0));
                } else if selected {
                    clipped.rect_filled(
                        row,
                        CornerRadius::same(7),
                        rgba([30.0 / 255.0, 60.0 / 255.0, 54.0 / 255.0], 0.75),
                    );
                }
                let (code_text, name_text): (String, &str) = if code.is_empty() {
                    (
                        if fa { "خودکار".to_string() } else { "Auto".to_string() },
                        if fa { "بهترین کشور موجود" } else { "best available" },
                    )
                } else {
                    (
                        code.clone(),
                        i18n::country_name(code, fa).unwrap_or(""),
                    )
                };
                let code_col = if selected {
                    [0.36, 0.88, 0.68]
                } else {
                    mix(TEXT_DETAIL, TEXT_MAIN, if hovered { 1.0 } else { 0.0 })
                };
                paint_text(&clipped,
                    Pos2::new(row.left() + 9.0, row.center().y - 0.5),
                    Align2::LEFT_CENTER,
                    code_text,
                    semibold(11.5),
                    rgba(code_col, 1.0),
                );
                if !name_text.is_empty() {
                    paint_text(&clipped,
                        Pos2::new(row.left() + 48.0, row.center().y - 0.5),
                        Align2::LEFT_CENTER,
                        name_text,
                        font(11.3),
                        rgba(
                            if selected {
                                mix(TEXT_DETAIL, TEXT_MAIN, 0.5)
                            } else {
                                TEXT_DETAIL
                            },
                            if hovered { 0.98 } else { 0.82 },
                        ),
                    );
                }
                if selected {
                    let c = Pos2::new(row.right() - 14.0, row.center().y);
                    let accent = rgba([0.36, 0.88, 0.68], 1.0);
                    clipped.line_segment(
                        [c + Vec2::new(-4.5, 0.0), c + Vec2::new(-1.2, 3.2)],
                        Stroke::new(1.7, accent),
                    );
                    clipped.line_segment(
                        [c + Vec2::new(-1.2, 3.2), c + Vec2::new(4.8, -3.4)],
                        Stroke::new(1.7, accent),
                    );
                }
            }
            if max_scroll > 0.0 {
                let track = Rect::from_min_size(
                    Pos2::new(popup_rect.right() - 6.0, list_top + 2.0),
                    Vec2::new(2.5, region_list_h - 4.0),
                );
                painter.rect_filled(track, CornerRadius::same(2), rgba(WHITE, 0.06));
                let content_h = region_items.len() as f32 * region_row_h;
                let thumb_h = ((region_list_h - 4.0) * (region_list_h / content_h)).max(18.0);
                let thumb_y = track.top()
                    + (self.region_scroll / max_scroll) * ((track.height() - thumb_h).max(0.0));
                painter.rect_filled(
                    Rect::from_min_size(
                        Pos2::new(track.left(), thumb_y),
                        Vec2::new(track.width(), thumb_h),
                    ),
                    CornerRadius::same(2),
                    rgba(WHITE, 0.24),
                );
            }
        }

        // --- Help modal ----------------------------------------------------------------------
        if self.help_open {
            let mcard = Rect::from_center_size(stage.center(), Vec2::new(332.0, 548.0));
            painter.rect_filled(stage, CornerRadius::ZERO, rgba(BLACK, 0.55));
            painter.rect_filled(mcard, CornerRadius::same(18), rgba(CARD_F, 1.0));
            painter.rect_stroke(
                mcard,
                CornerRadius::same(18),
                Stroke::new(1.0, rgba(CARD_BORDER_F, 1.0)),
                StrokeKind::Inside,
            );
            let h_align = if fa { egui::Align::RIGHT } else { egui::Align::LEFT };
            paint_text(&painter,
                Pos2::new(
                    if fa { mcard.right() - 18.0 } else { mcard.left() + 18.0 },
                    mcard.top() + 23.0,
                ),
                if fa { Align2::RIGHT_CENTER } else { Align2::LEFT_CENTER },
                if fa { "راهنما" } else { "Help" },
                semibold(14.0),
                rgba(TEXT_MAIN, 1.0),
            );
            let x_center = Pos2::new(
                if fa { mcard.left() + 19.0 } else { mcard.right() - 19.0 },
                mcard.top() + 23.0,
            );
            let x_hit = Rect::from_center_size(x_center, Vec2::splat(26.0));
            let x_resp = ui.interact(x_hit, egui::Id::unique("tc-help-close"), Sense::click());
            let x_hover = x_resp.hovered();
            if x_hover {
                painter.circle_filled(x_center, 11.0, rgba(WHITE, 0.07));
            }
            let xc = mix(TEXT_HINT, TEXT_MAIN, if x_hover { 1.0 } else { 0.0 });
            painter.line_segment(
                [x_center + Vec2::new(-4.5, -4.5), x_center + Vec2::new(4.5, 4.5)],
                Stroke::new(1.6, rgba(xc, 1.0)),
            );
            painter.line_segment(
                [x_center + Vec2::new(-4.5, 4.5), x_center + Vec2::new(4.5, -4.5)],
                Stroke::new(1.6, rgba(xc, 1.0)),
            );
            if x_resp.clicked() {
                self.help_open = false;
            }

            let content = Rect::from_min_max(
                Pos2::new(mcard.left() + 18.0, mcard.top() + 44.0),
                Pos2::new(mcard.right() - 24.0, mcard.bottom() - 14.0),
            );
            let yellow = rgba([0.95, 0.80, 0.32], 1.0);
            let mut laid: Vec<(Arc<Galley>, Arc<Galley>)> = Vec::new();
            let mut total_h = 0.0_f32;
            for (header, body) in help_blocks(fa, view.share_port) {
                let hg = wrapped_galley_aligned(
                    ui,
                    header,
                    semibold(11.5),
                    yellow,
                    content.width(),
                    1,
                    h_align,
                );
                let bg = wrapped_galley_aligned(
                    ui,
                    &body,
                    font(10.5),
                    rgba(TEXT_DETAIL, 1.0),
                    content.width(),
                    30,
                    h_align,
                );
                total_h += hg.size().y + 3.0 + bg.size().y + 10.0;
                laid.push((hg, bg));
            }
            let prayer = wrapped_galley_aligned(
                ui,
                "اللهم صل علی محمد و آل محمد و عجل فرجهم و اهلک اعدائهم من الجن و الانس من الاولین و آخرین.",
                semibold(12.5),
                yellow,
                content.width(),
                3,
                egui::Align::Center,
            );
            total_h += 8.0 + prayer.size().y;
            let max_scroll = (total_h - content.height()).max(0.0);
            let track = Rect::from_min_size(
                Pos2::new(mcard.right() - 9.0, content.top()),
                Vec2::new(3.5, content.height()),
            );
            handle_scroll(ui.ctx(), content, track, &mut self.help_scroll, None, max_scroll);
            let clipped = painter.with_clip_rect(content);
            let mut y = content.top() - self.help_scroll;
            for (hg, bg) in &laid {
                let hx = galley_x(content, hg, h_align);
                clipped.galley(Pos2::new(hx, y), hg.clone(), yellow);
                y += hg.size().y + 3.0;
                let bx = galley_x(content, bg, h_align);
                clipped.galley(Pos2::new(bx, y), bg.clone(), rgba(TEXT_DETAIL, 1.0));
                y += bg.size().y + 10.0;
            }
            y += 8.0;
            let px = galley_x(content, &prayer, egui::Align::Center);
            clipped.galley(Pos2::new(px, y), prayer.clone(), yellow);
            if max_scroll > 0.0 {
                painter.rect_filled(track, CornerRadius::same(2), rgba(WHITE, 0.06));
                let thumb_h =
                    (track.height() * (content.height() / total_h)).max(18.0);
                let thumb_y = track.top()
                    + (self.help_scroll / max_scroll) * ((track.height() - thumb_h).max(0.0));
                painter.rect_filled(
                    Rect::from_min_size(
                        Pos2::new(track.left(), thumb_y),
                        Vec2::new(track.width(), thumb_h),
                    ),
                    CornerRadius::same(2),
                    rgba(WHITE, 0.24),
                );
            }
            if escape || (help_was_open && click_pos.map_or(false, |p| !mcard.contains(p))) {
                self.help_open = false;
            }
        }

        // --- Update confirmation / progress modal --------------------------------------------
        if self.update_modal {
            self.draw_update_modal(ui, stage, fa, update_was_open, click_pos, escape);
        }

        // --- Idle when nothing is moving -----------------------------------------------------
        let color_moving = (0..3).any(|i| (color[i] - target_color[i]).abs() > 0.0);
        let continuous = matches!(
            view.phase,
            TorPhase::Connecting { .. }
                | TorPhase::Reconnecting { .. }
                | TorPhase::Connected
                | TorPhase::Stopping
        );
        let hover_moving = (hc_target - hover_circle).abs() > 0.004
            || (hp_target - hover_proxy).abs() > 0.004
            || (hs_target - hover_psiphon).abs() > 0.004
            || (hh_target - hover_home).abs() > 0.004
            || (hsh_target - hover_share).abs() > 0.004
            || (hg_target - hover_gear).abs() > 0.004
            || (hu_target - hover_update).abs() > 0.004
            || (hr_target - hover_reset).abs() > 0.004;
        let switch_moving = (switch_target - switch_t).abs() > 0.0
            || (psiphon_target - psiphon_t).abs() > 0.0
            || (home_target - home_t).abs() > 0.0
            || (share_target - share_t).abs() > 0.0;
        let speed_moving = self.speed_down > 0.5 || self.speed_up > 0.5;
        if ripple.is_some() || color_moving || continuous || hover_moving || switch_moving || speed_moving {
            ui.ctx().request_repaint();
        }
        // The help icon blinks softly all the time.
        ui.ctx().request_repaint_after(Duration::from_millis(120));

        // The installer helper is waiting for this process to exit; close the window now that
        // Tor, Psiphon and the tunnel were shut down cleanly.
        if self.pending_close {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Update modal
    // -----------------------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn draw_update_modal(
        &mut self,
        ui: &mut egui::Ui,
        stage: Rect,
        fa: bool,
        was_open: bool,
        click_pos: Option<Pos2>,
        escape: bool,
    ) {
        let ctx = ui.ctx().clone();
        let painter = ui.painter_at(stage);
        let has_notes = matches!(
            &self.update_status,
            update::UpdateStatus::Available(info) if !info.notes.trim().is_empty()
        );
        let height = match &self.update_status {
            update::UpdateStatus::Available(_) if has_notes => 336.0,
            update::UpdateStatus::Available(_) => 272.0,
            update::UpdateStatus::Failed { .. } => 300.0,
            update::UpdateStatus::Downloading { .. } => 240.0,
            _ => 230.0,
        };
        let mcard = Rect::from_center_size(stage.center(), Vec2::new(332.0, height));
        painter.rect_filled(stage, CornerRadius::ZERO, rgba(BLACK, 0.55));
        painter.rect_filled(mcard, CornerRadius::same(18), rgba(CARD_F, 1.0));
        painter.rect_stroke(
            mcard,
            CornerRadius::same(18),
            Stroke::new(1.0, rgba(CARD_BORDER_F, 1.0)),
            StrokeKind::Inside,
        );
        let align = if fa { egui::Align::RIGHT } else { egui::Align::LEFT };
        let align2 = if fa { Align2::RIGHT_CENTER } else { Align2::LEFT_CENTER };
        let left = mcard.left() + 18.0;
        let right = mcard.right() - 18.0;
        let title = if fa { "به‌روزرسانی" } else { "Update" };
        paint_text(
            &painter,
            Pos2::new(if fa { right } else { left }, mcard.top() + 23.0),
            align2,
            title,
            semibold(14.0),
            rgba(TEXT_MAIN, 1.0),
        );

        let busy = self.update_status.is_busy();
        let mut close_clicked = false;
        if !busy {
            let x_center = Pos2::new(
                if fa { mcard.left() + 19.0 } else { mcard.right() - 19.0 },
                mcard.top() + 23.0,
            );
            let x_hit = Rect::from_center_size(x_center, Vec2::splat(26.0));
            let x_resp = ui.interact(x_hit, egui::Id::unique("tc-update-close"), Sense::click());
            let x_hover = x_resp.hovered();
            if x_hover {
                painter.circle_filled(x_center, 11.0, rgba(WHITE, 0.07));
            }
            let xc = mix(TEXT_HINT, TEXT_MAIN, if x_hover { 1.0 } else { 0.0 });
            painter.line_segment(
                [x_center + Vec2::new(-4.5, -4.5), x_center + Vec2::new(4.5, 4.5)],
                Stroke::new(1.6, rgba(xc, 1.0)),
            );
            painter.line_segment(
                [x_center + Vec2::new(-4.5, 4.5), x_center + Vec2::new(4.5, -4.5)],
                Stroke::new(1.6, rgba(xc, 1.0)),
            );
            if x_resp.clicked() {
                close_clicked = true;
            }
        }

        let yellow = rgba([0.95, 0.80, 0.32], 1.0);
        let detail = rgba(TEXT_DETAIL, 1.0);
        let draw_button = |ui: &mut egui::Ui,
                           painter: &Painter,
                           rect: Rect,
                           label: &str,
                           id: &str,
                           primary: bool|
         -> bool {
            let resp = ui.interact(rect, egui::Id::unique(id), Sense::click());
            let hover = resp.hovered();
            if hover {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if primary {
                let fill = if hover {
                    [0.24, 0.74, 0.60]
                } else {
                    [0.17, 0.58, 0.47]
                };
                painter.rect_filled(rect, CornerRadius::same(9), rgba(fill, 1.0));
                painter.rect_stroke(
                    rect,
                    CornerRadius::same(9),
                    Stroke::new(1.0, rgba([0.30, 0.85, 0.68], 0.7)),
                    StrokeKind::Inside,
                );
                paint_text(
                    painter,
                    rect.center(),
                    Align2::CENTER_CENTER,
                    label,
                    semibold(12.0),
                    rgba(WHITE, 0.97),
                );
            } else {
                let fill = if hover { PANEL_BORDER_HOVER_F } else { PANEL_F };
                painter.rect_filled(rect, CornerRadius::same(9), rgba(fill, 1.0));
                painter.rect_stroke(
                    rect,
                    CornerRadius::same(9),
                    Stroke::new(1.0, rgba(PANEL_BORDER_F, 1.0)),
                    StrokeKind::Inside,
                );
                paint_text(
                    painter,
                    rect.center(),
                    Align2::CENTER_CENTER,
                    label,
                    semibold(12.0),
                    rgba(mix(TEXT_MAIN, WHITE, if hover { 0.3 } else { 0.0 }), 1.0),
                );
            }
            resp.clicked()
        };

        // Button rows live at the bottom of the card.
        let button_top = mcard.bottom() - 50.0;
        let button_bottom = mcard.bottom() - 16.0;
        let full_button = |w: f32| {
            Rect::from_min_max(
                Pos2::new(
                    if fa { left } else { right - w },
                    button_top,
                ),
                Pos2::new(
                    if fa { left + w } else { right },
                    button_bottom,
                ),
            )
        };
        let half = (right - left - 10.0) * 0.5;

        match self.update_status.clone() {
            update::UpdateStatus::Available(info) => {
                let heading = if fa {
                    format!("نسخه جدید v{} در دسترس است", info.version)
                } else {
                    format!("New version v{} is available", info.version)
                };
                paint_text(
                    &painter,
                    Pos2::new(if fa { right } else { left }, mcard.top() + 60.0),
                    align2,
                    heading,
                    semibold(14.0),
                    yellow,
                );
                let sub = if fa {
                    format!(
                        "نسخه فعلی v{} · حجم {}",
                        update::CURRENT_VERSION,
                        format_bytes(info.size)
                    )
                } else {
                    format!(
                        "Current version v{} · Size {}",
                        update::CURRENT_VERSION,
                        format_bytes(info.size)
                    )
                };
                paint_text(
                    &painter,
                    Pos2::new(if fa { right } else { left }, mcard.top() + 84.0),
                    align2,
                    sub,
                    font(11.2),
                    detail,
                );
                let hint = if fa {
                    "پس از دانلود و تأیید فایل، برنامه به‌صورت تمیز بسته می‌شود و نسخه جدید نصب می‌گردد."
                } else {
                    "Once the download is verified, the app closes cleanly and installs the new version."
                };
                let hint_rect = Rect::from_min_max(
                    Pos2::new(left, mcard.top() + 100.0),
                    Pos2::new(right, mcard.top() + 138.0),
                );
                let hg = wrapped_galley_aligned(
                    ui,
                    hint,
                    font(10.8),
                    rgba(TEXT_HINT, 1.0),
                    hint_rect.width(),
                    3,
                    align,
                );
                painter.galley(
                    Pos2::new(galley_x(hint_rect, &hg, align), hint_rect.top()),
                    hg,
                    rgba(TEXT_HINT, 1.0),
                );
                let notes = info.notes.trim();
                if !notes.is_empty() {
                    let notes_rect = Rect::from_min_max(
                        Pos2::new(left, mcard.top() + 146.0),
                        Pos2::new(right, button_top - 12.0),
                    );
                    let ng = wrapped_galley_aligned(
                        ui,
                        notes,
                        font(10.8),
                        detail,
                        notes_rect.width(),
                        12,
                        align,
                    );
                    let clipped = painter.with_clip_rect(notes_rect);
                    clipped.galley(
                        Pos2::new(galley_x(notes_rect, &ng, align), notes_rect.top()),
                        ng,
                        detail,
                    );
                }
                let (primary_rect, secondary_rect) = if fa {
                    (
                        Rect::from_min_max(Pos2::new(left, button_top), Pos2::new(left + half, button_bottom)),
                        Rect::from_min_max(Pos2::new(right - half, button_top), Pos2::new(right, button_bottom)),
                    )
                } else {
                    (
                        Rect::from_min_max(Pos2::new(right - half, button_top), Pos2::new(right, button_bottom)),
                        Rect::from_min_max(Pos2::new(left, button_top), Pos2::new(left + half, button_bottom)),
                    )
                };
                let primary_label = if fa { "دانلود و نصب" } else { "Download & install" };
                let secondary_label = if fa { "بعداً" } else { "Later" };
                let primary_clicked = draw_button(
                    ui,
                    &painter,
                    primary_rect,
                    primary_label,
                    "tc-update-primary",
                    true,
                );
                let secondary_clicked = draw_button(
                    ui,
                    &painter,
                    secondary_rect,
                    secondary_label,
                    "tc-update-secondary",
                    false,
                );
                if primary_clicked {
                    self.start_update_download(info, &ctx);
                }
                if secondary_clicked {
                    close_clicked = true;
                }
            }
            update::UpdateStatus::Checking => {
                let msg = if fa {
                    "در حال بررسی به‌روزرسانی…"
                } else {
                    "Checking for updates…"
                };
                paint_text(
                    &painter,
                    Pos2::new(mcard.center().x, mcard.center().y - 4.0),
                    Align2::CENTER_CENTER,
                    msg,
                    font(12.5),
                    detail,
                );
                ctx.request_repaint_after(Duration::from_millis(100));
            }
            update::UpdateStatus::UpToDate => {
                let heading = if fa {
                    format!("نسخه v{} آخرین نسخه است", update::CURRENT_VERSION)
                } else {
                    format!("TorControl v{} is up to date", update::CURRENT_VERSION)
                };
                paint_text(
                    &painter,
                    Pos2::new(if fa { right } else { left }, mcard.top() + 66.0),
                    align2,
                    heading,
                    semibold(13.5),
                    rgba([0.42, 0.86, 0.68], 1.0),
                );
                let sub = if fa {
                    "نسخه جدیدتری در GitHub منتشر نشده است."
                } else {
                    "No newer release has been published on GitHub."
                };
                paint_text(
                    &painter,
                    Pos2::new(if fa { right } else { left }, mcard.top() + 92.0),
                    align2,
                    sub,
                    font(11.2),
                    detail,
                );
                let ok_rect = full_button(110.0);
                if draw_button(ui, &painter, ok_rect, if fa { "باشه" } else { "OK" }, "tc-update-ok", true) {
                    close_clicked = true;
                }
            }
            update::UpdateStatus::Downloading { info, downloaded, total, .. } => {
                let heading = if fa {
                    format!("در حال دانلود نسخه v{}…", info.version)
                } else {
                    format!("Downloading version v{}…", info.version)
                };
                paint_text(
                    &painter,
                    Pos2::new(if fa { right } else { left }, mcard.top() + 68.0),
                    align2,
                    heading,
                    semibold(13.5),
                    yellow,
                );
                let total = if total > 0 { total } else { info.size };
                let frac = if total > 0 {
                    (downloaded as f32 / total as f32).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let track = Rect::from_min_max(
                    Pos2::new(left, mcard.top() + 92.0),
                    Pos2::new(right, mcard.top() + 102.0),
                );
                painter.rect_filled(track, CornerRadius::same(5), rgba(WHITE, 0.07));
                if frac > 0.0 {
                    let fill = Rect::from_min_max(
                        track.min,
                        Pos2::new(track.left() + track.width() * frac, track.bottom()),
                    );
                    painter.rect_filled(fill, CornerRadius::same(5), rgba([0.86, 0.72, 0.28], 1.0));
                }
                let progress = if total > 0 {
                    if fa {
                        format!("{} از {} · {}٪", format_bytes(downloaded), format_bytes(total), (frac * 100.0).round() as u32)
                    } else {
                        format!("{} of {} · {}%", format_bytes(downloaded), format_bytes(total), (frac * 100.0).round() as u32)
                    }
                } else {
                    format_bytes(downloaded)
                };
                paint_text(
                    &painter,
                    Pos2::new(if fa { right } else { left }, mcard.top() + 122.0),
                    align2,
                    progress,
                    font(11.0),
                    detail,
                );
                let wait = if fa {
                    "فایل در پوشه موقت ذخیره و پیش از نصب بررسی می‌شود؛ لطفاً صبر کنید…"
                } else {
                    "Saving to the temp folder and verifying before install; please wait…"
                };
                let wait_rect = Rect::from_min_max(
                    Pos2::new(left, mcard.top() + 140.0),
                    Pos2::new(right, button_top - 6.0),
                );
                let wg = wrapped_galley_aligned(
                    ui,
                    wait,
                    font(10.5),
                    rgba(TEXT_HINT, 1.0),
                    wait_rect.width(),
                    3,
                    align,
                );
                painter.galley(
                    Pos2::new(galley_x(wait_rect, &wg, align), wait_rect.top()),
                    wg,
                    rgba(TEXT_HINT, 1.0),
                );
            }
            update::UpdateStatus::Ready { info, .. } => {
                let heading = if fa { "دانلود تأیید شد" } else { "Update verified" };
                paint_text(
                    &painter,
                    Pos2::new(if fa { right } else { left }, mcard.top() + 70.0),
                    align2,
                    heading,
                    semibold(14.0),
                    rgba([0.42, 0.86, 0.68], 1.0),
                );
                let msg = if fa {
                    format!(
                        "نسخه v{} آماده نصب است؛ تور و تونل به‌صورت تمیز بسته می‌شوند و نصب‌کننده اجرا می‌شود…",
                        info.version
                    )
                } else {
                    format!(
                        "Version v{} is ready; Tor and the tunnel are shutting down cleanly and the installer will start…",
                        info.version
                    )
                };
                let rect = Rect::from_min_max(
                    Pos2::new(left, mcard.top() + 94.0),
                    Pos2::new(right, button_top - 6.0),
                );
                let g = wrapped_galley_aligned(ui, &msg, font(11.2), detail, rect.width(), 4, align);
                painter.galley(Pos2::new(galley_x(rect, &g, align), rect.top()), g, detail);
            }
            update::UpdateStatus::Failed { message, info } => {
                let heading = if fa { "به‌روزرسانی ناموفق بود" } else { "Update failed" };
                paint_text(
                    &painter,
                    Pos2::new(if fa { right } else { left }, mcard.top() + 62.0),
                    align2,
                    heading,
                    semibold(14.0),
                    rgba(NOTICE_ERROR, 1.0),
                );
                let rect = Rect::from_min_max(
                    Pos2::new(left, mcard.top() + 84.0),
                    Pos2::new(right, button_top - 10.0),
                );
                let g = wrapped_galley_aligned(
                    ui,
                    &message,
                    font(11.0),
                    detail,
                    rect.width(),
                    6,
                    align,
                );
                let clipped = painter.with_clip_rect(rect);
                clipped.galley(Pos2::new(galley_x(rect, &g, align), rect.top()), g, detail);
                let half = (right - left - 10.0) * 0.5;
                let (primary_rect, secondary_rect) = if fa {
                    (
                        Rect::from_min_max(Pos2::new(left, button_top), Pos2::new(left + half, button_bottom)),
                        Rect::from_min_max(Pos2::new(right - half, button_top), Pos2::new(right, button_bottom)),
                    )
                } else {
                    (
                        Rect::from_min_max(Pos2::new(right - half, button_top), Pos2::new(right, button_bottom)),
                        Rect::from_min_max(Pos2::new(left, button_top), Pos2::new(left + half, button_bottom)),
                    )
                };
                let retry = draw_button(
                    ui,
                    &painter,
                    primary_rect,
                    if fa { "تلاش مجدد" } else { "Try again" },
                    "tc-update-retry",
                    true,
                );
                let close = draw_button(
                    ui,
                    &painter,
                    secondary_rect,
                    if fa { "بستن" } else { "Close" },
                    "tc-update-failed-close",
                    false,
                );
                if retry {
                    if let Some(info) = info {
                        self.start_update_download(info, &ctx);
                    } else {
                        self.request_update_check(&ctx);
                    }
                }
                if close {
                    close_clicked = true;
                }
            }
            update::UpdateStatus::Idle => {}
        }

        let closable = !self.update_status.is_busy();
        if close_clicked
            || (closable
                && (escape
                    || (was_open && click_pos.map_or(false, |p| !mcard.contains(p)))))
        {
            self.update_modal = false;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Settings panel
    // -----------------------------------------------------------------------------------------

    fn draw_settings(&mut self, ui: &mut egui::Ui, view: &ViewState) {
        let fa = view.language == "fa";
        // Load the Home IP inputs once per opening of the settings screen.
        if !self.home_fields_loaded {
            self.home_fields_loaded = true;
            self.home_kind_input = view.home_ip_kind.clone();
            self.home_server_input = view.home_ip_server.clone();
            self.home_user_input = view.home_ip_user.clone();
            self.home_pass_input = view.home_ip_pass.clone();
            self.home_chain_input = view.home_ip_chain_tor;
            self.share_port_input = view.share_port.to_string();
            self.share_user_input = view.share_user.clone();
            self.share_pass_input = view.share_pass.clone();
        }
        let area = ui.max_rect();
        let stage = Rect::from_center_size(area.center(), Vec2::new(WINDOW_W, WINDOW_H));
        let card = stage.shrink(14.0);
        let painter = ui.painter_at(stage);
        painter.rect_filled(card, CornerRadius::same(24), rgba(CARD_F, 1.0));
        painter.rect_stroke(
            card,
            CornerRadius::same(24),
            Stroke::new(1.0, rgba(CARD_BORDER_F, 1.0)),
            StrokeKind::Inside,
        );

        let left = card.left() + 22.0;
        let right = card.right() - 22.0;
        let top = card.top();
        let width = right - left;

        paint_text(&painter,
            Pos2::new(left, top + 32.0),
            Align2::LEFT_CENTER,
            if fa { "تنظیمات" } else { "Settings" },
            semibold(18.0),
            rgba(TEXT_MAIN, 1.0),
        );
        let close_center = Pos2::new(right - 4.0, top + 32.0);
        // Language toggle in the header (available on every settings tab): EN | فارسی.
        let lang_w = 44.0;
        let lang_h = 26.0;
        let fa_rect = Rect::from_min_size(
            Pos2::new(close_center.x - 22.0 - lang_w, top + 32.0 - lang_h * 0.5),
            Vec2::new(lang_w, lang_h),
        );
        let en_rect = Rect::from_min_size(
            Pos2::new(fa_rect.left() - 4.0 - lang_w, fa_rect.top()),
            Vec2::new(lang_w, lang_h),
        );
        for (rect, code, label, active) in [
            (en_rect, "en", "EN", !fa),
            (fa_rect, "fa", "فارسی", fa),
        ] {
            let resp = ui.interact(
                rect,
                egui::Id::unique(format!("tc-lang-{code}")),
                Sense::click(),
            );
            let hover = resp.hovered() && !active;
            let fill = if active {
                [30.0 / 255.0, 74.0 / 255.0, 64.0 / 255.0]
            } else {
                mix(PANEL_F, PANEL_HOVER_F, if hover { 1.0 } else { 0.0 })
            };
            let border = if active {
                [0.24, 0.72, 0.58]
            } else {
                PANEL_BORDER_F
            };
            painter.rect_filled(rect, CornerRadius::same(8), rgba(fill, 1.0));
            painter.rect_stroke(
                rect,
                CornerRadius::same(8),
                Stroke::new(1.0, rgba(border, 1.0)),
                StrokeKind::Inside,
            );
            paint_text(&painter,
                rect.center(),
                Align2::CENTER_CENTER,
                label,
                semibold(11.0),
                rgba(
                    if active {
                        [0.72, 0.95, 0.87]
                    } else {
                        mix(TEXT_DETAIL, TEXT_MAIN, if hover { 1.0 } else { 0.35 })
                    },
                    1.0,
                ),
            );
            if resp.clicked() && !active {
                let _ = self.cmd_tx.send(Command::SetLanguage(code.to_string()));
            }
            if resp.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
        }
        let close_hit = Rect::from_center_size(close_center, Vec2::splat(30.0));
        let close_resp = ui.interact(close_hit, egui::Id::unique("tc-settings-close"), Sense::click());
        let close_hover = close_resp.hovered();
        if close_hover {
            painter.circle_filled(close_center, 13.0, rgba(WHITE, 0.07));
        }
        let xc = mix(TEXT_DETAIL, TEXT_MAIN, if close_hover { 1.0 } else { 0.0 });
        painter.line_segment(
            [close_center + Vec2::new(-5.0, -5.0), close_center + Vec2::new(5.0, 5.0)],
            Stroke::new(1.8, rgba(xc, 1.0)),
        );
        painter.line_segment(
            [close_center + Vec2::new(-5.0, 5.0), close_center + Vec2::new(5.0, -5.0)],
            Stroke::new(1.8, rgba(xc, 1.0)),
        );
        let mut close = close_resp.clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape));

        // ---- Tabs: Apps | Domains | General | Logs | Home IP ---------------------------------
        let mut tab = self.settings_tab.min(4);
        let tab_w = (width - 32.0) / 5.0;
        let tab_rects = if fa {
            ["برنامه‌ها", "دامنه‌ها", "عمومی", "خانگی", "گزارش‌ها"]
        } else {
            ["Apps", "Domains", "General", "Home IP", "Logs"]
        };
        for (i, label) in tab_rects.iter().enumerate() {
            let rect = Rect::from_min_size(
                Pos2::new(left + i as f32 * (tab_w + 8.0), top + 54.0),
                Vec2::new(tab_w, 28.0),
            );
            let resp = ui.interact(rect, egui::Id::unique(format!("tc-tab-{i}")), Sense::click());
            if resp.clicked() {
                tab = i;
            }
            let selected = tab == i;
            let hover = resp.hovered() && !selected;
            let fill = if selected {
                [30.0 / 255.0, 74.0 / 255.0, 64.0 / 255.0]
            } else {
                mix(PANEL_F, PANEL_HOVER_F, if hover { 1.0 } else { 0.0 })
            };
            let border = if selected {
                [0.24, 0.72, 0.58]
            } else {
                mix(PANEL_BORDER_F, PANEL_BORDER_HOVER_F, if hover { 1.0 } else { 0.0 })
            };
            painter.rect_filled(rect, CornerRadius::same(9), rgba(fill, 1.0));
            painter.rect_stroke(
                rect,
                CornerRadius::same(9),
                Stroke::new(1.0, rgba(border, 1.0)),
                StrokeKind::Inside,
            );
            let text_col = if selected {
                [0.72, 0.95, 0.87]
            } else {
                mix(TEXT_DETAIL, TEXT_MAIN, if hover { 1.0 } else { 0.35 })
            };
            paint_text(&painter,
                rect.center(),
                Align2::CENTER_CENTER,
                *label,
                semibold(if fa { 11.0 } else { 12.0 }),
                rgba(text_col, 1.0),
            );
            if resp.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
        }
        self.settings_tab = tab;

        let input_h = 28.0;
        let add_w = 54.0;
        let list_h = 7.0 * 22.0;

        match tab {
            0 => {
                // ---- Tunnel apps -------------------------------------------------------------
                paint_text(&painter,
                    Pos2::new(left, top + 102.0),
                    Align2::LEFT_CENTER,
                    if fa {
                        "برنامه‌های تونل · عبور از خروجی میهومو (تور / سایفون)"
                    } else {
                        "TUNNEL APPS · through Mihomo Egress (Tor / Psiphon)"
                    },
                    semibold(10.5),
                    rgba(TEXT_LABEL, 1.0),
                );
                let input1_rect = Rect::from_min_size(
                    Pos2::new(left, top + 116.0),
                    Vec2::new(width - add_w - 8.0, input_h),
                );
                let add1_rect = Rect::from_min_size(
                    Pos2::new(right - add_w, top + 116.0),
                    Vec2::new(add_w, input_h),
                );
                let mut tor_input = std::mem::take(&mut self.tor_app_input);
                let edit1 = ui.put(
                    input1_rect,
                    egui::TextEdit::singleline(&mut tor_input)
                        .hint_text("app.exe")
                        .text_color(rgba(TEXT_MAIN, 1.0))
                        .font(font(12.5)),
                );
                let mut add1 = paint_text_button(
                    ui,
                    &painter,
                    add1_rect,
                    if fa { "افزودن" } else { "Add" },
                    "tc-add-tor-app",
                );

                let tor_list = draw_settings_list(
                    ui,
                    &painter,
                    "tc-tor-app-list",
                    Pos2::new(left, top + 152.0),
                    Vec2::new(width, list_h),
                    &view.tor_apps,
                    if fa {
                        "(برنامه‌ای برای تونل نیست — سیاست پیش‌فرض تعیین می‌کند)"
                    } else {
                        "(no tunnel apps — default policy decides)"
                    },
                    &mut close,
                    &mut self.list_scroll,
                );
                for item in tor_list {
                    let _ = self.cmd_tx.send(Command::RemoveTorApp(item));
                }

                // ---- Excluded apps ----------------------------------------------------------
                paint_text(&painter,
                    Pos2::new(left, top + 324.0),
                    Align2::LEFT_CENTER,
                    if fa {
                        "برنامه‌های مستثنی · اتصال مستقیم (بدون تونل)"
                    } else {
                        "EXCLUDED APPS · connect directly (bypass tunnel)"
                    },
                    semibold(10.5),
                    rgba(TEXT_LABEL, 1.0),
                );
                let input2_rect = Rect::from_min_size(
                    Pos2::new(left, top + 338.0),
                    Vec2::new(width - add_w - 8.0, input_h),
                );
                let add2_rect = Rect::from_min_size(
                    Pos2::new(right - add_w, top + 338.0),
                    Vec2::new(add_w, input_h),
                );
                let mut app_input = std::mem::take(&mut self.app_input);
                let edit2 = ui.put(
                    input2_rect,
                    egui::TextEdit::singleline(&mut app_input)
                        .hint_text("app.exe")
                        .text_color(rgba(TEXT_MAIN, 1.0))
                        .font(font(12.5)),
                );
                let mut add2 = paint_text_button(
                    ui,
                    &painter,
                    add2_rect,
                    if fa { "افزودن" } else { "Add" },
                    "tc-add-excluded-app",
                );

                let app_list = draw_settings_list(
                    ui,
                    &painter,
                    "tc-app-list",
                    Pos2::new(left, top + 374.0),
                    Vec2::new(width, list_h),
                    &view.excluded_apps,
                    if fa {
                        "(برنامه مستثنی‌ای نیست)"
                    } else {
                        "(no excluded apps)"
                    },
                    &mut close,
                    &mut self.list_scroll,
                );
                for item in app_list {
                    let _ = self.cmd_tx.send(Command::RemoveExcludedApp(item));
                }

                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                if edit1.lost_focus() && enter {
                    add1 = true;
                }
                if edit2.lost_focus() && enter {
                    add2 = true;
                }
                if add1 && !tor_input.trim().is_empty() {
                    let _ = self.cmd_tx.send(Command::AddTorApp(tor_input.clone()));
                    tor_input.clear();
                }
                if add2 && !app_input.trim().is_empty() {
                    let _ = self.cmd_tx.send(Command::AddExcludedApp(app_input.clone()));
                    app_input.clear();
                }
                self.tor_app_input = tor_input;
                self.app_input = app_input;

                paint_settings_footer(&painter, left, top, view, None);
            }
            1 => {
                // ---- Direct domains ---------------------------------------------------------
                paint_text(&painter,
                    Pos2::new(left, top + 102.0),
                    Align2::LEFT_CENTER,
                    if fa {
                        "دامنه‌های مستقیم · دور زدن تونل (شامل زیردامنه‌ها)"
                    } else {
                        "DIRECT DOMAINS · bypass tunnel (incl. subdomains)"
                    },
                    semibold(10.5),
                    rgba(TEXT_LABEL, 1.0),
                );
                let input1_rect = Rect::from_min_size(
                    Pos2::new(left, top + 116.0),
                    Vec2::new(width - add_w - 8.0, input_h),
                );
                let add1_rect = Rect::from_min_size(
                    Pos2::new(right - add_w, top + 116.0),
                    Vec2::new(add_w, input_h),
                );
                let mut domain_input = std::mem::take(&mut self.domain_input);
                let edit1 = ui.put(
                    input1_rect,
                    egui::TextEdit::singleline(&mut domain_input)
                        .hint_text(if fa { ".ir یا example.com" } else { ".ir  or  example.com" })
                        .text_color(rgba(TEXT_MAIN, 1.0))
                        .font(font(12.5)),
                );
                let mut add1 = paint_text_button(
                    ui,
                    &painter,
                    add1_rect,
                    if fa { "افزودن" } else { "Add" },
                    "tc-add-domain",
                );

                let dom_list = draw_settings_list(
                    ui,
                    &painter,
                    "tc-domain-list",
                    Pos2::new(left, top + 152.0),
                    Vec2::new(width, list_h),
                    &view.direct_domains,
                    if fa {
                        "(دامنه مستقیمی نیست)"
                    } else {
                        "(no direct domains)"
                    },
                    &mut close,
                    &mut self.list_scroll,
                );
                for item in dom_list {
                    let _ = self.cmd_tx.send(Command::RemoveDirectDomain(item));
                }

                // ---- Block domains ----------------------------------------------------------
                paint_text(&painter,
                    Pos2::new(left, top + 324.0),
                    Align2::LEFT_CENTER,
                    if fa {
                        "دامنه‌های مسدود · رد قبل از سایر قوانین"
                    } else {
                        "BLOCK DOMAINS · reject before all other rules"
                    },
                    semibold(10.5),
                    rgba(TEXT_LABEL, 1.0),
                );
                let input2_rect = Rect::from_min_size(
                    Pos2::new(left, top + 338.0),
                    Vec2::new(width - add_w - 8.0, input_h),
                );
                let add2_rect = Rect::from_min_size(
                    Pos2::new(right - add_w, top + 338.0),
                    Vec2::new(add_w, input_h),
                );
                let mut block_input = std::mem::take(&mut self.block_input);
                let edit2 = ui.put(
                    input2_rect,
                    egui::TextEdit::singleline(&mut block_input)
                        .hint_text("ads.example.com")
                        .text_color(rgba(TEXT_MAIN, 1.0))
                        .font(font(12.5)),
                );
                let mut add2 = paint_text_button(
                    ui,
                    &painter,
                    add2_rect,
                    if fa { "افزودن" } else { "Add" },
                    "tc-add-block",
                );

                let block_list = draw_settings_list(
                    ui,
                    &painter,
                    "tc-block-list",
                    Pos2::new(left, top + 374.0),
                    Vec2::new(width, list_h),
                    &view.block_domains,
                    if fa {
                        "(دامنه مسدودی نیست)"
                    } else {
                        "(no blocked domains)"
                    },
                    &mut close,
                    &mut self.list_scroll,
                );
                for item in block_list {
                    let _ = self.cmd_tx.send(Command::RemoveBlockDomain(item));
                }

                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                if edit1.lost_focus() && enter {
                    add1 = true;
                }
                if edit2.lost_focus() && enter {
                    add2 = true;
                }
                if add1 && !domain_input.trim().is_empty() {
                    let _ = self.cmd_tx.send(Command::AddDirectDomain(domain_input.clone()));
                    domain_input.clear();
                }
                if add2 && !block_input.trim().is_empty() {
                    let _ = self.cmd_tx.send(Command::AddBlockDomain(block_input.clone()));
                    block_input.clear();
                }
                self.domain_input = domain_input;
                self.block_input = block_input;

                paint_settings_footer(&painter, left, top, view, None);
            }
            4 => {
                // ---- Logs: Tor · Psiphon | App | Usage -----------------------------------------
                let icon_w = 26.0;
                let icon_gap = 6.0;
                let tools_w = icon_w * 2.0 + icon_gap;
                let sub_w = (width - tools_w - 24.0) / 3.0;
                let sub_labels = if fa {
                    ["تور · سایفون", "برنامه", "مصرف"]
                } else {
                    ["Tor · Psiphon", "App", "Usage"]
                };
                for (i, label) in sub_labels.iter().enumerate() {
                    let rect = Rect::from_min_size(
                        Pos2::new(left + i as f32 * (sub_w + 8.0), top + 96.0),
                        Vec2::new(sub_w, 26.0),
                    );
                    let resp = ui.interact(
                        rect,
                        egui::Id::unique(format!("tc-log-src-{i}")),
                        Sense::click(),
                    );
                    let selected = self.log_source == i;
                    let hover = resp.hovered() && !selected;
                    if resp.clicked() && !selected {
                        self.log_source = i;
                        self.log_pin_bottom = true;
                        self.log_loaded = false;
                    }
                    let fill = if selected {
                        [30.0 / 255.0, 74.0 / 255.0, 64.0 / 255.0]
                    } else {
                        mix(PANEL_F, PANEL_HOVER_F, if hover { 1.0 } else { 0.0 })
                    };
                    let border = if selected {
                        [0.24, 0.72, 0.58]
                    } else {
                        mix(PANEL_BORDER_F, PANEL_BORDER_HOVER_F, if hover { 1.0 } else { 0.0 })
                    };
                    painter.rect_filled(rect, CornerRadius::same(9), rgba(fill, 1.0));
                    painter.rect_stroke(
                        rect,
                        CornerRadius::same(9),
                        Stroke::new(1.0, rgba(border, 1.0)),
                        StrokeKind::Inside,
                    );
                    paint_text(&painter,
                        rect.center(),
                        Align2::CENTER_CENTER,
                        *label,
                        semibold(10.5),
                        rgba(
                            if selected {
                                [0.72, 0.95, 0.87]
                            } else {
                                mix(TEXT_DETAIL, TEXT_MAIN, if hover { 1.0 } else { 0.35 })
                            },
                            1.0,
                        ),
                    );
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                }

                // Copy what the pane shows / clear only that pane.
                let copy_rect = Rect::from_min_size(
                    Pos2::new(right - icon_w * 2.0 - icon_gap, top + 96.0),
                    Vec2::splat(icon_w),
                );
                let clear_rect = Rect::from_min_size(
                    Pos2::new(right - icon_w, top + 96.0),
                    Vec2::splat(icon_w),
                );
                let copied = self
                    .log_copied_at
                    .map_or(false, |t| t.elapsed() < Duration::from_secs(2));
                if paint_icon_button(ui, &painter, copy_rect, "tc-log-copy", copied, paint_copy_icon)
                {
                    let text = if self.log_source == 2 {
                        usage_text(view)
                    } else {
                        self.log_text.clone()
                    };
                    ui.ctx().copy_text(text);
                    self.log_copied_at = Some(Instant::now());
                }
                if paint_icon_button(ui, &painter, clear_rect, "tc-log-clear", false, paint_clear_icon)
                {
                    if self.log_source == 2 {
                        let _ = self.cmd_tx.send(Command::ResetUsage);
                    } else {
                        match self.log_source {
                            0 => {
                                self.log_clear_after[0] = Some(file_len(&self.tor_log));
                                self.log_clear_after[1] = Some(file_len(&self.psiphon_log));
                            }
                            _ => self.log_clear_after[2] = Some(file_len(&self.app_log)),
                        }
                        self.log_loaded = false;
                        self.log_pin_bottom = true;
                    }
                }

                let box_rect = Rect::from_min_max(
                    Pos2::new(left, top + 130.0),
                    Pos2::new(right, top + 540.0),
                );
                painter.rect_filled(
                    box_rect,
                    CornerRadius::same(10),
                    rgba([15.0 / 255.0, 19.0 / 255.0, 25.0 / 255.0], 1.0),
                );
                painter.rect_stroke(
                    box_rect,
                    CornerRadius::same(10),
                    Stroke::new(1.0, rgba(CARD_BORDER_F, 1.0)),
                    StrokeKind::Inside,
                );

                if self.log_source == 2 {
                    // ---- Usage table: App | Down | Up | Total ---------------------------------
                    paint_text(&painter,
                        Pos2::new(box_rect.left() + 10.0, box_rect.top() + 15.0),
                        Align2::LEFT_CENTER,
                        format!(
                            "{}: {}",
                            if fa { "شروع شمارنده" } else { "Counter started" },
                            view.usage_started
                        ),
                        font(10.0),
                        rgba(TEXT_HINT, 1.0),
                    );
                    paint_text(&painter,
                        Pos2::new(box_rect.right() - 10.0, box_rect.top() + 15.0),
                        Align2::RIGHT_CENTER,
                        if fa { "راست‌کلیک: مسیر برنامه" } else { "right-click: route app" },
                        font(9.0),
                        rgba(TEXT_HINT, 0.8),
                    );
                    let col_name = box_rect.left() + 10.0;
                    let col_down = box_rect.left() + 172.0;
                    let col_up = box_rect.left() + 228.0;
                    let col_total = box_rect.right() - 16.0;
                    let header_y = box_rect.top() + 36.0;
                    for (x, anchor, label) in [
                        (col_name, Align2::LEFT_CENTER, if fa { "برنامه" } else { "App" }),
                        (col_down, Align2::RIGHT_CENTER, if fa { "دانلود" } else { "Down" }),
                        (col_up, Align2::RIGHT_CENTER, if fa { "آپلود" } else { "Up" }),
                        (col_total, Align2::RIGHT_CENTER, if fa { "جمع" } else { "Total" }),
                    ] {
                        paint_text(&painter, Pos2::new(x, header_y), anchor, label, semibold(9.5), rgba(TEXT_LABEL, 1.0));
                    }
                    painter.line_segment(
                        [
                            Pos2::new(box_rect.left() + 8.0, header_y + 10.0),
                            Pos2::new(box_rect.right() - 8.0, header_y + 10.0),
                        ],
                        Stroke::new(1.0, rgba(WHITE, 0.07)),
                    );

                    let rows_rect = Rect::from_min_max(
                        Pos2::new(box_rect.left() + 4.0, header_y + 14.0),
                        Pos2::new(box_rect.right() - 4.0, box_rect.bottom() - 6.0),
                    );
                    let row_h = 17.0;
                    let visible = ((rows_rect.height() / row_h).floor() as usize).max(1);
                    let max_scroll =
                        view.usage_apps.len().saturating_sub(visible) as f32 * row_h;
                    let track = Rect::from_min_size(
                        Pos2::new(box_rect.right() - 8.0, rows_rect.top()),
                        Vec2::new(4.0, rows_rect.height()),
                    );
                    handle_scroll(
                        ui.ctx(),
                        rows_rect,
                        track,
                        &mut self.usage_scroll,
                        None,
                        max_scroll,
                    );
                    let first = (self.usage_scroll / row_h).floor() as usize;
                    let offset = self.usage_scroll - first as f32 * row_h;
                    let clipped = painter.with_clip_rect(rows_rect);
                    if view.usage_apps.is_empty() {
                        paint_text(&clipped,
                            Pos2::new(col_name, rows_rect.top() + row_h * 0.5),
                            Align2::LEFT_CENTER,
                            if fa { "(هنوز مصرفی ثبت نشده)" } else { "(no usage recorded yet)" },
                            font(10.5),
                            rgba(TEXT_HINT, 1.0),
                        );
                    }
                    for (n, (name, down, up)) in
                        view.usage_apps.iter().skip(first).take(visible + 1).enumerate()
                    {
                        let y = rows_rect.top() + n as f32 * row_h - offset + row_h * 0.5;
                        if y < rows_rect.top() - row_h || y > rows_rect.bottom() + row_h {
                            continue;
                        }
                        // Tunnel apps are tinted green, directly-connecting apps yellow.
                        // Settings store lower-case image names, mihomo reports the real case.
                        let in_tor = view.tor_apps.iter().any(|a| a.eq_ignore_ascii_case(name));
                        let in_direct =
                            view.excluded_apps.iter().any(|a| a.eq_ignore_ascii_case(name));
                        if in_tor || in_direct {
                            let tint = if in_tor {
                                rgba([0.36, 0.88, 0.68], 0.13)
                            } else {
                                rgba([0.90, 0.78, 0.35], 0.13)
                            };
                            painter.rect_filled(
                                Rect::from_min_max(
                                    Pos2::new(rows_rect.left() + 2.0, y - row_h * 0.5),
                                    Pos2::new(rows_rect.right() - 4.0, y + row_h * 0.5),
                                ),
                                CornerRadius::same(4),
                                tint,
                            );
                        }
                        // Right-click a row to route this app through the tunnel or directly.
                        let row_hit = Rect::from_min_max(
                            Pos2::new(rows_rect.left(), y - row_h * 0.5),
                            Pos2::new(rows_rect.right() - 4.0, y + row_h * 0.5),
                        );
                        let row_resp = ui.interact(
                            row_hit,
                            egui::Id::unique(format!("tc-usage-row-{name}")),
                            Sense::click(),
                        );
                        if name != "?" {
                            row_resp.context_menu(|ui| {
                                let tunnel_label = if fa {
                                    "عبور از تونل"
                                } else {
                                    "Route through tunnel"
                                };
                                let direct_label = if fa {
                                    "اتصال مستقیم"
                                } else {
                                    "Connect directly"
                                };
                                if ui.button(tunnel_label).clicked() {
                                    // Direct → tunnel only removes it from the direct list;
                                    // the tunnel list is used only when it was not direct.
                                    let cmd = if in_direct {
                                        Command::RemoveExcludedApp(name.clone())
                                    } else {
                                        Command::AddTorApp(name.clone())
                                    };
                                    let _ = self.cmd_tx.send(cmd);
                                    ui.close();
                                }
                                if ui.button(direct_label).clicked() {
                                    let _ = self.cmd_tx.send(Command::AddExcludedApp(name.clone()));
                                    ui.close();
                                }
                                ui.separator();
                                if ui
                                    .button(if fa { "بستن برنامه" } else { "Close app" })
                                    .clicked()
                                {
                                    let _ = self.cmd_tx.send(Command::CloseApp(name.clone()));
                                    ui.close();
                                }
                            });
                        }
                        // Hovering the (possibly shortened) name shows the full process name.
                        let name_hit = Rect::from_min_max(
                            Pos2::new(col_name - 4.0, y - row_h * 0.5),
                            Pos2::new(col_down - 8.0, y + row_h * 0.5),
                        );
                        if ui.ctx().pointer_hover_pos().map_or(false, |p| name_hit.contains(p)) {
                            row_resp.clone().on_hover_text(name);
                        }
                        paint_text(&clipped,
                            Pos2::new(col_name, y),
                            Align2::LEFT_CENTER,
                            short_app_name(name, 24),
                            font(10.5),
                            rgba(TEXT_MAIN, 0.92),
                        );
                        for (x, value) in [
                            (col_down, *down),
                            (col_up, *up),
                            (col_total, down.saturating_add(*up)),
                        ] {
                            paint_text(&clipped,
                                Pos2::new(x, y),
                                Align2::RIGHT_CENTER,
                                format_bytes(value),
                                font(10.0),
                                rgba(TEXT_DETAIL, 1.0),
                            );
                        }
                    }
                    if max_scroll > 0.0 {
                        painter.rect_filled(track, CornerRadius::same(2), rgba(WHITE, 0.06));
                        let content_h = view.usage_apps.len() as f32 * row_h;
                        let thumb_h =
                            (track.height() * (rows_rect.height() / content_h)).max(18.0);
                        let thumb_y = track.top()
                            + (self.usage_scroll / max_scroll)
                                * ((track.height() - thumb_h).max(0.0));
                        painter.rect_filled(
                            Rect::from_min_size(
                                Pos2::new(track.left(), thumb_y),
                                Vec2::new(track.width(), thumb_h),
                            ),
                            CornerRadius::same(2),
                            rgba(WHITE, 0.24),
                        );
                    }
                } else {
                    // Re-read the files at most once per second (or right after a source switch).
                    if !self.log_loaded || self.log_refresh.elapsed() >= Duration::from_secs(1) {
                        self.reload_logs();
                    }

                    let inner = box_rect.shrink2(Vec2::new(8.0, 6.0));
                    let row_h = 14.0;
                    let visible = ((inner.height() / row_h).floor() as usize).max(1);
                    let max_scroll = self.log_rows.len().saturating_sub(visible) as f32 * row_h;
                    let track = Rect::from_min_size(
                        Pos2::new(box_rect.right() - 8.0, inner.top()),
                        Vec2::new(4.0, inner.height()),
                    );
                    handle_scroll(
                        ui.ctx(),
                        box_rect,
                        track,
                        &mut self.log_scroll,
                        Some(&mut self.log_pin_bottom),
                        max_scroll,
                    );

                    let first = (self.log_scroll / row_h).floor() as usize;
                    let offset = self.log_scroll - first as f32 * row_h;
                    let clipped = painter.with_clip_rect(inner);
                    let mono = FontId::monospace(10.0);
                    for (n, row) in self.log_rows.iter().skip(first).take(visible + 1).enumerate() {
                        let y = inner.top() + n as f32 * row_h - offset + row_h * 0.5;
                        let color = if row.starts_with("=====") {
                            rgba(TEXT_LABEL, 1.0)
                        } else if row.contains("[warn]") {
                            rgba([0.85, 0.70, 0.40], 1.0)
                        } else if row.contains("[err]") || row.contains("error") {
                            rgba(NOTICE_ERROR, 1.0)
                        } else {
                            rgba(TEXT_DETAIL, 1.0)
                        };
                        paint_text(
                            &clipped,
                            Pos2::new(inner.left(), y),
                            Align2::LEFT_CENTER,
                            row,
                            mono.clone(),
                            color,
                        );
                    }
                    if max_scroll > 0.0 {
                        painter.rect_filled(track, CornerRadius::same(2), rgba(WHITE, 0.06));
                        let content_h = self.log_rows.len() as f32 * row_h;
                        let thumb_h = (track.height() * (inner.height() / content_h)).max(18.0);
                        let thumb_y = track.top()
                            + (self.log_scroll / max_scroll) * ((track.height() - thumb_h).max(0.0));
                        painter.rect_filled(
                            Rect::from_min_size(
                                Pos2::new(track.left(), thumb_y),
                                Vec2::new(track.width(), thumb_h),
                            ),
                            CornerRadius::same(2),
                            rgba(WHITE, 0.24),
                        );
                    }
                }
                ui.ctx().request_repaint_after(Duration::from_secs(1));

                paint_settings_footer(
                    &painter,
                    left,
                    top,
                    view,
                    Some(if fa {
                        "به‌روزرسانی خودکار هر ثانیه · اسکرول با چرخ ماوس یا نوار کنار"
                    } else {
                        "Auto-refresh every second · scroll with the wheel or the side bar"
                    }),
                );
            }
            3 => {
                // ---- Home IP (residential proxy) -------------------------------------------
                let mut commit = false;
                let desc_align = if fa { egui::Align::RIGHT } else { egui::Align::LEFT };
                paint_text(&painter,
                    Pos2::new(if fa { right } else { left }, top + 102.0),
                    if fa { Align2::RIGHT_CENTER } else { Align2::LEFT_CENTER },
                    if fa {
                        "IP خانگی · Residential IP"
                    } else {
                        "HOME IP · Residential IP"
                    },
                    semibold(10.5),
                    rgba(TEXT_LABEL, 1.0),
                );
                // Type pills: SOCKS5 | HTTP
                for (i, (label, value)) in [("SOCKS5", "socks5"), ("HTTP", "http")].iter().enumerate() {
                    let rect = Rect::from_min_size(
                        Pos2::new(left + i as f32 * 62.0, top + 116.0),
                        Vec2::new(56.0, 28.0),
                    );
                    let resp = ui.interact(
                        rect,
                        egui::Id::unique(format!("tc-home-kind-{value}")),
                        Sense::click(),
                    );
                    let selected = self.home_kind_input.eq_ignore_ascii_case(value);
                    let hover = resp.hovered() && !selected;
                    if resp.clicked() && !selected {
                        self.home_kind_input = (*value).to_string();
                        commit = true;
                    }
                    let fill = if selected {
                        [30.0 / 255.0, 74.0 / 255.0, 64.0 / 255.0]
                    } else {
                        mix(PANEL_F, PANEL_HOVER_F, if hover { 1.0 } else { 0.0 })
                    };
                    let border = if selected {
                        [0.24, 0.72, 0.58]
                    } else {
                        mix(PANEL_BORDER_F, PANEL_BORDER_HOVER_F, if hover { 1.0 } else { 0.0 })
                    };
                    painter.rect_filled(rect, CornerRadius::same(9), rgba(fill, 1.0));
                    painter.rect_stroke(
                        rect,
                        CornerRadius::same(9),
                        Stroke::new(1.0, rgba(border, 1.0)),
                        StrokeKind::Inside,
                    );
                    paint_text(&painter,
                        rect.center(),
                        Align2::CENTER_CENTER,
                        *label,
                        semibold(11.0),
                        rgba(
                            if selected {
                                [0.72, 0.95, 0.87]
                            } else {
                                mix(TEXT_DETAIL, TEXT_MAIN, if hover { 1.0 } else { 0.35 })
                            },
                            1.0,
                        ),
                    );
                }
                // Chain-via-Tor checkbox.
                let chain_rect = Rect::from_min_size(
                    Pos2::new(right - 118.0, top + 116.0),
                    Vec2::new(118.0, 28.0),
                );
                let chain_resp = ui.interact(
                    chain_rect,
                    egui::Id::unique("tc-home-chain"),
                    Sense::click(),
                );
                if chain_resp.clicked() {
                    self.home_chain_input = !self.home_chain_input;
                    commit = true;
                }
                let checkbox = Rect::from_center_size(
                    Pos2::new(chain_rect.left() + 8.0, chain_rect.center().y),
                    Vec2::splat(15.0),
                );
                painter.rect_filled(
                    checkbox,
                    CornerRadius::same(4),
                    if self.home_chain_input {
                        rgba([0.20, 0.80, 0.58], 1.0)
                    } else {
                        rgba(PANEL_F, 1.0)
                    },
                );
                painter.rect_stroke(
                    checkbox,
                    CornerRadius::same(4),
                    Stroke::new(
                        1.0,
                        rgba(
                            if self.home_chain_input {
                                [0.24, 0.72, 0.58]
                            } else {
                                PANEL_BORDER_F
                            },
                            1.0,
                        ),
                    ),
                    StrokeKind::Inside,
                );
                if self.home_chain_input {
                    painter.line_segment(
                        [checkbox.center() + Vec2::new(-3.5, 0.0), checkbox.center() + Vec2::new(-1.0, 3.0)],
                        Stroke::new(1.7, rgba(WHITE, 0.95)),
                    );
                    painter.line_segment(
                        [checkbox.center() + Vec2::new(-1.0, 3.0), checkbox.center() + Vec2::new(4.0, -3.2)],
                        Stroke::new(1.7, rgba(WHITE, 0.95)),
                    );
                }
                paint_text(&painter,
                    Pos2::new(checkbox.right() + 8.0, chain_rect.center().y),
                    Align2::LEFT_CENTER,
                    if fa { "زنجیره از Tor" } else { "chain via Tor" },
                    font(11.0),
                    rgba(TEXT_DETAIL, 1.0),
                );

                // Address / username / password.
                let server_rect = Rect::from_min_size(Pos2::new(left, top + 160.0), Vec2::new(width, 28.0));
                let half = width / 2.0;
                let user_rect = Rect::from_min_size(Pos2::new(left, top + 196.0), Vec2::new(half - 4.0, 28.0));
                let pass_rect =
                    Rect::from_min_size(Pos2::new(left + half + 4.0, top + 196.0), Vec2::new(half - 4.0, 28.0));
                let server_edit = ui.put(
                    server_rect,
                    egui::TextEdit::singleline(&mut self.home_server_input)
                        .hint_text(if fa {
                            "host:port یا socks5://user:pass@host:port"
                        } else {
                            "host:port or socks5://user:pass@host:port"
                        })
                        .text_color(rgba(TEXT_MAIN, 1.0))
                        .font(font(12.0)),
                );
                let user_edit = ui.put(
                    user_rect,
                    egui::TextEdit::singleline(&mut self.home_user_input)
                        .hint_text(if fa { "نام کاربری" } else { "username" })
                        .text_color(rgba(TEXT_MAIN, 1.0))
                        .font(font(12.0)),
                );
                let pass_edit = ui.put(
                    pass_rect,
                    egui::TextEdit::singleline(&mut self.home_pass_input)
                        .password(true)
                        .hint_text(if fa { "رمز" } else { "password" })
                        .text_color(rgba(TEXT_MAIN, 1.0))
                        .font(font(12.0)),
                );
                let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (server_edit.lost_focus() && enter)
                    || (user_edit.lost_focus() && enter)
                    || (pass_edit.lost_focus() && enter)
                {
                    commit = true;
                }

                // Explanation + current status.
                let info = if fa {
                    "هر فرمتی که فروشنده داده را وارد کنید: host:port، host:port:user:pass یا URL کامل (socks5:// یا http://). با «زنجیره از Tor» اتصال به پروکسی از داخل تور انجام می‌شود (اول تور وصل، بعد خروجی نهایی Residential IP)."
                } else {
                    "Enter whatever the vendor provided: host:port, host:port:user:pass or a full URL (socks5:// or http://). With \"chain via Tor\" the proxy connection itself is dialed through Tor (Tor connects first, the final exit is the Residential IP)."
                };
                let info_rect = Rect::from_min_max(
                    Pos2::new(left, top + 236.0),
                    Pos2::new(right, top + 330.0),
                );
                let galley = wrapped_galley_aligned(
                    ui,
                    info,
                    font(11.0),
                    rgba(TEXT_HINT, 1.0),
                    info_rect.width(),
                    5,
                    desc_align,
                );
                let info_x = galley_x(info_rect, &galley, desc_align);
                painter.galley(Pos2::new(info_x, info_rect.top()), galley, rgba(TEXT_HINT, 1.0));
                let status = if view.home_ip_configured {
                    if fa { "پیکربندی شده" } else { "Configured" }
                } else if fa {
                    "پیکربندی نشده"
                } else {
                    "Not configured"
                };
                paint_text(&painter,
                    Pos2::new(if fa { right } else { left }, top + 344.0),
                    if fa { Align2::RIGHT_CENTER } else { Align2::LEFT_CENTER },
                    status,
                    semibold(11.0),
                    rgba(
                        if view.home_ip_configured { [0.36, 0.80, 0.62] } else { TEXT_HINT },
                        1.0,
                    ),
                );

                // Horizontal separator between the Home IP and Share sections.
                let sep_y = top + 355.0;
                painter.line_segment(
                    [Pos2::new(left, sep_y), Pos2::new(right, sep_y)],
                    Stroke::new(1.0, rgba(WHITE, 0.08)),
                );

                // ---- Sharing: proxy for other devices on the network ----------------------
                paint_text(&painter,
                    Pos2::new(if fa { right } else { left }, top + 366.0),
                    if fa { Align2::RIGHT_CENTER } else { Align2::LEFT_CENTER },
                    if fa {
                        "اشتراک ترافیک · شبکهٔ محلی"
                    } else {
                        "SHARE TRAFFIC · local network"
                    },
                    semibold(10.5),
                    rgba(TEXT_LABEL, 1.0),
                );
                let parse_port = |s: &str| s.trim().parse::<u16>().ok().filter(|p| *p > 0);
                // Live values: the instruction text follows the port field as it is typed.
                let live_port = parse_port(&self.share_port_input).unwrap_or(view.share_port);
                let lan_ip = view.share_lan_ip.clone().unwrap_or_else(|| "…".to_string());
                let send_share = |app: &Self, enabled: bool, port: u16| {
                    let _ = app.cmd_tx.send(Command::SetShareConfig {
                        enabled,
                        port,
                        user: app.share_user_input.clone(),
                        pass: app.share_pass_input.clone(),
                    });
                };
                // Share ON/OFF switch row (label on the left, switch on the right).
                let share_switch_rect =
                    Rect::from_center_size(Pos2::new(right - 25.0, top + 390.0), Vec2::new(50.0, 28.0));
                let share_switch_hit = share_switch_rect.expand2(Vec2::new(8.0, 5.0));
                let share_switch_resp = ui.interact(
                    share_switch_hit,
                    egui::Id::unique("tc-share-switch"),
                    Sense::click(),
                );
                if share_switch_resp.clicked() {
                    send_share(self, !view.share_enabled, live_port);
                }
                if share_switch_resp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                paint_switch_rect(
                    &painter,
                    share_switch_rect,
                    if view.share_enabled { 1.0 } else { 0.0 },
                    0.0,
                );
                paint_text(&painter,
                    Pos2::new(left, top + 390.0),
                    Align2::LEFT_CENTER,
                    if view.share_enabled {
                        if fa { "روشن" } else { "ON" }
                    } else if fa {
                        "خاموش"
                    } else {
                        "OFF"
                    },
                    semibold(11.0),
                    rgba(
                        if view.share_enabled { [0.72, 0.95, 0.87] } else { TEXT_DETAIL },
                        1.0,
                    ),
                );

                // Port field + the machine's current IP (read-only) next to it.
                let port_rect =
                    Rect::from_min_size(Pos2::new(left, top + 414.0), Vec2::new(80.0, 28.0));
                let port_edit = ui.put(
                    port_rect,
                    egui::TextEdit::singleline(&mut self.share_port_input)
                        .hint_text(if fa { "پورت" } else { "port" })
                        .horizontal_align(egui::Align::Center)
                        .text_color(rgba(TEXT_MAIN, 1.0))
                        .font(font(12.0)),
                );
                paint_text(&painter,
                    Pos2::new(port_rect.right() + 10.0, port_rect.center().y),
                    Align2::LEFT_CENTER,
                    format!(
                        "{} {}",
                        if fa { "آی پی سیستم:" } else { "system IP:" },
                        lan_ip
                    ),
                    semibold(11.5),
                    rgba(TEXT_MAIN, 0.92),
                );

                // Username and password: two lines, centered.
                let field_w = 210.0;
                let user_rect = Rect::from_min_size(
                    Pos2::new(left + (width - field_w) / 2.0, top + 446.0),
                    Vec2::new(field_w, 26.0),
                );
                let pass_rect = Rect::from_min_size(
                    Pos2::new(left + (width - field_w) / 2.0, top + 474.0),
                    Vec2::new(field_w, 26.0),
                );
                let user_edit = ui.put(
                    user_rect,
                    egui::TextEdit::singleline(&mut self.share_user_input)
                        .hint_text(if fa { "نام کاربری (اختیاری)" } else { "username (optional)" })
                        .horizontal_align(egui::Align::Center)
                        .text_color(rgba(TEXT_MAIN, 1.0))
                        .font(font(12.0)),
                );
                let pass_edit = ui.put(
                    pass_rect,
                    egui::TextEdit::singleline(&mut self.share_pass_input)
                        .password(true)
                        .hint_text(if fa { "رمز (اختیاری)" } else { "password (optional)" })
                        .horizontal_align(egui::Align::Center)
                        .text_color(rgba(TEXT_MAIN, 1.0))
                        .font(font(12.0)),
                );
                let enter2 = ui.input(|i| i.key_pressed(egui::Key::Enter));
                if enter2 && (port_edit.lost_focus() || user_edit.lost_focus() || pass_edit.lost_focus())
                {
                    send_share(self, view.share_enabled, live_port);
                }

                // Instructions with the live IP and port.
                let instructions = if fa {
                    format!(
                        "برای اشتراک ترافیک بر روی دیگر دستگاههای شبکه، در تنظیمات شبکهٔ دستگاه، قسمت پراکسی، آی پی {lan_ip} و پورت {live_port} را در بخش Advanced (تنظیمات پیشرفته/دستی) به‌صورت دستی وارد کنید. اگر نام کاربری و رمز هر دو خالی باشند، اتصال بدون رمز ممکن است؛ اگر هر دو پر شوند، فقط با همان نام کاربری و رمز می‌توان از ترافیک استفاده کرد."
                    )
                } else {
                    format!(
                        "To share the traffic with other devices, open their network settings → proxy → Advanced (manual) and enter IP {lan_ip} and port {live_port}. With an empty username and password the proxy needs no credentials; when both are filled, only clients with that username and password can use the traffic."
                    )
                };
                let instr_rect = Rect::from_min_max(
                    Pos2::new(left, top + 502.0),
                    Pos2::new(right, top + 546.0),
                );
                let galley = wrapped_galley_aligned(
                    ui,
                    &instructions,
                    font(8.8),
                    rgba(TEXT_HINT, 1.0),
                    instr_rect.width(),
                    4,
                    desc_align,
                );
                let gx = galley_x(instr_rect, &galley, desc_align);
                painter.galley(Pos2::new(gx, instr_rect.top()), galley, rgba(TEXT_HINT, 1.0));
                if commit {
                    let _ = self.cmd_tx.send(Command::SetHomeIpConfig {
                        kind: self.home_kind_input.clone(),
                        server: self.home_server_input.clone(),
                        user: self.home_user_input.clone(),
                        pass: self.home_pass_input.clone(),
                        chain_tor: self.home_chain_input,
                    });
                }
                paint_settings_footer(&painter, left, top, view, None);
            }
            2 => {
                // ---- Default policy ---------------------------------------------------------
                paint_text(&painter,
                    Pos2::new(left, top + 102.0),
                    Align2::LEFT_CENTER,
                    if fa {
                        "سیاست پیش‌فرض · ترافیک بدون قانون دیگر"
                    } else {
                        "DEFAULT POLICY · traffic matching no other rule"
                    },
                    semibold(10.5),
                    rgba(TEXT_LABEL, 1.0),
                );
                let options = if fa {
                    [
                        (
                            true,
                            "تونل (خروجی)",
                            "ترافیک بدون قانون از تور یا سایفون خارج می‌شود",
                            "tc-default-tunnel",
                        ),
                        (
                            false,
                            "مستقیم",
                            "ترافیک بدون قانون تونل را دور می‌زند",
                            "tc-default-direct",
                        ),
                    ]
                } else {
                    [
                        (
                            true,
                            "Tunnel (Egress)",
                            "Unmatched traffic exits through Tor or Psiphon",
                            "tc-default-tunnel",
                        ),
                        (
                            false,
                            "Direct",
                            "Unmatched traffic bypasses the tunnel",
                            "tc-default-direct",
                        ),
                    ]
                };
                for (i, (value, title, subtitle, id)) in options.iter().enumerate() {
                    let rect = Rect::from_min_size(
                        Pos2::new(left, top + 116.0 + i as f32 * 40.0),
                        Vec2::new(width, 34.0),
                    );
                    let resp = ui.interact(rect, egui::Id::unique(*id), Sense::click());
                    let selected = view.default_tunnel == *value;
                    let hover = resp.hovered() && !selected;
                    if resp.clicked() && !selected {
                        let _ = self.cmd_tx.send(Command::SetDefaultTunnel(*value));
                    }
                    let fill = if selected {
                        [30.0 / 255.0, 74.0 / 255.0, 64.0 / 255.0]
                    } else {
                        mix(PANEL_F, PANEL_HOVER_F, if hover { 1.0 } else { 0.0 })
                    };
                    painter.rect_filled(rect, CornerRadius::same(9), rgba(fill, 1.0));
                    painter.rect_stroke(
                        rect,
                        CornerRadius::same(9),
                        Stroke::new(
                            1.0,
                            rgba(
                                if selected {
                                    [0.24, 0.72, 0.58]
                                } else {
                                    PANEL_BORDER_F
                                },
                                1.0,
                            ),
                        ),
                        StrokeKind::Inside,
                    );
                    let radio = Pos2::new(rect.left() + 17.0, rect.center().y);
                    let accent = rgba([0.36, 0.88, 0.68], 1.0);
                    if selected {
                        painter.circle_stroke(radio, 6.5, Stroke::new(1.6, accent));
                        painter.circle_filled(radio, 3.2, accent);
                    } else {
                        painter.circle_stroke(
                            radio,
                            6.5,
                            Stroke::new(1.4, rgba(TEXT_HINT, 1.0)),
                        );
                    }
                    let title_col = if selected {
                        [0.72, 0.95, 0.87]
                    } else {
                        mix(TEXT_DETAIL, TEXT_MAIN, if hover { 1.0 } else { 0.45 })
                    };
                    paint_text(&painter,
                        Pos2::new(rect.left() + 34.0, rect.center().y - 6.5),
                        Align2::LEFT_CENTER,
                        *title,
                        semibold(12.5),
                        rgba(title_col, 1.0),
                    );
                    paint_text(&painter,
                        Pos2::new(rect.left() + 34.0, rect.center().y + 7.0),
                        Align2::LEFT_CENTER,
                        *subtitle,
                        font(10.5),
                        rgba(TEXT_HINT, 1.0),
                    );
                    if resp.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                }

                // ---- Engine status ---------------------------------------------------------
                paint_text(&painter,
                    Pos2::new(left, top + 211.0),
                    Align2::LEFT_CENTER,
                    if fa {
                        "وضعیت موتور میهومو"
                    } else {
                        "MIHOMO ENGINE STATUS"
                    },
                    semibold(10.5),
                    rgba(TEXT_LABEL, 1.0),
                );
                let status_rect = Rect::from_min_max(
                    Pos2::new(left, top + 225.0),
                    Pos2::new(right, top + 395.0),
                );
                painter.rect_filled(
                    status_rect,
                    CornerRadius::same(10),
                    rgba([15.0 / 255.0, 19.0 / 255.0, 25.0 / 255.0], 1.0),
                );
                painter.rect_stroke(
                    status_rect,
                    CornerRadius::same(10),
                    Stroke::new(1.0, rgba(CARD_BORDER_F, 1.0)),
                    StrokeKind::Inside,
                );
                let ok_col = [0.36, 0.80, 0.62];
                let bad_col = NOTICE_ERROR;
                let off_col = TEXT_HINT;
                let engine_text = if view.tunnel_on {
                    if view.engine_restarting {
                        if fa {
                            "راه‌اندازی مجدد پس از کرش (بسته)"
                        } else {
                            "Restarting after crash (fail-closed)"
                        }
                    } else if view.engine_running {
                        if fa { "در حال اجرا" } else { "Running" }
                    } else if fa {
                        "در حال شروع / ناقص (بسته)"
                    } else {
                        "Starting / degraded (fail-closed)"
                    }
                } else if fa {
                    "متوقف (تونل خاموش)"
                } else {
                    "Stopped (tunnel off)"
                };
                let engine_col = if view.tunnel_on && view.engine_running {
                    ok_col
                } else if view.tunnel_on {
                    bad_col
                } else {
                    off_col
                };
                let egress_text = if view.tunnel_on {
                    match view.active_egress.as_deref() {
                        Some("psiphon") => {
                            if fa {
                                format!("سایفون ({})", region_label(&view, true))
                            } else {
                                format!("Psiphon ({})", region_label(&view, false))
                            }
                        }
                        Some("tor") => {
                            if fa { "نود خروجی تور" } else { "Tor exit node" }.to_string()
                        }
                        _ => {
                            if fa { "— (در حال انتخاب)" } else { "— (selecting)" }.to_string()
                        }
                    }
                } else {
                    "—".to_string()
                };
                let tunnel_text = if view.tunnel_on {
                    if view.tunnel_pending {
                        if fa { "روشن (شروع سایفون)" } else { "ON (starting Psiphon)" }
                    } else if fa {
                        "روشن"
                    } else {
                        "ON"
                    }
                } else if view.tunnel_pending {
                    if fa { "در حال شروع…" } else { "Starting…" }
                } else if fa {
                    "خاموش"
                } else {
                    "OFF"
                };
                let ks_text = if view.kill_switch_armed {
                    if fa { "مسلح (WFP پویا)" } else { "Armed (dynamic WFP)" }
                } else if fa {
                    "غیرمسلح"
                } else {
                    "Not armed"
                };
                let adapter_text = if view.engine_running {
                    if fa { "TorControl · فعال" } else { "TorControl · active" }
                } else if fa {
                    "موجود نیست"
                } else {
                    "Not present"
                };
                let rows: [(&str, &str, [f32; 3]); 5] = if fa {
                    [
                        ("موتور", engine_text, engine_col),
                        ("خروجی فعال", &egress_text, if view.tunnel_on { TEXT_MAIN } else { off_col }),
                        ("تونل", tunnel_text, if view.tunnel_on || view.tunnel_pending { ok_col } else { off_col }),
                        ("کلید قطع", ks_text, if view.kill_switch_armed { ok_col } else { off_col }),
                        ("آداپتور TUN", adapter_text, if view.engine_running { ok_col } else { off_col }),
                    ]
                } else {
                    [
                        ("Engine", engine_text, engine_col),
                        ("Active egress", &egress_text, if view.tunnel_on { TEXT_MAIN } else { off_col }),
                        ("Tunnel", tunnel_text, if view.tunnel_on || view.tunnel_pending { ok_col } else { off_col }),
                        ("Kill switch", ks_text, if view.kill_switch_armed { ok_col } else { off_col }),
                        ("TUN adapter", adapter_text, if view.engine_running { ok_col } else { off_col }),
                    ]
                };
                for (i, (label, value, value_col)) in rows.iter().enumerate() {
                    let y = status_rect.top() + 15.0 + i as f32 * 21.0;
                    paint_text(&painter,
                        Pos2::new(status_rect.left() + 12.0, y),
                        Align2::LEFT_CENTER,
                        *label,
                        font(11.0),
                        rgba(TEXT_LABEL, 1.0),
                    );
                    paint_text(&painter,
                        Pos2::new(status_rect.left() + 92.0, y),
                        Align2::LEFT_CENTER,
                        *value,
                        semibold(11.2),
                        rgba(*value_col, 1.0),
                    );
                }
                if let Some(err) = &view.engine_error {
                    let err_rect = Rect::from_min_max(
                        Pos2::new(status_rect.left() + 10.0, status_rect.top() + 122.0),
                        Pos2::new(status_rect.right() - 10.0, status_rect.bottom() - 5.0),
                    );
                    let base = rgba(bad_col, 0.95);
                    let galley = wrapped_galley(
                        ui,
                        &if fa {
                            format!("آخرین خطای موتور: {err}")
                        } else {
                            format!("Last engine error: {err}")
                        },
                        font(10.5),
                        base,
                        err_rect.width(),
                        3,
                    );
                    let gy = err_rect.top()
                        + ((err_rect.height() - galley.size().y) * 0.5).max(0.0);
                    let gx = err_rect.center().x - galley.rect.center().x;
                    painter.galley(Pos2::new(gx, gy), galley, base);
                }

                // ---- Rule order ------------------------------------------------------------
                paint_text(&painter,
                    Pos2::new(left, top + 411.0),
                    Align2::LEFT_CENTER,
                    if fa {
                        "ترتیب قوانین (بالاترین اولویت اول)"
                    } else {
                        "RULE ORDER (highest priority first)"
                    },
                    semibold(10.5),
                    rgba(TEXT_LABEL, 1.0),
                );
                let order = if fa {
                    [
                        "۱. دامنه‌های مسدود → REJECT",
                        "۲. دامنه‌های مستقیم → DIRECT",
                        "۳. دامنه‌های داخلی (.ir و سایت‌های ایرانی) → DIRECT",
                        "۴. برنامه‌های مستثنی → DIRECT",
                        "۵. مقاصد محلی / خصوصی → DIRECT",
                        "۶. پروسه‌های داخلی سیستم → DIRECT",
                        "۷. QUIC (UDP/443) → REJECT",
                        "۸. UDP → REJECT (حالت تور تنها)",
                        "۹. برنامه‌های تونل → خروجی (تور / سایفون / IP خانگی)",
                        "۱۰. سایر ترافیک‌ها → سیاست پیش‌فرض بالا",
                    ]
                } else {
                    [
                        "1. Block domains → REJECT",
                        "2. Direct domains → DIRECT",
                        "3. Built-in domestic domains (.ir) → DIRECT",
                        "4. Excluded apps → DIRECT",
                        "5. Local / private destinations → DIRECT",
                        "6. Internal system processes → DIRECT",
                        "7. QUIC (UDP/443) → REJECT",
                        "8. UDP → REJECT (Tor-only mode)",
                        "9. Tunnel apps → Egress (Tor / Psiphon / Home IP)",
                        "10. Everything else → Default policy above",
                    ]
                };
                for (i, line) in order.iter().enumerate() {
                    paint_text(&painter,
                        Pos2::new(left + 2.0, top + 425.8 + i as f32 * 12.7),
                        Align2::LEFT_CENTER,
                        *line,
                        font(10.3),
                        rgba(TEXT_DETAIL, 0.95),
                    );
                }

                paint_settings_footer(&painter, left, top, view, None);
            }
            _ => {}
        }

        if close {
            self.settings_open = false;
            self.home_fields_loaded = false;
            ui.ctx().request_repaint();
        }
    }
}

/// Footer shared by all settings tabs: a hint line and the live engine status.
fn paint_settings_footer(
    painter: &Painter,
    left: f32,
    top: f32,
    view: &ViewState,
    hint: Option<&str>,
) {
    let fa = view.language == "fa";
    let hint_text = hint.unwrap_or(if fa {
        "تغییرات ذخیره و فوراً اعمال می‌شوند."
    } else {
        "Changes are saved and applied immediately."
    });
    paint_text(&painter,
        Pos2::new(left, top + 556.0),
        Align2::LEFT_CENTER,
        hint_text,
        font(10.8),
        rgba(TEXT_HINT, 1.0),
    );
    let (status_text, status_color) = if view.tunnel_on && view.engine_running {
        (
            if fa {
                format!(
                    "TUN میهومو فعال · خروجی {}",
                    tunnel_egress_label(view, fa)
                )
            } else {
                format!(
                    "Mihomo TUN active · egress {}",
                    tunnel_egress_label(view, fa)
                )
            },
            [0.36, 0.80, 0.62],
        )
    } else if view.tunnel_on {
        (
            if fa {
                "تونل روشن · بسته تا راه‌اندازی مجدد موتور".to_string()
            } else {
                "Tunnel ON · fail-closed while the engine restarts".to_string()
            },
            NOTICE_ERROR,
        )
    } else if view.tunnel_pending {
        (
            if fa { "در حال شروع تونل…" } else { "Starting tunnel…" }.to_string(),
            TEXT_HINT,
        )
    } else {
        (
            if fa {
                "تونل خاموش · قوانین هنگام روشن شدن اعمال می‌شوند".to_string()
            } else {
                "Tunnel off · rules take effect when it is turned on".to_string()
            },
            TEXT_HINT,
        )
    };
    paint_text(&painter,
        Pos2::new(left, top + 580.0),
        Align2::LEFT_CENTER,
        status_text,
        font(11.0),
        rgba(status_color, 0.95),
    );
}

/// Simple text button drawn by hand (no title/tooltip), returns true when clicked.
fn paint_text_button(ui: &mut egui::Ui, painter: &Painter, rect: Rect, label: &str, id: &str) -> bool {
    let resp = ui.interact(rect, egui::Id::unique(id), Sense::click());
    let hover = resp.hovered();
    let fill = if hover { PANEL_BORDER_HOVER_F } else { PANEL_F };
    painter.rect_filled(rect, CornerRadius::same(9), rgba(fill, 1.0));
    painter.rect_stroke(
        rect,
        CornerRadius::same(9),
        Stroke::new(1.0, rgba(PANEL_BORDER_F, 1.0)),
        StrokeKind::Inside,
    );
    paint_text(&painter,
        rect.center(),
        Align2::CENTER_CENTER,
        label,
        semibold(12.0),
        rgba(mix(TEXT_MAIN, WHITE, if hover { 0.3 } else { 0.0 }), 1.0),
    );
    resp.clicked()
}

/// Draws up to seven rows of a settings list with a small remove cross per row. Returns items to
/// remove.
/// Draws a scrollable settings list. Returns the entries whose remove button was clicked.
fn draw_settings_list(
    ui: &mut egui::Ui,
    painter: &Painter,
    id: &str,
    origin: Pos2,
    size: Vec2,
    items: &[String],
    empty_text: &str,
    close: &mut bool,
    scrolls: &mut std::collections::HashMap<String, f32>,
) -> Vec<String> {
    let mut remove = Vec::new();
    let rect = Rect::from_min_size(origin, size);
    painter.rect_filled(rect, CornerRadius::same(10), rgba([15.0 / 255.0, 19.0 / 255.0, 25.0 / 255.0], 1.0));
    painter.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0, rgba(CARD_BORDER_F, 1.0)),
        StrokeKind::Inside,
    );
    if items.is_empty() {
        paint_text(&painter,
            Pos2::new(origin.x + 10.0, origin.y + 13.0),
            Align2::LEFT_CENTER,
            empty_text,
            font(11.5),
            rgba(TEXT_HINT, 1.0),
        );
        return remove;
    }
    let row_h = 22.0;
    let inner = Rect::from_min_max(
        Pos2::new(rect.left(), rect.top() + 3.0),
        Pos2::new(rect.right() - 9.0, rect.bottom() - 3.0),
    );
    let visible = ((inner.height() / row_h).floor() as usize).max(1);
    let max_scroll = items.len().saturating_sub(visible) as f32 * row_h;
    let track = Rect::from_min_size(
        Pos2::new(rect.right() - 7.0, inner.top()),
        Vec2::new(3.5, inner.height()),
    );
    let scroll = scrolls.entry(id.to_string()).or_insert(0.0);
    handle_scroll(ui.ctx(), rect, track, scroll, None, max_scroll);
    let first = (*scroll / row_h).floor() as usize;
    let offset = *scroll - first as f32 * row_h;
    let clipped = painter.with_clip_rect(inner);
    for (i, item) in items.iter().skip(first).take(visible + 1).enumerate() {
        let y = inner.top() + i as f32 * row_h - offset;
        let row_center_y = y + row_h * 0.5 - 2.0;
        if row_center_y < inner.top() - row_h || row_center_y > inner.bottom() + row_h {
            continue;
        }
        paint_text(&clipped,
            Pos2::new(origin.x + 10.0, row_center_y),
            Align2::LEFT_CENTER,
            item,
            font(12.0),
            rgba(TEXT_MAIN, 0.94),
        );
        let x_center = Pos2::new(origin.x + size.x - 16.0, row_center_y);
        let hit = Rect::from_center_size(x_center, Vec2::splat(20.0));
        let resp = ui.interact(hit, egui::Id::unique(format!("{id}-{i}")), Sense::click());
        let hover = resp.hovered();
        if hover {
            painter.circle_filled(x_center, 9.0, rgba(NOTICE_ERROR, 0.16));
        }
        let x_col = mix(TEXT_HINT, NOTICE_ERROR, if hover { 1.0 } else { 0.25 });
        painter.line_segment(
            [x_center + Vec2::new(-3.5, -3.5), x_center + Vec2::new(3.5, 3.5)],
            Stroke::new(1.5, rgba(x_col, 1.0)),
        );
        painter.line_segment(
            [x_center + Vec2::new(-3.5, 3.5), x_center + Vec2::new(3.5, -3.5)],
            Stroke::new(1.5, rgba(x_col, 1.0)),
        );
        if resp.clicked() {
            remove.push(item.clone());
            *close = false;
        }
    }
    if max_scroll > 0.0 {
        painter.rect_filled(track, CornerRadius::same(2), rgba(WHITE, 0.06));
        let content_h = items.len() as f32 * row_h;
        let thumb_h = (track.height() * (inner.height() / content_h)).max(18.0);
        let thumb_y = track.top()
            + (*scroll / max_scroll) * ((track.height() - thumb_h).max(0.0));
        painter.rect_filled(
            Rect::from_min_size(
                Pos2::new(track.left(), thumb_y),
                Vec2::new(track.width(), thumb_h),
            ),
            CornerRadius::same(2),
            rgba(WHITE, 0.24),
        );
    }
    remove
}

impl eframe::App for TorControlApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::no_frame().show(ui, |ui| {
            self.draw(ui);
        });
    }

    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [BG_F[0], BG_F[1], BG_F[2], 1.0]
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        tray::remove();
        self.initiate_shutdown();
    }
}

impl Drop for TorControlApp {
    fn drop(&mut self) {
        self.initiate_shutdown();
    }
}

// ---------------------------------------------------------------------------------------------
// View-derived labels
// ---------------------------------------------------------------------------------------------

fn circle_action(view: &ViewState) -> CircleAction {
    if view.busy || matches!(view.phase, TorPhase::Stopping) {
        CircleAction::None
    } else if view.owned {
        CircleAction::Stop
    } else if view.external {
        // External Tor can be stopped after verifying the configured tor.exe path and that the
        // PID owns the listening SOCKS port (see controller::stop_tor).
        CircleAction::Stop
    } else {
        CircleAction::Start
    }
}

fn detail_text(view: &ViewState, fa: bool) -> String {
    match &view.phase {
        TorPhase::Stopped => {
            if fa { "تور در حال اجرا نیست" } else { "Tor is not running" }.to_string()
        }
        TorPhase::Connecting { progress } => {
            if progress.is_some() {
                if fa {
                    "در حال ساخت مسیر خصوصی به شبکه تور…"
                } else {
                    "Building a private route to the Tor network…"
                }
                .to_string()
            } else if view.external {
                if fa {
                    "تور از قبل روی این سیستم در حال اجراست؛ در انتظار آماده شدن آن…"
                } else {
                    "Tor is already running on this PC. Waiting for it to become ready…"
                }
                .to_string()
            } else if fa {
                "در حال اجرای تور و اتصال به شبکه تور…".to_string()
            } else {
                "Starting Tor and contacting the Tor network…".to_string()
            }
        }
        TorPhase::Reconnecting { progress } => {
            if let Some(percent) = progress {
                if *percent < 100 {
                    if fa {
                        format!("اتصال تور قطع شده و در حال برقراری مجدد است ({percent}%)…")
                    } else {
                        format!("Tor lost its connection and is re-establishing it ({percent}%)…")
                    }
                } else if fa {
                    "تور در حال اجراست؛ در انتظار بازگشت پورت SOCKS…".to_string()
                } else {
                    "Tor is running, waiting for its SOCKS port to recover…".to_string()
                }
            } else if view.external {
                if fa {
                    "تور فعلاً پاسخ نمی‌دهد؛ در انتظار اتصال مجدد…"
                } else {
                    "Tor is not answering right now. Waiting for it to recover…"
                }
                .to_string()
            } else if fa {
                "تور هنوز در حال اجراست؛ در انتظار بازیابی اتصال…".to_string()
            } else {
                "Tor is still running, waiting for the connection to recover…".to_string()
            }
        }
        TorPhase::Connected => {
            let mut line = if view.external {
                match view.external_pid {
                    Some(pid) => {
                        if fa {
                            format!("تور خارجی · PID {pid} · SOCKS 127.0.0.1:{}", view.socks_port)
                        } else {
                            format!("External Tor · PID {pid} · SOCKS 127.0.0.1:{}", view.socks_port)
                        }
                    }
                    None => {
                        if fa {
                            format!("تور خارجی · SOCKS 127.0.0.1:{}", view.socks_port)
                        } else {
                            format!("External Tor · SOCKS 127.0.0.1:{}", view.socks_port)
                        }
                    }
                }
            } else if fa {
                format!("متصل از طریق تور · SOCKS 127.0.0.1:{}", view.socks_port)
            } else {
                format!("Connected through Tor · SOCKS 127.0.0.1:{}", view.socks_port)
            };
            if view.share_clients > 0 {
                let lan = view.share_lan_ip.as_deref().unwrap_or("—");
                let addr = format!("{lan}:{}", view.share_port);
                let line_share = if fa {
                    format!("{} دستگاه اشتراکی متصل از طریق {addr}.", view.share_clients)
                } else if view.share_clients == 1 {
                    format!("1 shared device connected via {addr}.")
                } else {
                    format!("{} shared devices connected via {addr}.", view.share_clients)
                };
                line.push('\n');
                line.push_str(&line_share);
            }
            line
        }
        TorPhase::Stopping => {
            if fa {
                "در حال درخواست خاموشی تمیز تور…"
            } else {
                "Asking Tor to shut down cleanly…"
            }
            .to_string()
        }
        TorPhase::Error(message) => message.clone(),
    }
}

fn hint_text(view: &ViewState, fa: bool) -> &'static str {
    if view.busy || matches!(view.phase, TorPhase::Stopping) {
        if view.tunnel_pending {
            return if fa {
                "در حال اجرای سایفون روی تور · لطفاً صبر کنید"
            } else {
                "Starting Psiphon over Tor · please wait"
            };
        }
        if matches!(view.phase, TorPhase::Stopping) {
            return if fa {
                "در حال توقف تمیز تور · لطفاً صبر کنید"
            } else {
                "Stopping Tor cleanly · please wait"
            };
        }
        return if fa { "لطفاً صبر کنید…" } else { "Please wait…" };
    }
    if view.psiphon_switching {
        return if fa {
            "در حال اجرای سایفون روی تور · لطفاً صبر کنید"
        } else {
            "Starting Psiphon over Tor · please wait"
        };
    }
    match &view.phase {
        TorPhase::Stopped => {
            if fa {
                "موتور تونل مثل قلب تپنده ترافیک عبوری از تور را به سیستم شما منتقل می‌کند."
            } else {
                "Like a beating heart, the tunnel engine delivers Tor traffic to your system."
            }
        }
        TorPhase::Connecting { .. } if view.external => {
            if fa {
                "برای توقف تور خارجی روی دایره کلیک کنید"
            } else {
                "Click the circle to stop external Tor"
            }
        }
        TorPhase::Connecting { .. } if view.owned => {
            if fa { "برای توقف روی دایره کلیک کنید" } else { "Click the circle to stop" }
        }
        TorPhase::Connecting { .. } => {
            if fa { "تحت مدیریت این برنامه نیست" } else { "Not managed by this app" }
        }
        TorPhase::Reconnecting { .. } if view.external => {
            if fa {
                "برای توقف تور خارجی روی دایره کلیک کنید"
            } else {
                "Click the circle to stop external Tor"
            }
        }
        TorPhase::Reconnecting { .. } if view.owned => {
            if fa {
                "برای توقف تور روی دایره کلیک کنید"
            } else {
                "Click the circle to stop Tor"
            }
        }
        TorPhase::Reconnecting { .. } => {
            if fa { "تحت مدیریت این برنامه نیست" } else { "Not managed by this app" }
        }
        TorPhase::Connected if view.owned => {
            if fa {
                "برای توقف تور روی دایره کلیک کنید"
            } else {
                "Click the circle to stop Tor"
            }
        }
        TorPhase::Connected => {
            if fa {
                "برای توقف تور خارجی روی دایره کلیک کنید"
            } else {
                "Click the circle to stop external Tor"
            }
        }
        TorPhase::Stopping => {
            if fa {
                "در حال توقف تمیز تور · لطفاً صبر کنید"
            } else {
                "Stopping Tor cleanly · please wait"
            }
        }
        TorPhase::Error(_) if view.owned => {
            if fa {
                "برای توقف تور روی دایره کلیک کنید"
            } else {
                "Click the circle to stop Tor"
            }
        }
        TorPhase::Error(_) => {
            if fa {
                "برای تلاش مجدد روی دایره کلیک کنید"
            } else {
                "Click the circle to try again"
            }
        }
    }
}

fn region_label(view: &ViewState, fa: bool) -> String {
    if view.psiphon_region.is_empty() {
        return if fa { "خودکار" } else { "Auto" }.to_string();
    }
    if fa {
        if let Some(name) = i18n::country_name(&view.psiphon_region, true) {
            return name.to_string();
        }
    }
    view.psiphon_region.clone()
}

fn tunnel_egress_label(view: &ViewState, fa: bool) -> String {
    match view.active_egress.as_deref() {
        Some("psiphon") => {
            if fa {
                format!("سایفون ({})", region_label(view, true))
            } else {
                format!("Psiphon ({})", region_label(view, false))
            }
        }
        Some("tor") => {
            if fa { "خروجی تور" } else { "Tor exit" }.to_string()
        }
        _ => {
            if fa { "در حال شروع…" } else { "starting…" }.to_string()
        }
    }
}

fn proxy_subtitle(view: &ViewState, can_toggle: bool, fa: bool) -> String {
    if view.tunnel_on {
        if view.tunnel_pending {
            if fa {
                "روشن · در حال اجرای سایفون روی تور…"
            } else {
                "On · starting Psiphon over Tor…"
            }
            .to_string()
        } else if view.engine_restarting {
            if fa {
                "روشن · راه‌اندازی مجدد موتور (بسته)"
            } else {
                "On · engine restarting (fail-closed)"
            }
            .to_string()
        } else if !view.engine_running {
            if fa {
                "روشن · شروع موتور (بسته)"
            } else {
                "On · engine starting (fail-closed)"
            }
            .to_string()
        } else if fa {
            format!(
                "روشن · TUN میهومو · {}",
                tunnel_egress_label(view, fa)
            )
        } else {
            format!("On · Mihomo TUN · {}", tunnel_egress_label(view, fa))
        }
    } else if view.tunnel_pending {
        if fa {
            "در حال شروع تونل میهومو…"
        } else {
            "Starting Mihomo tunnel…"
        }
        .to_string()
    } else if can_toggle {
        if fa {
            "خاموش · اتصال مستقیم"
        } else {
            "Off · direct connection"
        }
        .to_string()
    } else if matches!(view.phase, TorPhase::Connected) {
        if fa { "خاموش" } else { "Off" }.to_string()
    } else if fa {
        "خاموش · ابتدا تور را وصل کنید".to_string()
    } else {
        "Off · connect Tor first".to_string()
    }
}

fn psiphon_subtitle(view: &ViewState, fa: bool) -> String {
    let region = region_label(view, fa);
    if view.psiphon_switching {
        if fa {
            format!("روشن · شروع ({region})…")
        } else {
            format!("On · starting ({region})…")
        }
    } else if view.psiphon_enabled {
        if view.tunnel_on {
            if fa {
                format!("روشن · روی تور ({region})")
            } else {
                format!("On · Psiphon ({region}) over Tor")
            }
        } else if fa {
            "روشن · همراه تونل".to_string()
        } else {
            "On · used when tunnel is on".to_string()
        }
    } else if view.tunnel_on || fa {
        if fa {
            "خاموش · خروجی تور".to_string()
        } else {
            "Off · Tor exit node".to_string()
        }
    } else {
        "Off · Tor exit when tunnel on".to_string()
    }
}

// ---------------------------------------------------------------------------------------------
// Painting primitives
// ---------------------------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn paint_panel(
    painter: &Painter,
    panel: Rect,
    hover: f32,
    title: &str,
    subtitle: &str,
    dim: f32,
) {
    let fill = mix(PANEL_F, PANEL_HOVER_F, hover);
    let border = mix(PANEL_BORDER_F, PANEL_BORDER_HOVER_F, hover);
    painter.rect_filled(panel, CornerRadius::same(16), rgba(fill, 1.0));
    painter.rect_stroke(
        panel,
        CornerRadius::same(16),
        Stroke::new(1.0, rgba(border, 1.0)),
        StrokeKind::Inside,
    );
    let text_x = panel.left() + 18.0;
    let title_color = mix(TEXT_MAIN, TEXT_HINT, 0.62 * dim);
    paint_text(&painter,
        Pos2::new(text_x, panel.center().y - 10.5),
        Align2::LEFT_CENTER,
        title,
        semibold(14.5),
        rgba(title_color, 1.0),
    );
    let subtitle_color = mix(TEXT_DETAIL, TEXT_HINT, 0.50 * dim);
    paint_text(&painter,
        Pos2::new(text_x, panel.center().y + 10.0),
        Align2::LEFT_CENTER,
        subtitle,
        font(11.3),
        rgba(subtitle_color, 1.0),
    );
}

/// Compact half-width panel used by the Home IP and Share toggles on the main page.
/// The title is always clipped before the compact switch; the subtitle is either placed
/// under the title (clipped before the switch) or on a tiny third line spanning the panel.
#[allow(clippy::too_many_arguments)]
fn paint_half_panel(
    painter: &Painter,
    panel: Rect,
    hover: f32,
    title: &str,
    subtitle: &str,
    dim: f32,
    subtitle_below_switch: bool,
) {
    let fill = mix(PANEL_F, PANEL_HOVER_F, hover);
    let border = mix(PANEL_BORDER_F, PANEL_BORDER_HOVER_F, hover);
    painter.rect_filled(panel, CornerRadius::same(16), rgba(fill, 1.0));
    painter.rect_stroke(
        panel,
        CornerRadius::same(16),
        Stroke::new(1.0, rgba(border, 1.0)),
        StrokeKind::Inside,
    );
    let switch_left = compact_switch_rect(panel).left();
    let text_x = panel.left() + 14.0;
    let title_color = mix(TEXT_MAIN, TEXT_HINT, 0.62 * dim);
    let subtitle_color = mix(TEXT_DETAIL, TEXT_HINT, 0.50 * dim);
    let title_clip = Rect::from_min_max(panel.min, Pos2::new(switch_left - 4.0, panel.bottom()));
    let clipped_title = painter.with_clip_rect(title_clip);
    paint_text(&clipped_title,
        Pos2::new(text_x, panel.center().y - 9.5),
        Align2::LEFT_CENTER,
        title,
        semibold(13.0),
        rgba(title_color, 1.0),
    );
    if subtitle_below_switch {
        let clip = Rect::from_min_max(panel.min, Pos2::new(panel.right() - 8.0, panel.bottom()));
        let clipped = painter.with_clip_rect(clip);
        paint_text(&clipped,
            Pos2::new(text_x, panel.center().y + 16.0),
            Align2::LEFT_CENTER,
            subtitle,
            font(7.8),
            rgba(subtitle_color, 1.0),
        );
    } else {
        let clip = Rect::from_min_max(panel.min, Pos2::new(switch_left - 4.0, panel.bottom()));
        let clipped = painter.with_clip_rect(clip);
        paint_text(&clipped,
            Pos2::new(text_x, panel.center().y + 10.0),
            Align2::LEFT_CENTER,
            subtitle,
            font(9.2),
            rgba(subtitle_color, 1.0),
        );
    }
}

/// Position of the compact switch inside a half panel (right edge 12 px from the panel edge).
fn compact_switch_rect(panel: Rect) -> Rect {
    Rect::from_center_size(
        Pos2::new(panel.right() - 12.0 - 22.0, panel.center().y),
        Vec2::new(44.0, 24.0),
    )
}

// ---------------------------------------------------------------------------------------------
// Logs tab helpers
// ---------------------------------------------------------------------------------------------

/// Monospace 10px fits ~48 characters across the log box; longer lines wrap.
const LOG_ROW_CHARS: usize = 48;
/// Upper bound on rows kept in memory for the log viewer.
const LOG_MAX_ROWS: usize = 2400;

/// Last `max_lines` lines of a log file (reads at most the final 256 KiB). When
/// `since` is given, only bytes written after that offset are considered.
fn tail_text(path: &Path, since: Option<u64>, max_lines: usize) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = std::fs::File::open(path) else {
        return format!("(no file yet: {})", path.display());
    };
    const CAP: u64 = 256 * 1024;
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    // A shrunk file (Tor restarted and recreated its log) drops the old cutoff.
    let floor = match since {
        Some(offset) if offset <= len => offset,
        _ => 0,
    };
    let start = len.saturating_sub(CAP).max(floor);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return format!("(cannot read {})", path.display());
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return format!("(cannot read {})", path.display());
    }
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 && start != floor {
        // We cut into a line - drop the partial first line.
        if let Some(pos) = text.find('\n') {
            text.drain(..=pos);
        }
    }
    let lines: Vec<&str> = text.lines().collect();
    let skip = lines.len().saturating_sub(max_lines);
    lines[skip..].join("\n")
}

/// Splits log text into fixed-width rows so the viewer can scroll line by line and long
/// log lines wrap instead of being clipped horizontally.
fn wrap_log_rows(text: &str, max_chars: usize, max_rows: usize) -> Vec<String> {
    let mut rows = Vec::new();
    for line in text.lines() {
        if rows.len() >= max_rows {
            break;
        }
        if line.is_empty() {
            rows.push(String::new());
            continue;
        }
        let mut rest = line;
        while !rest.is_empty() && rows.len() < max_rows {
            let mut end = rest.len();
            let mut count = 0;
            for (idx, _) in rest.char_indices() {
                if count == max_chars {
                    end = idx;
                    break;
                }
                count += 1;
            }
            rows.push(rest[..end].to_string());
            rest = &rest[end..];
        }
    }
    rows
}

/// Size of a log file in bytes (0 when it does not exist).
fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// Square icon button in the same style as the settings tabs. Returns true when clicked.
fn paint_icon_button(
    ui: &mut egui::Ui,
    painter: &Painter,
    rect: Rect,
    id: &str,
    active: bool,
    icon: fn(&Painter, Pos2, Color32),
) -> bool {
    let resp = ui.interact(rect, egui::Id::unique(id), Sense::click());
    let hover = resp.hovered();
    painter.rect_filled(
        rect,
        CornerRadius::same(9),
        rgba(
            if active {
                [30.0 / 255.0, 74.0 / 255.0, 64.0 / 255.0]
            } else {
                mix(PANEL_F, PANEL_HOVER_F, if hover { 1.0 } else { 0.0 })
            },
            1.0,
        ),
    );
    painter.rect_stroke(
        rect,
        CornerRadius::same(9),
        Stroke::new(
            1.0,
            rgba(
                if active {
                    [0.24, 0.72, 0.58]
                } else {
                    mix(PANEL_BORDER_F, PANEL_BORDER_HOVER_F, if hover { 1.0 } else { 0.0 })
                },
                1.0,
            ),
        ),
        StrokeKind::Inside,
    );
    let color = rgba(
        if active {
            [0.72, 0.95, 0.87]
        } else {
            mix(TEXT_DETAIL, TEXT_MAIN, if hover { 1.0 } else { 0.35 })
        },
        1.0,
    );
    icon(painter, rect.center(), color);
    if hover {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

/// Two overlapping sheets - the usual "copy" glyph.
fn paint_copy_icon(painter: &Painter, center: Pos2, color: Color32) {
    let back = Rect::from_min_size(center + Vec2::new(-5.0, -6.0), Vec2::new(8.0, 9.5));
    let front = Rect::from_min_size(center + Vec2::new(-1.0, -1.5), Vec2::new(8.0, 9.5));
    painter.rect_stroke(
        back,
        CornerRadius::same(2),
        Stroke::new(1.2, color),
        StrokeKind::Inside,
    );
    painter.rect_stroke(
        front,
        CornerRadius::same(2),
        Stroke::new(1.2, color),
        StrokeKind::Inside,
    );
}

/// Trash can - "clear" glyph.
fn paint_clear_icon(painter: &Painter, center: Pos2, color: Color32) {
    let lid_y = center.y - 4.5;
    let half_w = 4.6;
    painter.line_segment(
        [Pos2::new(center.x - 2.0, lid_y - 2.4), Pos2::new(center.x + 2.0, lid_y - 2.4)],
        Stroke::new(1.2, color),
    );
    painter.line_segment(
        [Pos2::new(center.x - half_w - 1.0, lid_y), Pos2::new(center.x + half_w + 1.0, lid_y)],
        Stroke::new(1.2, color),
    );
    let body = Rect::from_min_max(
        Pos2::new(center.x - half_w, lid_y + 1.6),
        Pos2::new(center.x + half_w, lid_y + 10.4),
    );
    painter.rect_stroke(
        body,
        CornerRadius::same(2),
        Stroke::new(1.2, color),
        StrokeKind::Inside,
    );
    for dx in [-1.6, 1.6] {
        painter.line_segment(
            [
                Pos2::new(center.x + dx, lid_y + 4.2),
                Pos2::new(center.x + dx, lid_y + 7.8),
            ],
            Stroke::new(1.0, color),
        );
    }
}

/// Wheel (raw or smoothed) and scrollbar dragging for a scrollable pane. Clamps `scroll`
/// to `max_scroll`; when `pin` is given the view stays glued to the end until the user
/// scrolls away from it.
fn handle_scroll(
    ctx: &egui::Context,
    hover_rect: Rect,
    bar_rect: Rect,
    scroll: &mut f32,
    mut pin: Option<&mut bool>,
    max_scroll: f32,
) {
    let pointer = ctx.pointer_hover_pos();
    if pointer.map_or(false, |p| hover_rect.contains(p)) {
        // Read the raw wheel events directly: the smoothed delta can be zero on the
        // frame that follows an event when no scroll animation is running.
        let wheel = ctx.input(|i| {
            let raw: f32 = i
                .raw
                .events
                .iter()
                .map(|e| match e {
                    egui::Event::MouseWheel { delta, .. } => delta.y,
                    _ => 0.0,
                })
                .sum();
            if raw.abs() > 0.0 {
                raw
            } else {
                i.smooth_scroll_delta.y
            }
        });
        if wheel.abs() > 0.0 {
            *scroll = (*scroll - wheel).clamp(0.0, max_scroll);
            if let Some(pin) = pin.as_deref_mut() {
                *pin = *scroll >= max_scroll - 1.0;
            }
        }
    }
    // Drag the scrollbar: jump to the pointer position while the button is held.
    if let Some(p) = pointer {
        if bar_rect.contains(p) && ctx.input(|i| i.pointer.primary_down()) {
            if let Some(pin) = pin.as_deref_mut() {
                *pin = false;
            }
            let frac = ((p.y - bar_rect.top()) / bar_rect.height().max(1.0)).clamp(0.0, 1.0);
            *scroll = frac * max_scroll;
        }
    }
    *scroll = match pin.as_deref_mut() {
        Some(pin) if *pin => max_scroll,
        _ => (*scroll).clamp(0.0, max_scroll),
    };
}

/// Compact duration for the IP timer: `42s`, `3m 07s`, `1h 05m`.
fn format_age(age: Duration) -> String {
    let secs = age.as_secs();
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// Shortens a process name to `max_chars`, keeping its extension:
/// `someverylongapp.exe` → `someverylon….exe`.
fn short_app_name(name: &str, max_chars: usize) -> String {
    if name.chars().count() <= max_chars {
        return name.to_string();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(pos) if pos + 1 < name.len() => (&name[..pos], &name[pos..]),
        _ => (name, ""),
    };
    let keep = max_chars.saturating_sub(ext.chars().count() + 1);
    let stem: String = stem.chars().take(keep).collect();
    format!("{stem}…{ext}")
}

/// The Usage pane's name column as plain text for the clipboard (one app per line).
fn usage_text(view: &ViewState) -> String {
    view.usage_apps
        .iter()
        .map(|(name, _, _)| name.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Bottom-right corner of the primary monitor's work area (taskbar excluded), in egui
/// points. Used to open the window at the corner with a 4 px padding.
fn work_area_corner(pixels_per_point: f32) -> Option<Pos2> {
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETWORKAREA};
    let mut rect = RECT::default();
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            &mut rect as *mut RECT as *mut core::ffi::c_void,
            0,
        )
    };
    if ok == 0 {
        return None;
    }
    let ppp = pixels_per_point.max(0.1);
    Some(Pos2::new(
        rect.right as f32 / ppp,
        rect.bottom as f32 / ppp,
    ))
}

/// Sections of the help modal: (yellow header, body text).
fn help_blocks(fa: bool, share_port: u16) -> Vec<(&'static str, String)> {
    if fa {
        vec![
            (
                "موتور تانل:",
                "این موتور هستهٔ توزیع ترافیک و اجرای قوانین داخلی و خارجی را برعهده دارد: آداپتور TUN می‌سازد و کل ترافیک سیستم را بر اساس قوانین شما به تور، سایفون، IP خانگی یا مستقیم هدایت می‌کند. کلید قطع بسته (fail-closed) در همین لایه مسلح می‌شود تا اگر موتور متوقف شود هیچ اتصال مستقیمی برقرار نشود."
                    .to_string(),
            ),
            (
                "سایفون (فقط در صورت نیاز):",
                "فقط وقتی لازم است از سایفون استفاده کن: بعد از روشن کردن تور می‌توانی ترافیک را از سایفون عبور دهی تا آی پی سابت داشته باشی، اما به دلیل سربارهای اضافه، حجم مصرفی و تأخیر بیشتر می‌شود."
                    .to_string(),
            ),
            (
                "مسدودسازی QUIC (UDP/443):",
                "ترافیک UDP/443 (QUIC) در هر دو حالت تور تنها و سایفون مسدود (REJECT) می‌شود تا مرورگرها و برنامه‌ها مجبور شوند از TCP/HTTPS استفاده کنند و ترافیک از تونل عبور کند؛ سایر ترافیک‌های UDP هم در حالت تور تنها مسدود می‌شوند."
                    .to_string(),
            ),
            (
                "آی پی خانگی:",
                "در صورت داشتن آی پی خانگی خارجی و یا خرید آن می‌توانی مشخصاتش را در قسمت تنظیمات وارد کنی تا سایت‌ها شما را با آی پی خانگی ببینند."
                    .to_string(),
            ),
            (
                "اشتراک:",
                format!(
                    "هر دستگاهی در شبکه که پراکسی‌اش را روی آی‌پی این سیستم و پورت {} تنظیم کند می‌تواند از ترافیک برنامه استفاده کند (پروکسی HTTP؛ اگر نام کاربری و رمز در تب «خانگی» وارد شده باشد، احراز هویت لازم است). تعداد دستگاه‌های متصل زیر وضعیت تور نمایش داده می‌شود.",
                    share_port
                ),
            ),
            (
                "تبلیغات و ردیاب‌ها:",
                "فهرست پیش‌فرض دامنه‌های مسدود شامل دامنه‌های تبلیغاتی و ردیابی است. برای پوشش بهتر، افزونهٔ uBlock Origin را در مرورگر نصب و فعال کن؛ دامنه‌های دلخواه را هم می‌توانی در تنظیمات ← دامنه‌ها اضافه کنی."
                    .to_string(),
            ),
            (
                "پخش آنلاین و دانلود سنگین:",
                "از عبور دادن پخش آنلاین (استریم) و دانلودهای حجیم از تونل خودداری کن؛ این ترافیک‌ها مصرف حجم را به‌شدت بالا می‌برند و سرعت تونل را کم می‌کنند. در صورت نیاز، دامنه یا برنامهٔ مربوطه را مستقیم کن."
                    .to_string(),
            ),
            (
                "پایداری خروجی:",
                "از تغییر مکرر خروجی، منطقهٔ سایفون یا راه‌اندازی مجدد تونل بپرهیز؛ هر بار خروجی عوض می‌شود و سایت‌ها ممکن است اتصال را قطع کنند یا درخواست ورود مجدد دهند. اگر به آی پی ثابت نیاز داری، از IP خانگی یا سایفون با یک منطقهٔ ثابت استفاده کن."
                    .to_string(),
            ),
            (
                "کاهش اتصال‌های هم‌زمان:",
                "تعداد اتصال‌های هم‌زمان را کم نگه دار: تب‌های اضافی مرورگر، دانلودگرها و برنامه‌های همگام‌سازی پس‌زمینه را ببند تا بار تونل و مصرف حجم کاهش یابد."
                    .to_string(),
            ),
            (
                "توجه:",
                "به دلیل سربار تونل‌های تو در تو حجم مصرفی این برنامه کمی بالاست. بهتر است در قسمت تنظیمات در سربرگ گزارش‌ها بخش مصرف، برنامه‌هایی که مصرف بالایی دارند را شناسایی کرده و اگر نیاز به عبور ترافیک از تانل ندارند آن‌ها را بسته یا با کلیک راست مسیر آن‌ها را مستقیم کرد تا از تانل عبور داده نشوند. (برنامه‌های اتصال مستقیم با رنگ زرد مشخص شده است.)"
                    .to_string(),
            ),
        ]
    } else {
        vec![
            (
                "Tunnel engine:",
                "This engine distributes traffic and enforces the local and remote rules: it creates the TUN adapter and routes all system traffic to Tor, Psiphon, Home IP or directly, according to your rules. The fail-closed kill switch is armed in this layer, so no direct connection can slip through if the engine stops."
                    .to_string(),
            ),
            (
                "Psiphon (only when needed):",
                "Use Psiphon only when you need it: after Tor is connected you can route traffic through Psiphon for a stable IP, but volume usage and latency are higher because of the extra overhead."
                    .to_string(),
            ),
            (
                "QUIC (UDP/443) blocking:",
                "UDP/443 (QUIC) traffic is rejected in both Tor-only and Psiphon modes so browsers and apps fall back to TCP/HTTPS and their traffic passes through the tunnel; other UDP traffic is also rejected in Tor-only mode."
                    .to_string(),
            ),
            (
                "Home IP:",
                "If you own a Residential IP (or buy one), enter its details in Settings so websites see you with the home IP."
                    .to_string(),
            ),
            (
                "Sharing:",
                format!(
                    "Any device on the network that sets its proxy to this system's IP and port {} can use the app's traffic (HTTP proxy; if a username and password are set in the Home IP tab, authentication is required). The number of connected devices is shown under the Tor status.",
                    share_port
                ),
            ),
            (
                "Ads and trackers:",
                "The default blocked-domain list includes advertising and tracking domains. For better coverage, install and enable the uBlock Origin extension in your browser; you can also add custom domains in Settings → Domains."
                    .to_string(),
            ),
            (
                "Streaming and large downloads:",
                "Avoid sending online streaming and large downloads through the tunnel; they consume a lot of volume and slow the tunnel down. Route the related domain or app directly if needed."
                    .to_string(),
            ),
            (
                "Egress stability:",
                "Avoid frequently changing the egress, the Psiphon region or restarting the tunnel; every change replaces the exit IP and sites may drop the session or ask you to sign in again. When you need a stable IP, use Home IP or Psiphon on a fixed region."
                    .to_string(),
            ),
            (
                "Reduce parallel connections:",
                "Keep the number of parallel connections low: close extra browser tabs, download managers and background sync apps to reduce tunnel load and data usage."
                    .to_string(),
            ),
            (
                "Note:",
                "Because of the nested-tunnel overhead, traffic consumption is somewhat high. In Settings → Logs → Usage, identify the apps with the highest consumption and close them or right-click to route them directly when they do not need the tunnel. (Apps connecting directly are tinted yellow.)"
                    .to_string(),
            ),
        ]
    }
}

fn wrapped_galley(
    ui: &egui::Ui,
    text: &str,
    font_id: FontId,
    color: Color32,
    width: f32,
    max_rows: usize,
) -> Arc<Galley> {
    wrapped_galley_aligned(ui, text, font_id, color, width, max_rows, egui::Align::Center)
}

/// Same as [`wrapped_galley`] but with an explicit paragraph alignment (left / right / center).
fn wrapped_galley_aligned(
    ui: &egui::Ui,
    text: &str,
    font_id: FontId,
    color: Color32,
    width: f32,
    max_rows: usize,
    align: egui::Align,
) -> Arc<Galley> {
    // Greedy word wrap measured with the real fonts. epaint's own wrapping is unreliable for
    // the many-section jobs produced by the bidi layout (rows came out reordered and wider
    // than the box), so the lines are broken here and handed over pre-wrapped.
    let measure = |text: &str| -> f32 {
        ui.ctx()
            .fonts_mut(|fonts| fonts.layout_no_wrap(text.to_string(), font_id.clone(), color))
            .size()
            .x
    };
    let space_w = measure(" ");
    let mut lines: Vec<String> = Vec::new();
    for logical_line in text.split('\n') {
        let mut current = String::new();
        let mut current_w = 0.0_f32;
        for word in logical_line.split(' ').filter(|w| !w.is_empty()) {
            let w = measure(word);
            let extra = if current.is_empty() { w } else { space_w + w };
            if current_w + extra > width && !current.is_empty() {
                lines.push(std::mem::take(&mut current));
                current_w = 0.0;
            }
            if !current.is_empty() {
                current.push(' ');
                current_w += space_w;
            }
            current.push_str(word);
            current_w += w;
        }
        lines.push(current);
    }
    lines.truncate(max_rows);
    let text = lines.join("\n");
    let job = bidi::layout_job(
        &text,
        font_id,
        color,
        f32::INFINITY,
        align,
        usize::MAX,
    );
    ui.ctx().fonts_mut(|fonts| fonts.layout_job(job))
}

/// X coordinate to place a galley inside `rect` for the given alignment. Galleys laid out
/// with left/right/center halign have their origin at 0 / width / width/2 respectively, so
/// the galley's own `rect` is used to compensate.
fn galley_x(rect: Rect, galley: &Galley, align: egui::Align) -> f32 {
    match align {
        egui::Align::Min => rect.left() - galley.rect.left(),
        egui::Align::Center => rect.center().x - galley.rect.center().x,
        egui::Align::Max => rect.right() - galley.rect.right(),
    }
}

/// Bidi-aware replacement for `Painter::text` (see `bidi`): same signature and anchoring, but
/// Latin/number tokens inside a Persian line are laid out as their own left-to-right sections.
fn paint_text(
    painter: &Painter,
    pos: Pos2,
    anchor: Align2,
    text: impl ToString,
    font_id: FontId,
    text_color: Color32,
) -> Rect {
    let job = bidi::layout_job(
        &text.to_string(),
        font_id,
        text_color,
        f32::INFINITY,
        egui::Align::LEFT,
        usize::MAX,
    );
    let galley = painter.layout_job(job);
    let rect = anchor.anchor_size(pos, galley.size());
    painter.galley(rect.min, galley, text_color);
    rect
}

/// Triangle fan with a linear radial gradient (center vertex → outer ring).
fn radial_fan(center: Pos2, radius: f32, inner: Color32, outer: Color32, segments: usize) -> Mesh {
    let mut mesh = Mesh::default();
    mesh.colored_vertex(center, inner);
    for i in 0..=segments {
        let angle = i as f32 / segments as f32 * TAU;
        let pos = center + Vec2::new(angle.cos(), angle.sin()) * radius;
        mesh.colored_vertex(pos, outer);
    }
    for i in 0..segments {
        mesh.add_triangle(0, 1 + i as u32, 2 + i as u32);
    }
    mesh
}

/// Open arc with round caps.
fn stroke_arc(painter: &Painter, center: Pos2, radius: f32, start: f32, sweep: f32, stroke: Stroke) {
    let steps = ((sweep.abs() / TAU * 84.0).ceil() as usize).max(2);
    let mut points = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let angle = start + sweep * (i as f32 / steps as f32);
        points.push(center + Vec2::new(angle.cos(), angle.sin()) * radius);
    }
    let color = stroke.color;
    let width = stroke.width;
    painter.add(Shape::line(points, stroke));
    if sweep.abs() > 0.03 {
        let cap = width * 0.5;
        painter.circle_filled(center + Vec2::new(start.cos(), start.sin()) * radius, cap, color);
        let end = start + sweep;
        painter.circle_filled(center + Vec2::new(end.cos(), end.sin()) * radius, cap, color);
    }
}

fn paint_power_glyph(painter: &Painter, center: Pos2, color: Color32) {
    let arc_center = Pos2::new(center.x, center.y + 2.0);
    let radius = 15.0;
    let gap = 0.68;
    stroke_arc(
        painter,
        arc_center,
        radius,
        -FRAC_PI_2 + gap,
        TAU - 2.0 * gap,
        Stroke::new(3.8, color),
    );
    painter.line_segment(
        [
            Pos2::new(center.x, center.y - 17.0),
            Pos2::new(center.x, center.y - 1.0),
        ],
        Stroke::new(3.8, color),
    );
}

fn paint_check_glyph(painter: &Painter, center: Pos2, color: Color32) {
    let a = Pos2::new(center.x - 15.0, center.y + 1.0);
    let b = Pos2::new(center.x - 4.0, center.y + 12.0);
    let c = Pos2::new(center.x + 17.0, center.y - 11.0);
    painter.line_segment([a, b], Stroke::new(4.6, color));
    painter.line_segment([b, c], Stroke::new(4.6, color));
    painter.circle_filled(a, 2.3, color);
    painter.circle_filled(b, 2.3, color);
    painter.circle_filled(c, 2.3, color);
}

fn paint_bang_glyph(painter: &Painter, center: Pos2, color: Color32) {
    let top = Pos2::new(center.x, center.y - 14.0);
    let bottom = Pos2::new(center.x, center.y + 2.0);
    painter.line_segment([top, bottom], Stroke::new(4.4, color));
    painter.circle_filled(top, 2.2, color);
    painter.circle_filled(bottom, 2.2, color);
    painter.circle_filled(Pos2::new(center.x, center.y + 12.0), 2.6, color);
}

#[allow(clippy::too_many_arguments)]
fn paint_circle(
    painter: &Painter,
    view: &ViewState,
    center: Pos2,
    color: [f32; 3],
    time: f32,
    hover: f32,
    ripple: Option<(f32, [f32; 3])>,
    ip_age: Option<Duration>,
    ip_count: u32,
) {
    let phase = &view.phase;

    let breathe = match phase {
        TorPhase::Connected => 1.0 + 0.018 * (time * 2.2).sin(),
        TorPhase::Connecting { .. } | TorPhase::Reconnecting { .. } => {
            1.0 + 0.012 * (time * 3.2).sin()
        }
        _ => 1.0,
    };
    let radius = 72.0 * breathe + 3.0 * hover;

    if let Some((age, ripple_color)) = ripple {
        for (delay, strength) in [(0.0_f32, 1.0_f32), (0.16, 0.55)] {
            let progress = ((age - delay) / 0.75).clamp(0.0, 1.0);
            if age > delay && progress < 1.0 {
                let eased = 1.0 - (1.0 - progress).powi(2);
                let ring_radius = 72.0 + 8.0 + eased * 46.0;
                let alpha = 0.42 * (1.0 - progress).powi(2) * strength;
                painter.circle_stroke(
                    center,
                    ring_radius,
                    Stroke::new(3.0 * (1.0 - progress * 0.7), rgba(ripple_color, alpha)),
                );
            }
        }
    }

    let (glow_base, glow_amp, glow_speed) = match phase {
        TorPhase::Connected => (0.20, 0.045, 2.2),
        TorPhase::Connecting { .. } | TorPhase::Reconnecting { .. } => (0.15, 0.035, 3.4),
        TorPhase::Error(_) => (0.16, 0.0, 0.0),
        TorPhase::Stopping => (0.12, 0.0, 0.0),
        TorPhase::Stopped => (0.10, 0.0, 0.0),
    };
    let glow = glow_base + glow_amp * (time * glow_speed).sin() + 0.08 * hover;
    let halo_radius = radius + 52.0;
    painter.add(Shape::mesh(radial_fan(
        center,
        halo_radius,
        rgba(color, glow),
        rgba(color, 0.0),
        72,
    )));

    let (inner_k, edge_k, inner_white) = match phase {
        TorPhase::Stopped => (0.66, 0.34, 0.04),
        TorPhase::Connecting { .. } | TorPhase::Reconnecting { .. } => (0.62, 0.26, 0.03),
        TorPhase::Connected => (0.78, 0.34, 0.08),
        TorPhase::Stopping => (0.52, 0.26, 0.02),
        TorPhase::Error(_) => (0.62, 0.28, 0.03),
    };
    let inner = mix(scale(color, inner_k), WHITE, inner_white);
    let edge = scale(color, edge_k);
    painter.add(Shape::mesh(radial_fan(
        center,
        radius,
        rgba(inner, 1.0),
        rgba(edge, 1.0),
        96,
    )));

    let track = Stroke::new(2.0, rgba(color, 0.16));
    match phase {
        TorPhase::Stopped => {
            painter.circle_stroke(
                center,
                radius,
                Stroke::new(2.6, rgba(color, 0.62 + 0.2 * hover)),
            );
            paint_power_glyph(painter, center, rgba(mix(color, WHITE, 0.62), 0.92));
        }
        TorPhase::Connected => {
            painter.circle_stroke(center, radius + 7.0, Stroke::new(1.5, rgba(color, 0.22)));
            painter.circle_stroke(
                center,
                radius,
                Stroke::new(3.4, rgba(mix(color, WHITE, 0.10), 0.96)),
            );
            paint_check_glyph(painter, center + Vec2::new(0.0, -8.0), rgba(mix(color, WHITE, 0.80), 1.0));
        }
        TorPhase::Connecting { progress } | TorPhase::Reconnecting { progress } => {
            painter.circle_stroke(center, radius, track);
            let arc_color = rgba(mix(color, WHITE, 0.12), 0.98);
            match progress {
                Some(percent) => {
                    let fraction = (*percent as f32 / 100.0).clamp(0.0, 1.0);
                    let sweep = (fraction * TAU).max(0.14);
                    stroke_arc(
                        painter,
                        center,
                        radius,
                        -FRAC_PI_2,
                        sweep,
                        Stroke::new(4.2, arc_color),
                    );
                    paint_text(&painter,
                        center,
                        Align2::CENTER_CENTER,
                        format!("{percent}%"),
                        semibold(22.0),
                        rgba(mix(color, WHITE, 0.82), 1.0),
                    );
                }
                None => {
                    let start = time * 4.6 - FRAC_PI_2;
                    stroke_arc(
                        painter,
                        center,
                        radius,
                        start,
                        1.35,
                        Stroke::new(4.2, arc_color),
                    );
                    stroke_arc(
                        painter,
                        center,
                        radius,
                        start + PI,
                        0.55,
                        Stroke::new(4.2, rgba(mix(color, WHITE, 0.12), 0.45)),
                    );
                }
            }
        }
        TorPhase::Stopping => {
            painter.circle_stroke(center, radius, track);
            let start = time * 4.6 - FRAC_PI_2;
            stroke_arc(
                painter,
                center,
                radius,
                start,
                1.2,
                Stroke::new(4.2, rgba(mix(color, WHITE, 0.25), 0.95)),
            );
            let square = Rect::from_center_size(center, Vec2::splat(16.0));
            painter.rect_filled(
                square,
                CornerRadius::same(4),
                rgba(mix(color, WHITE, 0.78), 0.95),
            );
        }
        TorPhase::Error(_) => {
            painter.circle_stroke(center, radius + 7.0, Stroke::new(1.5, rgba(color, 0.20)));
            painter.circle_stroke(
                center,
                radius,
                Stroke::new(3.0, rgba(mix(color, WHITE, 0.08), 0.95)),
            );
            paint_bang_glyph(painter, center, rgba(mix(color, WHITE, 0.82), 1.0));
        }
    }

    // Public egress IP with its country code, inside the circle (tunnel only).
    if view.tunnel_on {
        let label = match (&view.egress_ip, &view.egress_cc) {
            (Some(ip), Some(cc)) => format!("{ip} · {}", cc.to_uppercase()),
            (Some(ip), None) => ip.clone(),
            _ => String::new(),
        };
        if !label.is_empty() {
            paint_text(&painter,
                center + Vec2::new(0.0, 30.0),
                Align2::CENTER_CENTER,
                label,
                FontId::monospace(9.5),
                rgba(mix(color, WHITE, 0.55), 0.90),
            );
            // Distinct IPs seen since Tor connected (first IP = 1), then how long the
            // current one has been stable (resets whenever it changes).
            paint_text(&painter,
                center + Vec2::new(0.0, 40.0),
                Align2::CENTER_CENTER,
                format!("#{ip_count}"),
                FontId::monospace(8.5),
                rgba(mix(color, WHITE, 0.45), 0.85),
            );
            if let Some(age) = ip_age {
                paint_text(&painter,
                    center + Vec2::new(0.0, 50.0),
                    Align2::CENTER_CENTER,
                    format_age(age),
                    FontId::monospace(8.5),
                    rgba(mix(color, WHITE, 0.40), 0.80),
                );
            }
        }
    }
}

fn paint_switch(painter: &Painter, panel: Rect, switch_t: f32, dim: f32) {
    let switch_rect = Rect::from_center_size(
        Pos2::new(panel.right() - 16.0 - 26.0, panel.center().y),
        Vec2::new(50.0, 28.0),
    );
    paint_switch_rect(painter, switch_rect, switch_t, dim);
}

/// Painted toggle switch (no interaction; the caller handles clicks) sized to fit `switch_rect`.
fn paint_switch_rect(painter: &Painter, switch_rect: Rect, switch_t: f32, dim: f32) {
    let eased = switch_t * switch_t * (3.0 - 2.0 * switch_t);
    let off_track = [0.21, 0.26, 0.33];
    let on_track = [0.20, 0.80, 0.58];
    let track = mix(off_track, on_track, switch_t);
    let track_alpha = 1.0 - 0.55 * dim;
    let radius = (switch_rect.height() * 0.5).round() as u8;
    let knob_r = (switch_rect.height() * 0.5 - 4.0).max(2.0);
    let inset = knob_r + 4.0;

    painter.rect_filled(switch_rect, CornerRadius::same(radius), rgba(track, track_alpha));
    painter.rect_stroke(
        switch_rect,
        CornerRadius::same(radius),
        Stroke::new(1.0, rgba(mix(track, WHITE, 0.18), 0.55 * track_alpha)),
        StrokeKind::Inside,
    );
    let travel = (switch_rect.width() - 2.0 * inset).max(0.0);
    let knob_x = switch_rect.left() + inset + eased * travel;
    let knob_center = Pos2::new(knob_x, switch_rect.center().y);
    let knob_alpha = 1.0 - 0.45 * dim;
    painter.circle_filled(
        Pos2::new(knob_x, knob_center.y + 1.2),
        knob_r + 0.4,
        rgba(BLACK, 0.32 * track_alpha),
    );
    let knob_color = mix([0.74, 0.79, 0.87], [0.97, 0.99, 1.0], switch_t);
    painter.circle_filled(knob_center, knob_r, rgba(knob_color, knob_alpha));
}
