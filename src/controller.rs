//! Background controller: owns all mutable runtime state and talks to the UI via channels.
//!
//! Routing engine: bundled Mihomo (TUN), controlled through its localhost REST API. A dynamic-session
//! WFP kill switch (owned by this process) keeps non-Mihomo traffic fail-closed while the tunnel is
//! enabled, including when the engine crashes. Tor and Psiphon are supervised exactly as before.

use std::path::PathBuf;
use std::process::Child;
use std::sync::atomic::Ordering as AtomicOrdering;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use eframe::egui;

use crate::applog::alog;
use crate::config::{AppConfig, PSIPHON_PREFERRED_PORT};
use crate::egress;
use crate::engine::{self, Egress, Engine, EngineParams, Health, DEFAULT_TUN_NAME};
use crate::killswitch::KillSwitch;
use crate::psiphon;
use crate::settings::{self, Settings};
use crate::state::{unix_now, OwnedPsiphon, OwnedTor, PersistedState};
use crate::stats::{self, TrafficCounters};
use crate::tor;
use crate::tray::TrayState;
use crate::winproxy;

pub const POLL_INTERVAL: Duration = Duration::from_millis(250);

const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(90);
const CONTROL_GRACE: Duration = Duration::from_secs(15);
const CONTROL_LOSS_GRACE: Duration = Duration::from_secs(12);
const SOCKS_LOSS_GRACE: Duration = Duration::from_secs(10);
const RECONNECT_GRACE: Duration = Duration::from_secs(10);
const EXTERNAL_GONE_GRACE: Duration = Duration::from_secs(40);
const EXTERNAL_PROBE_TTL: Duration = Duration::from_secs(25);
const EXTERNAL_PROBE_RETRY: Duration = Duration::from_secs(6);
const HANDSHAKE_INTERVAL: Duration = Duration::from_millis(1000);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(1200);
const BOOTSTRAP_QUERY_INTERVAL: Duration = Duration::from_millis(500);
const CONTROL_TIMEOUT: Duration = Duration::from_millis(800);
const EXTERNAL_PROBE_TIMEOUT: Duration = Duration::from_secs(6);
const PSIPHON_ENABLE_TIMEOUT: Duration = Duration::from_secs(120);
const PSIPHON_RESTART_TIMEOUT: Duration = Duration::from_secs(90);
const PSIPHON_PROBE_INTERVAL: Duration = Duration::from_secs(2);
const PSIPHON_PROBE_TIMEOUT: Duration = Duration::from_secs(6);
const PSIPHON_MAX_RESTART_ATTEMPTS: u32 = 3;
const SHUTDOWN_SIGNAL_RETRY: Duration = Duration::from_secs(6);
const SHUTDOWN_EXIT_WAIT: Duration = Duration::from_secs(15);
const ENGINE_HEALTH_INTERVAL: Duration = Duration::from_millis(500);
const TRAFFIC_POLL_INTERVAL: Duration = Duration::from_millis(500);

pub enum Command {
    StartTor,
    StopTor,
    SetTunnel(bool),
    SetPsiphon(bool),
    SetPsiphonRegion(String),
    ResetTraffic,
    AddExcludedApp(String),
    RemoveExcludedApp(String),
    AddTorApp(String),
    RemoveTorApp(String),
    AddDirectDomain(String),
    RemoveDirectDomain(String),
    AddBlockDomain(String),
    RemoveBlockDomain(String),
    SetDefaultTunnel(bool),
    /// UI language: `"en"` or `"fa"`.
    SetLanguage(String),
    /// Graceful full cleanup (tunnel, kill switch, Psiphon, legacy proxy restore, owned Tor).
    Shutdown(Sender<()>),
}

/// Short human-readable label used for the application log.
fn command_label(cmd: &Command) -> String {
    match cmd {
        Command::StartTor => "start tor".to_string(),
        Command::StopTor => "stop tor".to_string(),
        Command::SetTunnel(on) => format!("set tunnel {on}"),
        Command::SetPsiphon(on) => format!("set psiphon {on}"),
        Command::SetPsiphonRegion(code) => format!("set psiphon region {code}"),
        Command::ResetTraffic => "reset traffic".to_string(),
        Command::AddExcludedApp(name) => format!("add excluded app {name}"),
        Command::RemoveExcludedApp(name) => format!("remove excluded app {name}"),
        Command::AddTorApp(name) => format!("add tor app {name}"),
        Command::RemoveTorApp(name) => format!("remove tor app {name}"),
        Command::AddDirectDomain(d) => format!("add direct domain {d}"),
        Command::RemoveDirectDomain(d) => format!("remove direct domain {d}"),
        Command::AddBlockDomain(d) => format!("add block domain {d}"),
        Command::RemoveBlockDomain(d) => format!("remove block domain {d}"),
        Command::SetDefaultTunnel(t) => format!("set default tunnel {t}"),
        Command::SetLanguage(code) => format!("set language {code}"),
        Command::Shutdown(_) => "shutdown".to_string(),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum TorPhase {
    Stopped,
    Connecting { progress: Option<u8> },
    Reconnecting { progress: Option<u8> },
    Connected,
    Stopping,
    Error(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Notice {
    pub text: String,
    pub error: bool,
}

/// Everything the UI needs to render one frame.
#[derive(Clone, Debug, PartialEq)]
pub struct ViewState {
    pub phase: TorPhase,
    pub owned: bool,
    pub external: bool,
    pub external_pid: Option<u32>,
    /// Tunnel logically on (Mihomo TUN should be active and the kill switch armed).
    pub tunnel_on: bool,
    /// Waiting for Psiphon readiness before starting the engine.
    pub tunnel_pending: bool,
    pub psiphon_enabled: bool,
    pub psiphon_region: String,
    pub psiphon_regions: Vec<String>,
    pub psiphon_switching: bool,
    /// Engine API + TUN adapter currently healthy.
    pub engine_running: bool,
    /// Tunnel is on but the engine is being restarted after a crash (fail-closed).
    pub engine_restarting: bool,
    pub kill_switch_armed: bool,
    /// Active egress proxy name: "tor" or "psiphon".
    pub active_egress: Option<String>,
    pub engine_error: Option<String>,
    pub excluded_apps: Vec<String>,
    pub tor_apps: Vec<String>,
    pub direct_domains: Vec<String>,
    pub block_domains: Vec<String>,
    pub default_tunnel: bool,
    /// UI language code: `"en"` or `"fa"`.
    pub language: String,
    /// Public egress IP as seen through the active egress (best effort, tunnel only).
    pub egress_ip: Option<String>,
    /// Two-letter country code for `egress_ip` (Tor GeoIP, or the Psiphon region).
    pub egress_cc: Option<String>,
    pub busy: bool,
    pub notice: Option<Notice>,
    pub socks_port: u16,
}

impl ViewState {
    pub fn initial(socks_port: u16) -> Self {
        Self {
            phase: TorPhase::Stopped,
            owned: false,
            external: false,
            external_pid: None,
            tunnel_on: false,
            tunnel_pending: false,
            psiphon_enabled: true,
            psiphon_region: String::new(),
            psiphon_regions: Vec::new(),
            psiphon_switching: false,
            engine_running: false,
            engine_restarting: false,
            kill_switch_armed: false,
            active_egress: None,
            engine_error: None,
            excluded_apps: Vec::new(),
            tor_apps: Vec::new(),
            direct_domains: Vec::new(),
            block_domains: Vec::new(),
            default_tunnel: true,
            language: "en".to_string(),
            egress_ip: None,
            egress_cc: None,
            busy: false,
            notice: None,
            socks_port,
        }
    }
}

/// Starts the controller worker. Returns the command sender and the view receiver.
pub fn spawn(
    cfg: AppConfig,
    ctx: egui::Context,
    counters: Arc<TrafficCounters>,
    tray: Arc<TrayState>,
) -> (Sender<Command>, Receiver<ViewState>, JoinHandle<()>) {
    let (cmd_tx, cmd_rx) = mpsc::channel::<Command>();
    let (view_tx, view_rx) = mpsc::channel::<ViewState>();

    let worker_ctx = ctx.clone();
    let handle = thread::Builder::new()
        .name("tor-controller".to_string())
        .spawn(move || {
            let mut controller =
                Controller::new(cfg, worker_ctx, view_tx, cmd_rx, counters, tray);
            controller.startup_recover();
            controller.tick();
            controller.publish(true);

            loop {
                match controller.rx.recv_timeout(POLL_INTERVAL) {
                    Ok(Command::Shutdown(ack)) => {
                        controller.shutdown_cleanup();
                        let _ = ack.send(());
                        break;
                    }
                    Ok(command) => controller.handle_command(command),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        controller.shutdown_cleanup();
                        break;
                    }
                }
                controller.tick();
                controller.publish(false);
            }
        })
        .expect("failed to spawn controller thread");

    (cmd_tx, view_rx, handle)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PsiphonState {
    Starting,
    Ready,
}

struct PsiphonRuntime {
    child: Option<Child>,
    pid: u32,
    socks_port: u16,
    config_path: PathBuf,
    log_path: PathBuf,
    state: PsiphonState,
    deadline: Option<Instant>,
    next_probe_at: Option<Instant>,
}

struct PendingEnable {
    deadline: Instant,
}

struct Controller {
    cfg: AppConfig,
    ctx: egui::Context,
    tx: Sender<ViewState>,
    rx: Receiver<Command>,

    persisted: PersistedState,
    phase: TorPhase,
    fatal: Option<String>,
    notice: Option<Notice>,

    // --- tunnel / engine ---
    tunnel_on: bool,
    engine: Option<Engine>,
    engine_running: bool,
    engine_error: Option<String>,
    kill_switch: Option<KillSwitch>,
    active_egress: Option<Egress>,
    engine_psiphon_port: u16,
    engine_restart_attempts: u32,
    engine_restart_at: Option<Instant>,
    engine_rule_preexisting: bool,
    last_engine_health: Instant,
    last_traffic_poll: Instant,
    pending_enable: Option<PendingEnable>,
    psiphon: Option<PsiphonRuntime>,
    psiphon_restart_failures: u32,
    psiphon_switch_deadline: Option<Instant>,
    /// Last probed public egress IP and its country code (for the status circle).
    egress_ip: Option<String>,
    egress_cc: Option<String>,
    last_egress_probe: Option<Instant>,
    egress_probe_rx: Option<Receiver<(Option<String>, Option<String>)>>,

    settings: Settings,
    counters: Arc<TrafficCounters>,
    tray: Arc<TrayState>,

    child: Option<Child>,
    busy: bool,

    // --- external Tor tracking ---
    external_active: bool,
    external_pid: Option<u32>,
    ext_last_answer: Option<Instant>,
    ext_handshake_ok: bool,
    ext_next_handshake: Option<Instant>,
    ext_ready: bool,
    ext_ever_ready: bool,
    ext_ready_fail_streak: u32,
    ext_next_ready: Option<Instant>,

    // --- owned Tor tracking ---
    control_grace_until: Option<Instant>,
    start_deadline: Option<Instant>,
    bootstrap_timed_out: bool,
    owned_connected: bool,
    owned_ever_connected: bool,
    owned_last_answer: Option<Instant>,
    owned_next_handshake: Option<Instant>,
    socks_loss_deadline: Option<Instant>,
    control_fail_since: Option<Instant>,
    last_bootstrap_query: Option<Instant>,
    last_bootstrap_result: Option<Result<tor::BootstrapInfo, String>>,

    last_view: Option<ViewState>,
    last_saved_traffic: (u64, u64),
    last_traffic_save: Instant,
    last_region_scan: Instant,
    last_consumer_report: Instant,
}

impl Controller {
    fn new(
        cfg: AppConfig,
        ctx: egui::Context,
        tx: Sender<ViewState>,
        rx: Receiver<Command>,
        counters: Arc<TrafficCounters>,
        tray: Arc<TrayState>,
    ) -> Self {
        let mut settings = Settings::load(&cfg.settings_file());
        settings.language = settings::normalize_language(&settings.language);
        let initial_traffic = counters.snapshot();
        Self {
            cfg,
            ctx,
            tx,
            rx,
            persisted: PersistedState::default(),
            phase: TorPhase::Stopped,
            fatal: None,
            notice: None,
            tunnel_on: false,
            engine: None,
            engine_running: false,
            engine_error: None,
            kill_switch: None,
            active_egress: None,
            engine_psiphon_port: PSIPHON_PREFERRED_PORT,
            engine_restart_attempts: 0,
            engine_restart_at: None,
            engine_rule_preexisting: false,
            last_engine_health: Instant::now(),
            last_traffic_poll: Instant::now(),
            pending_enable: None,
            psiphon: None,
            psiphon_restart_failures: 0,
            psiphon_switch_deadline: None,
            egress_ip: None,
            egress_cc: None,
            last_egress_probe: None,
            egress_probe_rx: None,
            settings,
            counters,
            tray,
            child: None,
            busy: false,
            external_active: false,
            external_pid: None,
            ext_last_answer: None,
            ext_handshake_ok: false,
            ext_next_handshake: None,
            ext_ready: false,
            ext_ever_ready: false,
            ext_ready_fail_streak: 0,
            ext_next_ready: None,
            control_grace_until: None,
            start_deadline: None,
            bootstrap_timed_out: false,
            owned_connected: false,
            owned_ever_connected: false,
            owned_last_answer: None,
            owned_next_handshake: None,
            socks_loss_deadline: None,
            control_fail_since: None,
            last_bootstrap_query: None,
            last_bootstrap_result: None,
            last_view: None,
            last_saved_traffic: initial_traffic,
            last_traffic_save: Instant::now(),
            last_region_scan: Instant::now() - Duration::from_secs(10),
            last_consumer_report: Instant::now(),
        }
    }

    fn reset_owned_probe(&mut self) {
        self.owned_connected = false;
        self.owned_ever_connected = false;
        self.owned_last_answer = None;
        self.owned_next_handshake = None;
        self.socks_loss_deadline = None;
        self.control_fail_since = None;
        self.last_bootstrap_query = None;
        self.last_bootstrap_result = None;
    }

    fn reset_external(&mut self) {
        self.external_active = false;
        self.external_pid = None;
        self.ext_last_answer = None;
        self.ext_handshake_ok = false;
        self.ext_next_handshake = None;
        self.ext_ready = false;
        self.ext_ever_ready = false;
        self.ext_ready_fail_streak = 0;
        self.ext_next_ready = None;
    }

    // -----------------------------------------------------------------------------------------
    // Startup recovery (legacy WinINET snapshot, Tor, Psiphon, engine)
    // -----------------------------------------------------------------------------------------

    fn startup_recover(&mut self) {
        let state_file = self.cfg.state_file();
        let (persisted, warning) = PersistedState::load(&state_file);
        self.persisted = persisted;
        if let Some(warning) = warning {
            self.set_notice(warning, true);
        }

        // 1. Adopt an owned Tor that is still running.
        if let Some(owned) = self.persisted.owned_tor.clone() {
            if tor::pid_matches_exe(owned.pid, &self.cfg.tor_exe) {
                let now = Instant::now();
                self.control_grace_until = Some(now + CONTROL_GRACE);
                self.start_deadline = Some(now + BOOTSTRAP_TIMEOUT);
                self.reset_owned_probe();
            } else {
                self.persisted.owned_tor = None;
                self.reset_owned_probe();
                let _ = self.persisted.save(&state_file);
            }
        }

        // 2. Legacy migration: restore a WinINET system-proxy snapshot left by an older
        //    TorControl version. The new engine never writes the Windows system proxy.
        if let Some(snapshot) = self.persisted.proxy_snapshot.clone() {
            let applied = self
                .persisted
                .applied_proxy_server
                .clone()
                .unwrap_or_default();
            let still_ours = winproxy::read_current()
                .map(|current| winproxy::applied_matches(&current, &applied))
                .unwrap_or(false);
            if still_ours {
                match winproxy::restore(&snapshot) {
                    Ok(()) => {
                        self.persisted.proxy_snapshot = None;
                        self.persisted.applied_proxy_server = None;
                        self.discard_orphan_psiphon();
                        let _ = self.persisted.save(&state_file);
                        self.set_notice(
                            format!(
                                "Restored Windows proxy settings left by an older Tor Control version (previously {}).",
                                winproxy::describe(&snapshot)
                            ),
                            false,
                        );
                    }
                    Err(e) => {
                        // Keep the old snapshot and do not start a new tunnel on top of an
                        // unknown system proxy state.
                        self.set_notice(
                            format!(
                                "Could not restore the Windows proxy left by an older version ({e}); the old snapshot was kept and no tunnel was started."
                            ),
                            true,
                        );
                        return;
                    }
                }
            } else {
                self.persisted.proxy_snapshot = None;
                self.persisted.applied_proxy_server = None;
                self.discard_orphan_psiphon();
                let _ = self.persisted.save(&state_file);
            }
        }

        // 3. Adopt a Mihomo engine from a previous session only after proving ownership.
        if let Some(owned) = self.persisted.owned_engine.clone() {
            match Engine::adopt(&self.cfg, &owned, &owned.tun_name) {
                Ok(mut eng) => {
                    let ps_port = self
                        .persisted
                        .owned_psiphon
                        .as_ref()
                        .map(|p| p.socks_port)
                        .unwrap_or(PSIPHON_PREFERRED_PORT);
                    let params = self.engine_params_with(ps_port);
                    eng.set_params(params);
                    let adopted_psiphon = self.adopt_psiphon();

                    // Re-arm fail-closed protection BEFORE treating the adopted engine as active.
                    let mut protection_error: Option<String> = None;
                    let mut ks_armed = false;
                    match KillSwitch::arm(&self.cfg.mihomo_exe) {
                        Ok(mut ks) => {
                            if eng.luid().is_none() {
                                protection_error =
                                    Some("the Mihomo TUN adapter is not present".to_string());
                            } else {
                                match ks.set_tun_alias(eng.tun_name()) {
                                    Ok(_) => {
                                        self.kill_switch = Some(ks);
                                        ks_armed = true;
                                    }
                                    Err(e) => {
                                        protection_error =
                                            Some(format!("could not arm TUN permit: {e}"));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            protection_error = Some(format!("could not arm kill switch: {e}"));
                        }
                    }

                    let healthy = ks_armed && eng.health().is_running();
                    if healthy {
                        self.engine_psiphon_port = ps_port;
                        self.active_egress = eng.active_egress();
                        if let Some(ps) = adopted_psiphon {
                            self.engine_psiphon_port = ps.socks_port;
                            self.psiphon = Some(PsiphonRuntime {
                                child: None,
                                pid: ps.pid,
                                socks_port: ps.socks_port,
                                config_path: ps.config_path.clone(),
                                log_path: ps.log_path.clone(),
                                state: PsiphonState::Starting,
                                deadline: Some(Instant::now() + PSIPHON_RESTART_TIMEOUT),
                                next_probe_at: None,
                            });
                        } else if self.persisted.owned_psiphon.is_some() {
                            self.persisted.owned_psiphon = None;
                        }
                        self.persisted.owned_engine = Some(eng.state_record());
                        self.engine_rule_preexisting = eng.auto_rule_preexisting();
                        self.engine = Some(eng);
                        self.tunnel_on = true;
                        self.engine_running = true;
                        self.engine_restart_attempts = 0;
                        self.engine_restart_at = None;
                        let _ = self.persisted.save(&state_file);
                        self.set_notice(
                            "Tunnel engine from the previous session is still active; fail-closed kill switch re-armed."
                                .to_string(),
                            false,
                        );
                    } else {
                        // Without proven fail-closed protection the engine must not keep routing
                        // traffic. Stop only the engine whose ownership was just verified.
                        let reason = protection_error.unwrap_or_else(|| {
                            "engine health check failed during adoption".to_string()
                        });
                        self.engine_error = Some(reason.clone());
                        eng.stop();
                        self.kill_switch = None;
                        self.tunnel_on = false;
                        self.engine_running = false;
                        self.active_egress = None;
                        self.engine_rule_preexisting = false;
                        self.persisted.owned_engine = None;
                        if let Some(ps) = adopted_psiphon {
                            psiphon::terminate_pid(ps.pid);
                        }
                        self.persisted.owned_psiphon = None;
                        let _ = self.persisted.save(&state_file);
                        self.set_notice(
                            format!(
                                "The engine from the previous session was stopped because fail-closed protection could not be restored ({reason}). Network is direct; turn the tunnel on again."
                            ),
                            true,
                        );
                    }
                }
                Err(e) => {
                    if tor::pid_matches_exe(owned.pid, &self.cfg.mihomo_exe) {
                        // A process with our configured image is alive, but ownership could not
                        // be proven. Never terminate it; report and do not start a duplicate.
                        self.set_notice(
                            format!(
                                "A previous Mihomo engine (PID {}) is still running but could not be verified ({e}); it was left untouched. Close it manually if needed.",
                                owned.pid
                            ),
                            true,
                        );
                    }
                    self.persisted.owned_engine = None;
                    self.discard_orphan_psiphon();
                    let _ = self.persisted.save(&state_file);
                }
            }
        } else if self.persisted.proxy_snapshot.is_none() {
            // Interrupted startup without an engine record: stop a leftover helper.
            self.discard_orphan_psiphon();
            let _ = self.persisted.save(&state_file);
        }
    }

    fn adopt_psiphon(&self) -> Option<OwnedPsiphon> {
        let ps = self.persisted.owned_psiphon.clone()?;
        if !tor::pid_matches_exe(ps.pid, &self.cfg.psiphon_exe) {
            return None;
        }
        if !tor::socks_handshake(ps.socks_port, HANDSHAKE_TIMEOUT) {
            return None;
        }
        Some(ps)
    }

    fn discard_orphan_psiphon(&mut self) {
        if let Some(ps) = self.persisted.owned_psiphon.take() {
            if tor::pid_matches_exe(ps.pid, &self.cfg.psiphon_exe) {
                psiphon::terminate_pid(ps.pid);
                let deadline = Instant::now() + Duration::from_secs(2);
                while tor::pid_matches_exe(ps.pid, &self.cfg.psiphon_exe)
                    && Instant::now() < deadline
                {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Command handling
    // -----------------------------------------------------------------------------------------

    fn handle_command(&mut self, command: Command) {
        alog!("cmd: {}", command_label(&command));
        match command {
            Command::StartTor => self.start_tor(),
            Command::StopTor => self.stop_tor(),
            Command::SetTunnel(true) => self.enable_tunnel(),
            Command::SetTunnel(false) => self.user_disable_tunnel(),
            Command::SetPsiphon(on) => self.set_psiphon_enabled(on),
            Command::SetPsiphonRegion(code) => self.set_psiphon_region(code),
            Command::ResetTraffic => {
                self.counters.reset();
                let _ = stats::save_traffic(&self.cfg.traffic_file(), 0, 0);
                self.last_saved_traffic = (0, 0);
                self.last_traffic_save = Instant::now();
            }
            Command::AddExcludedApp(name) => self.add_excluded_app(name),
            Command::RemoveExcludedApp(name) => self.remove_excluded_app(&name),
            Command::AddTorApp(name) => self.add_tor_app(name),
            Command::RemoveTorApp(name) => self.remove_tor_app(&name),
            Command::AddDirectDomain(domain) => self.add_direct_domain(domain),
            Command::RemoveDirectDomain(domain) => self.remove_direct_domain(&domain),
            Command::AddBlockDomain(domain) => self.add_block_domain(domain),
            Command::RemoveBlockDomain(domain) => self.remove_block_domain(&domain),
            Command::SetDefaultTunnel(tunnel) => self.set_default_tunnel(tunnel),
            Command::SetLanguage(code) => self.set_language(code),
            Command::Shutdown(ack) => {
                self.shutdown_cleanup();
                let _ = ack.send(());
            }
        }
    }

    fn save_settings(&mut self) {
        if let Err(e) = self.settings.save(&self.cfg.settings_file()) {
            self.set_notice(format!("Could not save settings: {e}"), true);
        }
    }

    fn set_language(&mut self, code: String) {
        let code = settings::normalize_language(&code);
        if self.settings.language != code {
            self.settings.language = code;
            self.save_settings();
            self.notice = None;
        }
        self.publish(true);
    }

    // -----------------------------------------------------------------------------------------
    // Settings lists
    // -----------------------------------------------------------------------------------------

    fn add_excluded_app(&mut self, input: String) {
        let Some(name) = settings::normalize_app(&input) else {
            return;
        };
        self.settings.tor_apps.retain(|a| a != &name);
        if !self.settings.excluded_apps.contains(&name) {
            self.settings.excluded_apps.push(name);
            self.commit_settings_change();
        }
    }

    fn remove_excluded_app(&mut self, name: &str) {
        if let Some(pos) = self.settings.excluded_apps.iter().position(|a| a == name) {
            self.settings.excluded_apps.remove(pos);
            self.commit_settings_change();
        }
    }

    fn add_tor_app(&mut self, input: String) {
        let Some(name) = settings::normalize_app(&input) else {
            return;
        };
        self.settings.excluded_apps.retain(|a| a != &name);
        if !self.settings.tor_apps.contains(&name) {
            self.settings.tor_apps.push(name);
            self.commit_settings_change();
        }
    }

    fn remove_tor_app(&mut self, name: &str) {
        if let Some(pos) = self.settings.tor_apps.iter().position(|a| a == name) {
            self.settings.tor_apps.remove(pos);
            self.commit_settings_change();
        }
    }

    fn add_direct_domain(&mut self, input: String) {
        let Some(domain) = settings::normalize_domain(&input) else {
            return;
        };
        self.settings.block_domains.retain(|d| d != &domain);
        if !self.settings.direct_domains.contains(&domain) {
            self.settings.direct_domains.push(domain);
            self.commit_settings_change();
        }
    }

    fn remove_direct_domain(&mut self, domain: &str) {
        if let Some(pos) = self.settings.direct_domains.iter().position(|d| d == domain) {
            self.settings.direct_domains.remove(pos);
            self.commit_settings_change();
        }
    }

    fn add_block_domain(&mut self, input: String) {
        let Some(domain) = settings::normalize_domain(&input) else {
            return;
        };
        self.settings.direct_domains.retain(|d| d != &domain);
        if !self.settings.block_domains.contains(&domain) {
            self.settings.block_domains.push(domain);
            self.commit_settings_change();
        }
    }

    fn remove_block_domain(&mut self, domain: &str) {
        if let Some(pos) = self.settings.block_domains.iter().position(|d| d == domain) {
            self.settings.block_domains.remove(pos);
            self.commit_settings_change();
        }
    }

    fn set_default_tunnel(&mut self, tunnel: bool) {
        if self.settings.default_tunnel != tunnel {
            self.settings.default_tunnel = tunnel;
            self.commit_settings_change();
        }
    }

    /// Saves settings and, while the tunnel is on, applies the new rules to the running engine.
    fn commit_settings_change(&mut self) {
        self.save_settings();
        if self.tunnel_on && self.engine.is_some() {
            let desired = self.desired_egress_for_rules();
            match self.reload_engine(desired) {
                Ok(()) => {
                    self.engine_error = None;
                    self.set_notice(
                        "Settings saved and applied to the running Mihomo engine.".to_string(),
                        false,
                    );
                }
                Err(e) => {
                    self.set_notice(
                        format!("Settings saved, but applying them to Mihomo failed: {e}"),
                        true,
                    );
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Tor control
    // -----------------------------------------------------------------------------------------

    fn start_tor(&mut self) {
        if self.busy || self.persisted.owned_tor.is_some() {
            return;
        }
        self.fatal = None;
        self.bootstrap_timed_out = false;

        if tor::socks_handshake(self.cfg.socks_port, HANDSHAKE_TIMEOUT) {
            let pid = self.verified_external_tor_pid().or_else(|| {
                tor::find_processes_by_exe(&self.cfg.tor_exe)
                    .into_iter()
                    .next()
            });
            let pid_text = pid.map(|p| format!(" (PID {p})")).unwrap_or_default();
            self.set_notice(
                format!(
                    "Another Tor instance{pid_text} is already running on 127.0.0.1:{}. Use the circle or tray 'Stop Tor' first; Tor is never duplicated.",
                    self.cfg.socks_port
                ),
                true,
            );
            self.publish(true);
            return;
        }

        let control_port = match tor::find_free_port() {
            Ok(port) => port,
            Err(e) => {
                self.fail_start(format!("Could not find a free local control port: {e}"));
                return;
            }
        };
        let cookie_path = self.cfg.cookie_file();

        match tor::spawn_tor(
            &self.cfg.tor_exe,
            &self.cfg.torrc,
            control_port,
            &cookie_path,
            &self.cfg.tor_log_file(),
        ) {
            Ok(child) => {
                let pid = child.id();
                let now = Instant::now();
                self.child = Some(child);
                self.persisted.owned_tor = Some(OwnedTor {
                    pid,
                    control_port,
                    cookie_path,
                    socks_port: self.cfg.socks_port,
                    started_at: unix_now(),
                });
                if let Err(e) = self.persisted.save(&self.cfg.state_file()) {
                    self.set_notice(format!("Warning: could not save app state: {e}"), true);
                } else {
                    self.notice = None;
                }
                self.control_grace_until = Some(now + CONTROL_GRACE);
                self.start_deadline = Some(now + BOOTSTRAP_TIMEOUT);
                self.bootstrap_timed_out = false;
                self.reset_owned_probe();
                self.reset_external();
                self.phase = TorPhase::Connecting { progress: None };
            }
            Err(e) => self.fail_start(format!("Could not start Tor: {e}")),
        }
        self.publish(true);
    }

    fn fail_start(&mut self, message: String) {
        self.fatal = Some(message.clone());
        self.phase = TorPhase::Error(message);
        self.notice = None;
        self.publish(true);
    }

    /// Returns a PID proven to be the configured Tor executable and the current owner/listener of
    /// the configured SOCKS port.
    fn verified_external_tor_pid(&self) -> Option<u32> {
        let listeners = tor::pids_listening_on(self.cfg.socks_port);
        let candidates = if let Some(pid) = self.external_pid {
            let mut v = vec![pid];
            v.extend(listeners.iter().copied());
            v
        } else {
            listeners
        };
        candidates
            .into_iter()
            .find(|pid| {
                tor::pids_listening_on(self.cfg.socks_port).contains(pid)
                    && tor::pid_matches_exe(*pid, &self.cfg.tor_exe)
            })
    }

    fn stop_tor(&mut self) {
        if self.busy {
            return;
        }
        let owned = self.persisted.owned_tor.is_some();
        let external_pid = if owned {
            None
        } else {
            self.verified_external_tor_pid()
        };

        // One click on the circle always shuts down the whole app-owned egress stack first:
        // the tunnel (Mihomo TUN), the kill switch and Psiphon. This must happen even when the
        // listening Tor is not owned or verifiable by this app, so stopping can never be a no-op
        // while the tunnel stack is still active.
        let had_stack = self.tunnel_on
            || self.pending_enable.is_some()
            || self.engine.is_some()
            || self.kill_switch.is_some()
            || self.psiphon.is_some();
        if had_stack {
            self.disable_tunnel(None, false);
        }

        if !owned && external_pid.is_none() {
            if had_stack {
                self.publish(true);
            }
            return;
        }

        // Stopping Tor while the tunnel is on first turns the tunnel off (removing the kill switch
        // and stopping the engine) so the network is left direct only by explicit user intent.
        if self.tunnel_on || self.pending_enable.is_some() || self.engine.is_some() {
            self.disable_tunnel(None, false);
        }

        if owned {
            self.busy = true;
            self.phase = TorPhase::Stopping;
            self.publish(true);

            let result = self.graceful_stop_owned(SHUTDOWN_SIGNAL_RETRY, SHUTDOWN_EXIT_WAIT);
            self.busy = false;
            match result {
                Ok(()) => {
                    self.phase = TorPhase::Stopped;
                    self.fatal = None;
                    self.notice = None;
                }
                Err(message) => {
                    self.phase = TorPhase::Error(format!(
                        "{message}. The process was left running; no forced termination was used."
                    ));
                    self.notice = None;
                }
            }
            self.publish(true);
            return;
        }

        let pid = external_pid.unwrap();
        self.busy = true;
        self.phase = TorPhase::Stopping;
        self.publish(true);

        // Re-verify right before terminating: configured tor.exe AND owner of the SOCKS listener.
        let verified = tor::pid_matches_exe(pid, &self.cfg.tor_exe)
            && tor::pids_listening_on(self.cfg.socks_port).contains(&pid);
        if !verified {
            self.busy = false;
            self.reset_external();
            self.phase = TorPhase::Stopped;
            self.set_notice(
                "External Tor could not be verified as the configured Tor on the SOCKS port; nothing was stopped."
                    .to_string(),
                true,
            );
            self.publish(true);
            return;
        }
        let _ = tor::terminate_verified_pid(pid);
        let deadline = Instant::now() + Duration::from_secs(5);
        while (tor::pid_matches_exe(pid, &self.cfg.tor_exe)
            || tor::pids_listening_on(self.cfg.socks_port).contains(&pid))
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(80));
        }
        let still_alive = tor::pid_matches_exe(pid, &self.cfg.tor_exe)
            && tor::pids_listening_on(self.cfg.socks_port).contains(&pid);
        self.busy = false;
        self.reset_external();
        if still_alive {
            self.phase = TorPhase::Error(format!(
                "External Tor (PID {pid}) is still running after a verified termination request."
            ));
            self.set_notice(
                "Could not stop the external Tor process; it is still running.".to_string(),
                true,
            );
        } else {
            self.phase = TorPhase::Stopped;
            self.fatal = None;
            self.set_notice(
                format!(
                    "External Tor (PID {pid}) was stopped after verifying the configured Tor executable and SOCKS port owner (no control channel was available)."
                ),
                false,
            );
        }
        self.publish(true);
    }

    fn graceful_stop_owned(
        &mut self,
        signal_retry: Duration,
        exit_wait: Duration,
    ) -> Result<(), String> {
        let Some(owned) = self.persisted.owned_tor.clone() else {
            return Ok(());
        };
        self.owned_connected = false;

        let started = Instant::now();
        let mut sent = false;
        let mut last_error = String::new();
        loop {
            match tor::request_shutdown(
                owned.control_port,
                &owned.cookie_path,
                Duration::from_millis(900),
            ) {
                Ok(()) => {
                    sent = true;
                    break;
                }
                Err(e) => {
                    last_error = e;
                    if started.elapsed() >= signal_retry {
                        break;
                    }
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
        if !sent {
            return Err(format!("Could not signal Tor to shut down: {last_error}"));
        }

        let deadline = Instant::now() + exit_wait;
        while self.owned_process_alive(&owned) {
            if Instant::now() >= deadline {
                return Err(format!(
                    "Tor (PID {}) did not exit within {}s after the shutdown signal",
                    owned.pid,
                    exit_wait.as_secs()
                ));
            }
            thread::sleep(Duration::from_millis(100));
        }

        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
        self.persisted.owned_tor = None;
        self.bootstrap_timed_out = false;
        self.start_deadline = None;
        self.control_grace_until = None;
        self.reset_owned_probe();
        let _ = self.persisted.save(&self.cfg.state_file());
        Ok(())
    }

    fn owned_process_alive(&mut self, owned: &OwnedTor) -> bool {
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(Some(_)) => return false,
                Ok(None) => return true,
                Err(_) => {}
            }
        }
        tor::pid_matches_exe(owned.pid, &self.cfg.tor_exe)
    }

    // -----------------------------------------------------------------------------------------
    // Psiphon helpers
    // -----------------------------------------------------------------------------------------

    fn stop_psiphon(&mut self) {
        if let Some(mut runtime) = self.psiphon.take() {
            if let Some(mut child) = runtime.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            } else {
                psiphon::terminate_pid(runtime.pid);
                let deadline = Instant::now() + Duration::from_secs(2);
                while tor::pid_matches_exe(runtime.pid, &self.cfg.psiphon_exe)
                    && Instant::now() < deadline
                {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
        self.persisted.owned_psiphon = None;
    }

    fn spawn_psiphon(&mut self, deadline: Instant) -> Result<u16, String> {
        self.stop_psiphon();
        let socks_port = psiphon::find_free_port()?;
        let config_path =
            psiphon::write_config(&self.cfg, socks_port, &self.settings.psiphon_region)?;
        let log_path = self.cfg.psiphon_log_file();
        let child = psiphon::spawn(&self.cfg, &config_path, &log_path)?;
        let pid = child.id();
        self.psiphon = Some(PsiphonRuntime {
            child: Some(child),
            pid,
            socks_port,
            config_path: config_path.clone(),
            log_path: log_path.clone(),
            state: PsiphonState::Starting,
            deadline: Some(deadline),
            next_probe_at: None,
        });
        self.persisted.owned_psiphon = Some(OwnedPsiphon {
            pid,
            socks_port,
            config_path,
            log_path,
        });
        if let Err(e) = self.persisted.save(&self.cfg.state_file()) {
            self.set_notice(format!("Warning: could not save app state: {e}"), true);
        }
        Ok(socks_port)
    }

    fn current_psiphon_port(&self) -> u16 {
        self.psiphon
            .as_ref()
            .map(|p| p.socks_port)
            .unwrap_or(PSIPHON_PREFERRED_PORT)
    }

    fn engine_params_with(&self, psiphon_port: u16) -> EngineParams {
        EngineParams {
            settings: self.settings.clone(),
            tor_port: self.cfg.socks_port,
            psiphon_port,
        }
    }

    fn engine_params(&self) -> EngineParams {
        self.engine_params_with(self.current_psiphon_port())
    }

    fn psiphon_ready(&self) -> bool {
        self.psiphon
            .as_ref()
            .map_or(false, |p| p.state == PsiphonState::Ready)
    }

    fn desired_egress_for_rules(&self) -> Egress {
        if self.settings.psiphon_enabled && self.psiphon_ready() {
            Egress::Psiphon
        } else {
            Egress::Tor
        }
    }

    // -----------------------------------------------------------------------------------------
    // Engine lifecycle & tunnel control
    // -----------------------------------------------------------------------------------------

    fn cleanup_after_failed_enable(&mut self) {
        self.pending_enable = None;
        self.busy = false;
        self.engine = None;
        self.persisted.owned_engine = None;
        self.kill_switch = None;
        self.stop_psiphon();
        self.psiphon_restart_failures = 0;
        self.psiphon_switch_deadline = None;
        self.tunnel_on = false;
        self.engine_running = false;
        self.active_egress = None;
        self.engine_rule_preexisting = false;
        let _ = self.persisted.save(&self.cfg.state_file());
    }

    fn enable_tunnel(&mut self) {
        if self.tunnel_on || self.pending_enable.is_some() || self.busy {
            return;
        }
        if !matches!(self.phase, TorPhase::Connected) {
            self.set_notice(
                "Start Tor and wait until it is connected before enabling the tunnel.".to_string(),
                true,
            );
            self.publish(true);
            return;
        }
        if !tor::socks_handshake(self.cfg.socks_port, HANDSHAKE_TIMEOUT) {
            self.set_notice(
                "Tor's SOCKS port is not reachable right now. Try again once Tor is connected."
                    .to_string(),
                true,
            );
            self.publish(true);
            return;
        }
        // The engine always starts on the Tor egress first. Starting Psiphon BEFORE the TUN
        // adapter exists breaks its tunnel: adding the TUN routes re-routes Tor's relay
        // connections and the already-established Psiphon-over-Tor session collapses. Once TUN is
        // up on Tor, Psiphon is started under the tunnel (same readiness-gated switch used when
        // enabling Psiphon while the tunnel is already running).
        self.busy = true;
        self.complete_tunnel_enable();
    }

    fn progress_pending_enable(&mut self) {
        let Some(deadline) = self.pending_enable.as_ref().map(|p| p.deadline) else {
            return;
        };
        if let Some(runtime) = self.psiphon.as_mut() {
            if let Some(child) = runtime.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        runtime.child = None;
                        self.fail_pending_enable(&format!(
                            "Psiphon exited before connecting ({status})."
                        ));
                        return;
                    }
                    Ok(None) => {}
                    Err(_) => {}
                }
            }
        } else {
            self.fail_pending_enable("Psiphon is not running.");
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            self.fail_pending_enable("Psiphon did not connect through Tor in time.");
            return;
        }
        let socks_port = self.psiphon.as_ref().map(|p| p.socks_port).unwrap_or(0);
        let due = self
            .psiphon
            .as_ref()
            .and_then(|p| p.next_probe_at)
            .map_or(true, |t| now >= t);
        if !due {
            return;
        }
        let ready = psiphon::tunnel_ready(socks_port, PSIPHON_PROBE_TIMEOUT);
        if ready {
            if let Some(ps) = self.psiphon.as_mut() {
                ps.state = PsiphonState::Ready;
                ps.deadline = None;
                ps.next_probe_at = None;
            }
            self.complete_tunnel_enable();
        } else if let Some(runtime) = self.psiphon.as_mut() {
            runtime.next_probe_at = Some(Instant::now() + PSIPHON_PROBE_INTERVAL);
        }
    }

    fn fail_pending_enable(&mut self, reason: &str) {
        self.cleanup_after_failed_enable();
        self.set_notice(
            format!("{reason} Tunnel was not started; network was left direct."),
            true,
        );
        self.publish(true);
    }

    fn complete_tunnel_enable(&mut self) {
        let params = self.engine_params();
        let psiphon_port = params.psiphon_port;

        // 1. Sample the firewall-rule policy BEFORE arming protection, so no PowerShell startup
        //    runs while fail-closed filters are active or TUN routes exist.
        let auto_rule_preexisting = match engine::firewall_rule_exists(&self.cfg.mihomo_exe) {
            Ok(v) => v,
            Err(e) => {
                let msg = format!(
                    "Could not inspect the Windows Firewall rule policy ({e}); tunnel was not started."
                );
                self.cleanup_after_failed_enable();
                self.set_notice(msg, true);
                self.publish(true);
                return;
            }
        };
        self.engine_rule_preexisting = auto_rule_preexisting;

        // 2. Arm the fail-closed WFP kill switch BEFORE the engine starts. Without it, refuse to
        //    start the tunnel.
        if self.kill_switch.is_none() {
            match KillSwitch::arm(&self.cfg.mihomo_exe) {
                Ok(ks) => self.kill_switch = Some(ks),
                Err(e) => {
                    let msg = format!("Could not arm the fail-closed kill switch: {e}");
                    self.cleanup_after_failed_enable();
                    self.set_notice(msg, true);
                    self.publish(true);
                    return;
                }
            }
        }

        // 3. Spawn the bundled Mihomo engine. It permits the TUN adapter in the kill switch the
        //    moment the adapter appears, before waiting for REST readiness or firewall cleanup.
        let spawn_result = Engine::spawn(
            &self.cfg,
            params,
            DEFAULT_TUN_NAME,
            auto_rule_preexisting,
            self.kill_switch.as_mut(),
        );
        match spawn_result {
            Ok(mut eng) => {
                // 4. Re-assert the TUN interface permit (idempotent) in the kill switch.
                if let Some(ks) = self.kill_switch.as_mut() {
                    if let Err(e) = ks.set_tun_alias(eng.tun_name()) {
                        eng.stop();
                        self.cleanup_after_failed_enable();
                        self.set_notice(
                            format!("Could not arm the TUN interface permit in the kill switch: {e}"),
                            true,
                        );
                        self.publish(true);
                        return;
                    }
                }
                let warning = eng.take_warning();
                let desired = if self.settings.psiphon_enabled && self.psiphon_ready() {
                    Egress::Psiphon
                } else {
                    Egress::Tor
                };
                if let Err(e) = eng.set_egress(desired) {
                    eng.stop();
                    self.cleanup_after_failed_enable();
                    self.set_notice(format!("Mihomo started but egress selection failed: {e}"), true);
                    self.publish(true);
                    return;
                }
                self.engine_psiphon_port = psiphon_port;
                self.persisted.owned_engine = Some(eng.state_record());
                self.engine = Some(eng);
                self.tunnel_on = true;
                self.engine_running = true;
                self.engine_error = None;
                self.engine_restart_attempts = 0;
                self.engine_restart_at = None;
                self.active_egress = Some(desired);
                self.pending_enable = None;
                self.busy = false;
                self.psiphon_restart_failures = 0;
                self.psiphon_switch_deadline = None;
                self.last_engine_health = Instant::now();
                self.last_traffic_poll = Instant::now();
                let _ = self.persisted.save(&self.cfg.state_file());
                let msg = match desired {
                    Egress::Psiphon => format!(
                        "Tunnel is ON: Mihomo TUN active, egress Psiphon ({}) over Tor; fail-closed kill switch armed.",
                        self.region_label()
                    ),
                    Egress::Tor => "Tunnel is ON: Mihomo TUN active, egress Tor; fail-closed kill switch armed.".to_string(),
                };
                match &warning {
                    Some(w) => self.set_notice(format!("{msg} {w}"), true),
                    None => self.set_notice(msg.clone(), false),
                }
                // Psiphon (if enabled in settings) starts AFTER the TUN adapter is up on the Tor
                // egress. Traffic keeps using Tor until the Psiphon tunnel proves ready, then the
                // existing readiness-gated switch (progress_psiphon_switch) reloads and selects it.
                if self.settings.psiphon_enabled {
                    if !self.cfg.psiphon_exe.is_file() {
                        self.settings.psiphon_enabled = false;
                        self.save_settings();
                        self.set_notice(
                            format!(
                                "{msg} Psiphon client not found ({}), so the tunnel stays on the Tor egress.",
                                self.cfg.psiphon_exe.display()
                            ),
                            true,
                        );
                    } else {
                        let deadline = Instant::now() + PSIPHON_ENABLE_TIMEOUT;
                        match self.spawn_psiphon(deadline) {
                            Ok(_) => {
                                self.psiphon_switch_deadline = Some(deadline);
                                self.psiphon_restart_failures = 0;
                                self.set_notice(
                                    "Tunnel is ON (Tor egress): starting Psiphon over Tor… traffic keeps using Tor until Psiphon is ready."
                                        .to_string(),
                                    false,
                                );
                            }
                            Err(e) => {
                                self.settings.psiphon_enabled = false;
                                self.save_settings();
                                self.set_notice(
                                    format!(
                                        "Tunnel is ON (Tor egress), but Psiphon could not start: {e}. Staying on Tor; UDP is rejected."
                                    ),
                                    true,
                                );
                            }
                        }
                    }
                }
            }
            Err(e) => {
                self.cleanup_after_failed_enable();
                self.set_notice(
                    format!("Could not start the Mihomo TUN engine: {e}. Network was left direct."),
                    true,
                );
            }
        }
        self.publish(true);
    }

    fn poll_engine_traffic(&mut self) {
        let Some(engine) = self.engine.as_mut() else {
            return;
        };
        if let Some((down, up)) = engine.poll_traffic_delta() {
            if down > 0 {
                self.counters.down.fetch_add(down, AtomicOrdering::Relaxed);
            }
            if up > 0 {
                self.counters.up.fetch_add(up, AtomicOrdering::Relaxed);
            }
        }
    }

    /// Forgets the displayed egress IP; the next probe fills it in again.
    fn clear_egress_label(&mut self) {
        self.egress_ip = None;
        self.egress_cc = None;
        self.last_egress_probe = None;
    }

    /// Probes the public egress IP (through the active SOCKS egress) every ~20 s and asks
    /// Tor's GeoIP database for its country. Runs in a helper thread so the 250 ms control
    /// loop never blocks on network timeouts.
    fn poll_egress_probe(&mut self) {
        if let Some(rx) = self.egress_probe_rx.as_ref() {
            match rx.try_recv() {
                Ok((ip, cc)) => {
                    let cc = cc.or_else(|| {
                        if self.active_egress == Some(Egress::Psiphon) {
                            let region = self.settings.psiphon_region.to_uppercase();
                            (region.len() == 2).then_some(region)
                        } else {
                            None
                        }
                    });
                    self.egress_ip = ip;
                    self.egress_cc = cc;
                    self.egress_probe_rx = None;
                }
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => self.egress_probe_rx = None,
            }
        }
        if !self.tunnel_on || !self.engine_running {
            return;
        }
        if self
            .last_egress_probe
            .map_or(false, |t| t.elapsed() < Duration::from_secs(20))
        {
            return;
        }
        let socks = match self.active_egress {
            Some(Egress::Psiphon) => self.current_psiphon_port(),
            Some(Egress::Tor) => self.cfg.socks_port,
            None => return,
        };
        let control = self
            .persisted
            .owned_tor
            .as_ref()
            .map(|o| (o.control_port, o.cookie_path.clone()));
        self.last_egress_probe = Some(Instant::now());
        let (tx, rx) = mpsc::channel();
        self.egress_probe_rx = Some(rx);
        thread::spawn(move || {
            let ip = egress::probe_ip(socks, Duration::from_secs(8));
            let cc = match (&ip, control) {
                (Some(ip), Some((port, cookie))) => {
                    tor::query_country(port, &cookie, ip, Duration::from_secs(2))
                }
                _ => None,
            };
            let _ = tx.send((ip, cc));
        });
    }

    /// Stops the engine gracefully and drops the kill switch, restoring direct networking. Called
    /// only on explicit user action (toggle off / stop Tor) or app exit, never on transient Tor
    /// errors.
    fn disable_tunnel(&mut self, message: Option<String>, is_error: bool) {
        self.pending_enable = None;
        self.busy = false;
        if let Some(mut eng) = self.engine.take() {
            if let Some((down, up)) = eng.poll_traffic_delta() {
                if down > 0 {
                    self.counters.down.fetch_add(down, AtomicOrdering::Relaxed);
                }
                if up > 0 {
                    self.counters.up.fetch_add(up, AtomicOrdering::Relaxed);
                }
            }
            eng.stop();
        }
        self.persisted.owned_engine = None;
        self.engine_running = false;
        self.active_egress = None;
        self.engine_error = None;
        self.engine_restart_attempts = 0;
        self.engine_restart_at = None;
        self.engine_rule_preexisting = false;
        self.clear_egress_label();
        // Close the dynamic WFP session only after the engine/TUN is gone.
        self.kill_switch = None;
        self.stop_psiphon();
        self.psiphon_restart_failures = 0;
        self.psiphon_switch_deadline = None;
        let was_on = self.tunnel_on;
        self.tunnel_on = false;
        let _ = self.persisted.save(&self.cfg.state_file());
        if let Some(text) = message {
            self.set_notice(text, is_error);
        } else if was_on {
            let _ = is_error;
        }
    }

    fn user_disable_tunnel(&mut self) {
        // A start still waiting for Psiphon can be cancelled before the engine/kill switch start.
        if self.pending_enable.is_some() {
            self.cleanup_after_failed_enable();
            self.set_notice(
                "Tunnel start cancelled; Psiphon was stopped and direct networking was kept."
                    .to_string(),
                false,
            );
            self.publish(true);
            return;
        }
        if self.busy {
            return;
        }
        if !self.tunnel_on
            && self.engine.is_none()
            && self.kill_switch.is_none()
            && self.persisted.owned_engine.is_none()
        {
            return;
        }
        let was_on = self.tunnel_on;
        self.disable_tunnel(None, false);
        if was_on {
            self.set_notice(
                "Tunnel turned off: Mihomo TUN stopped, kill switch removed, direct network restored."
                    .to_string(),
                false,
            );
        }
        self.publish(true);
    }

    /// Reloads the running engine with current settings/ports, updates the kill switch TUN permit
    /// and applies the desired egress selection.
    fn reload_engine(&mut self, desired: Egress) -> Result<(), String> {
        let params = self.engine_params();
        let port = params.psiphon_port;
        if self.engine.is_none() {
            return Err("Mihomo engine is not running".to_string());
        }
        if self.kill_switch.is_none() {
            return Err("the fail-closed kill switch is not armed".to_string());
        }
        {
            let engine = self.engine.as_mut().unwrap();
            engine.reload(params, self.kill_switch.as_mut())?;
        }
        self.engine_psiphon_port = port;
        if let Some(engine) = self.engine.as_mut() {
            engine.set_egress(desired)?;
        }
        self.active_egress = Some(desired);
        self.clear_egress_label();
        self.engine_running = true;
        self.persisted.owned_engine = self.engine.as_ref().map(|e| e.state_record());
        let _ = self.persisted.save(&self.cfg.state_file());
        Ok(())
    }

    fn schedule_engine_retry(&mut self, reason: String) {
        self.engine_restart_attempts = self.engine_restart_attempts.saturating_add(1);
        let delay = if self.engine_restart_attempts < 3 {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(5)
        };
        self.engine_restart_at = Some(Instant::now() + delay);
        self.engine_running = false;
        self.engine_error = Some(reason.clone());
        self.persisted.owned_engine = None;
        let _ = self.persisted.save(&self.cfg.state_file());
        self.set_notice(
            format!(
                "Mihomo engine restart failed (attempt {}): {reason}. Fail-closed kill switch remains armed; retrying…",
                self.engine_restart_attempts
            ),
            true,
        );
    }

    /// Spawns a fresh Mihomo engine while the kill switch stays armed, selecting `desired`
    /// egress. Returns the engine warning, if any.
    fn respawn_engine(&mut self, desired: Egress) -> Result<Option<String>, String> {
        if self.kill_switch.as_ref().map_or(true, |k| !k.is_armed()) {
            return Err("the fail-closed kill switch is not armed".to_string());
        }
        let params = self.engine_params();
        let psiphon_port = params.psiphon_port;
        let mut eng = Engine::spawn(
            &self.cfg,
            params,
            DEFAULT_TUN_NAME,
            self.engine_rule_preexisting,
            self.kill_switch.as_mut(),
        )?;
        if let Some(ks) = self.kill_switch.as_mut() {
            if let Err(e) = ks.set_tun_alias(eng.tun_name()) {
                eng.stop();
                return Err(format!("could not arm the TUN interface permit: {e}"));
            }
        }
        if let Err(e) = eng.set_egress(desired) {
            eng.stop();
            return Err(format!("could not select egress: {e}"));
        }
        let warning = eng.take_warning();
        self.engine_psiphon_port = psiphon_port;
        self.persisted.owned_engine = Some(eng.state_record());
        self.engine = Some(eng);
        self.engine_running = true;
        self.active_egress = Some(desired);
        self.engine_restart_attempts = 0;
        self.engine_restart_at = None;
        self.engine_error = None;
        self.last_engine_health = Instant::now();
        self.last_traffic_poll = Instant::now();
        self.clear_egress_label();
        let _ = self.persisted.save(&self.cfg.state_file());
        Ok(warning)
    }

    fn restart_engine_after_crash(&mut self) {
        if self.kill_switch.as_ref().map_or(true, |k| !k.is_armed()) {
            self.set_notice(
                "Mihomo engine stopped and the kill switch is not armed; refusing to restart the engine without fail-closed protection."
                    .to_string(),
                true,
            );
            self.engine_restart_at = None;
            return;
        }
        // Always bring the new engine up on the already-working Tor egress. The
        // pre-crash TUN disappeared with the old engine, which also breaks any
        // Psiphon tunnel whose Tor upstream connections ran through it, so Psiphon
        // is never trusted or selected blindly after an engine restart.
        match self.respawn_engine(Egress::Tor) {
            Ok(warning) => {
                let msg = "Mihomo engine restarted; tunnel active again (Tor egress, kill switch armed).".to_string();
                match warning {
                    Some(w) => self.set_notice(format!("{msg} {w}"), true),
                    None => self.set_notice(msg, false),
                }
                if self.settings.psiphon_enabled {
                    // Re-establish Psiphon over the new TUN through the readiness-gated switch.
                    self.psiphon_switch_deadline = None;
                    self.stop_psiphon();
                    self.psiphon_restart_failures = 0;
                    if !self.cfg.psiphon_exe.is_file() {
                        self.settings.psiphon_enabled = false;
                        self.save_settings();
                        self.set_notice(
                            format!(
                                "Mihomo engine restarted on the Tor egress. Psiphon client not found ({}), so the tunnel stays on Tor.",
                                self.cfg.psiphon_exe.display()
                            ),
                            true,
                        );
                    } else {
                        let deadline = Instant::now() + PSIPHON_ENABLE_TIMEOUT;
                        match self.spawn_psiphon(deadline) {
                            Ok(_) => {
                                self.psiphon_switch_deadline = Some(deadline);
                                self.set_notice(
                                    "Mihomo engine restarted on the Tor egress; restarting Psiphon over Tor… traffic keeps using Tor until Psiphon is ready."
                                        .to_string(),
                                    false,
                                );
                            }
                            Err(e) => {
                                self.settings.psiphon_enabled = false;
                                self.save_settings();
                                self.set_notice(
                                    format!(
                                        "Mihomo engine restarted on the Tor egress, but Psiphon could not restart: {e}. Staying on Tor; UDP is rejected."
                                    ),
                                    true,
                                );
                            }
                        }
                    }
                }
            }
            Err(e) => self.schedule_engine_retry(e),
        }
    }

    fn on_psiphon_ready(&mut self) {
        if !self.tunnel_on || self.engine.is_none() {
            return;
        }
        let ps_port = self.current_psiphon_port();
        let desired = if self.settings.psiphon_enabled {
            Egress::Psiphon
        } else {
            Egress::Tor
        };
        if self.engine_psiphon_port != ps_port {
            if let Err(e) = self.reload_engine(desired) {
                self.set_notice(
                    format!("Psiphon is ready but the engine could not reload its port: {e}"),
                    true,
                );
            }
        } else if let Some(eng) = self.engine.as_mut() {
            if let Err(e) = eng.set_egress(desired) {
                self.set_notice(format!("Could not select egress {}: {e}", desired.proxy_name()), true);
            } else {
                self.active_egress = Some(desired);
                self.clear_egress_label();
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Psiphon switch / region / supervision
    // -----------------------------------------------------------------------------------------

    fn set_psiphon_enabled(&mut self, enabled: bool) {
        if self.settings.psiphon_enabled == enabled
            || self.busy
            || self.pending_enable.is_some()
            || self.psiphon_switch_deadline.is_some()
        {
            return;
        }
        if !self.tunnel_on || self.engine.is_none() {
            self.settings.psiphon_enabled = enabled;
            self.save_settings();
            if enabled && self.tunnel_on {
                // No engine running (crash recovery); restart will pick the desired egress.
            }
            self.publish(true);
            return;
        }
        if enabled {
            if !matches!(self.phase, TorPhase::Connected)
                || !tor::socks_handshake(self.cfg.socks_port, HANDSHAKE_TIMEOUT)
            {
                self.set_notice(
                    "Tor must be connected before Psiphon can be turned on.".to_string(),
                    true,
                );
                return;
            }
            if !self.cfg.psiphon_exe.is_file() {
                self.set_notice(
                    format!("Psiphon client not found: {}", self.cfg.psiphon_exe.display()),
                    true,
                );
                return;
            }
            let deadline = Instant::now() + PSIPHON_ENABLE_TIMEOUT;
            match self.spawn_psiphon(deadline) {
                Ok(_) => {
                    self.psiphon_switch_deadline = Some(deadline);
                    self.set_notice(
                        "Starting Psiphon over Tor… traffic keeps using the Tor egress until it is ready."
                            .to_string(),
                        false,
                    );
                    self.publish(true);
                }
                Err(e) => self.set_notice(format!("Could not start Psiphon: {e}"), true),
            }
        } else {
            self.stop_psiphon();
            self.settings.psiphon_enabled = false;
            self.save_settings();
            self.psiphon_switch_deadline = None;
            self.psiphon_restart_failures = 0;
            match self.reload_engine(Egress::Tor) {
                Ok(()) => self.set_notice(
                    "Psiphon turned off: egress switched to Tor; UDP is rejected in Tor-only mode."
                        .to_string(),
                    false,
                ),
                Err(e) => self.set_notice(
                    format!("Psiphon stopped, but updating the Mihomo engine failed: {e}"),
                    true,
                ),
            }
            self.publish(true);
        }
    }

    fn progress_psiphon_switch(&mut self) {
        let Some(deadline) = self.psiphon_switch_deadline else {
            return;
        };
        if !self.tunnel_on {
            self.psiphon_switch_deadline = None;
            self.stop_psiphon();
            return;
        }
        if let Some(runtime) = self.psiphon.as_mut() {
            if let Some(child) = runtime.child.as_mut() {
                if let Ok(Some(_)) = child.try_wait() {
                    runtime.child = None;
                    self.fail_psiphon_switch();
                    return;
                }
            }
        } else {
            self.fail_psiphon_switch();
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            self.fail_psiphon_switch();
            return;
        }
        let due = self
            .psiphon
            .as_ref()
            .and_then(|p| p.next_probe_at)
            .map_or(true, |t| now >= t);
        if !due {
            return;
        }
        let socks_port = self.current_psiphon_port();
        if !psiphon::tunnel_ready(socks_port, PSIPHON_PROBE_TIMEOUT) {
            if let Some(runtime) = self.psiphon.as_mut() {
                runtime.next_probe_at = Some(Instant::now() + PSIPHON_PROBE_INTERVAL);
            }
            return;
        }
        // New tunnel is ready: enable Psiphon in settings, reload rules/port and switch Egress.
        if let Some(ps) = self.psiphon.as_mut() {
            ps.state = PsiphonState::Ready;
            ps.deadline = None;
            ps.next_probe_at = None;
        }
        self.settings.psiphon_enabled = true;
        self.save_settings();
        self.psiphon_switch_deadline = None;
        self.psiphon_restart_failures = 0;
        if self.engine.is_none() {
            // The engine is being restarted after a crash; it will select egress from settings.
            self.set_notice(
                format!(
                    "Psiphon is ready over Tor ({}); the restarted Mihomo engine will use it.",
                    self.region_label()
                ),
                false,
            );
            return;
        }
        match self.reload_engine(Egress::Psiphon) {
            Ok(()) => self.set_notice(
                format!(
                    "Psiphon is on: traffic now exits through Psiphon ({}) over Tor; egress switched after readiness confirmation.",
                    self.region_label()
                ),
                false,
            ),
            Err(e) => self.set_notice(
                format!(
                    "Psiphon is ready, but the Mihomo engine could not switch to it: {e}"
                ),
                true,
            ),
        }
    }

    fn fail_psiphon_switch(&mut self) {
        self.psiphon_switch_deadline = None;
        self.stop_psiphon();
        self.settings.psiphon_enabled = false;
        self.save_settings();
        self.psiphon_restart_failures = 0;
        if self.tunnel_on && self.engine.is_some() {
            let _ = self.reload_engine(Egress::Tor);
            self.set_notice(
                "Psiphon did not connect through Tor; staying on the Tor egress (Psiphon off, UDP rejected)."
                    .to_string(),
                true,
            );
        } else {
            self.set_notice(
                "Psiphon did not connect through Tor; staying on the Tor egress.".to_string(),
                true,
            );
        }
        let _ = self.persisted.save(&self.cfg.state_file());
    }

    fn set_psiphon_region(&mut self, input: String) {
        let code = settings::normalize_region(&input);
        if code == self.settings.psiphon_region
            || self.busy
            || self.pending_enable.is_some()
            || self.psiphon_switch_deadline.is_some()
        {
            return;
        }
        if !self.tunnel_on || !self.settings.psiphon_enabled || self.psiphon.is_none() {
            self.settings.psiphon_region = code;
            self.save_settings();
            self.publish(true);
            return;
        }
        if !matches!(self.phase, TorPhase::Connected)
            || !tor::socks_handshake(self.cfg.socks_port, HANDSHAKE_TIMEOUT)
        {
            self.set_notice(
                "Tor must be connected before the Psiphon country can be changed.".to_string(),
                true,
            );
            return;
        }
        if !self.cfg.psiphon_exe.is_file() {
            self.set_notice(
                format!("Psiphon client not found: {}", self.cfg.psiphon_exe.display()),
                true,
            );
            return;
        }
        self.settings.psiphon_region = code;
        self.save_settings();
        // Deliberate fail-closed restart of the stack: the engine and Psiphon are
        // stopped once, then the tunnel comes back on the untouched Tor egress and
        // Psiphon starts under it; egress switches only after readiness. The kill
        // switch is never disarmed, so apps can never fall back to direct.
        if let Some(mut eng) = self.engine.take() {
            if let Some((down, up)) = eng.poll_traffic_delta() {
                if down > 0 {
                    self.counters.down.fetch_add(down, AtomicOrdering::Relaxed);
                }
                if up > 0 {
                    self.counters.up.fetch_add(up, AtomicOrdering::Relaxed);
                }
            }
            eng.stop();
        }
        self.persisted.owned_engine = None;
        self.engine_running = false;
        self.active_egress = None;
        self.clear_egress_label();
        self.stop_psiphon();
        let _ = self.persisted.save(&self.cfg.state_file());
        // TUN first on the Tor egress: a Psiphon tunnel started before the TUN
        // exists collapses when the TUN routes appear (see enable_tunnel).
        match self.respawn_engine(Egress::Tor) {
            Ok(warning) => {
                let deadline = Instant::now() + PSIPHON_ENABLE_TIMEOUT;
                match self.spawn_psiphon(deadline) {
                    Ok(_) => {
                        self.psiphon_switch_deadline = Some(deadline);
                        let mut msg = format!(
                            "Country changed to {}: tunnel restarted on Tor and Psiphon is starting… egress switches when it is ready. The kill switch stayed armed, so apps cannot connect directly.",
                            self.region_label()
                        );
                        if let Some(w) = warning {
                            msg.push(' ');
                            msg.push_str(&w);
                        }
                        self.set_notice(msg, false);
                    }
                    Err(e) => {
                        self.settings.psiphon_enabled = false;
                        self.save_settings();
                        self.set_notice(
                            format!(
                                "Country changed, but Psiphon could not start: {e}. The tunnel is back on the Tor egress."
                            ),
                            true,
                        );
                    }
                }
            }
            Err(e) => {
                self.settings.psiphon_enabled = false;
                self.save_settings();
                self.schedule_engine_retry(e);
            }
        }
        self.publish(true);
    }

    fn supervise_psiphon(&mut self, raw_phase: &TorPhase) {
        if !self.tunnel_on
            || self.engine.is_none()
            || self.busy
            || self.pending_enable.is_some()
            || self.psiphon_switch_deadline.is_some()
            || !self.settings.psiphon_enabled
        {
            return;
        }

        // Detect a Psiphon process that exited on its own.
        let mut exited = false;
        if let Some(runtime) = self.psiphon.as_mut() {
            if let Some(child) = runtime.child.as_mut() {
                if let Ok(Some(_)) = child.try_wait() {
                    runtime.child = None;
                    exited = true;
                }
            } else if !tor::pid_matches_exe(runtime.pid, &self.cfg.psiphon_exe) {
                exited = true;
            }
        }
        if exited {
            self.stop_psiphon();
            let _ = self.persisted.save(&self.cfg.state_file());
            self.set_notice(
                "Psiphon stopped unexpectedly; proxied traffic fails closed while it is restarted."
                    .to_string(),
                true,
            );
        }

        if self.psiphon.is_none() {
            if !matches!(raw_phase, TorPhase::Connected) {
                self.set_notice(
                    "Psiphon is waiting for Tor to reconnect… egress remains fail-closed.".to_string(),
                    false,
                );
                return;
            }
            if self.psiphon_restart_failures >= PSIPHON_MAX_RESTART_ATTEMPTS {
                self.psiphon_restart_failures = 0;
                self.disable_tunnel(
                    Some(
                        "Psiphon could not be restarted over Tor. Tunnel was turned off and direct networking was restored."
                            .to_string(),
                    ),
                    true,
                );
                return;
            }
            self.psiphon_restart_failures += 1;
            let deadline = Instant::now() + PSIPHON_RESTART_TIMEOUT;
            match self.spawn_psiphon(deadline) {
                Ok(_) => {
                    self.set_notice(
                        "Psiphon stopped. Restarting it over Tor… traffic fails closed until it is ready."
                            .to_string(),
                        false,
                    );
                }
                Err(e) => {
                    self.set_notice(format!("Could not restart Psiphon: {e}"), true);
                    if self.psiphon_restart_failures >= PSIPHON_MAX_RESTART_ATTEMPTS {
                        self.psiphon_restart_failures = 0;
                        self.disable_tunnel(
                            Some(
                                "Psiphon could not be restarted over Tor. Tunnel was turned off and direct networking was restored."
                                    .to_string(),
                            ),
                            true,
                        );
                    }
                }
            }
            return;
        }

        // A starting process is probed until its tunnel answers or the attempt times out.
        let now = Instant::now();
        let (state, deadline, next_probe, socks_port) = {
            let Some(ps) = self.psiphon.as_ref() else {
                return;
            };
            (ps.state, ps.deadline, ps.next_probe_at, ps.socks_port)
        };
        if state != PsiphonState::Starting {
            return;
        }
        if deadline.map_or(false, |d| now >= d) {
            self.stop_psiphon();
            let _ = self.persisted.save(&self.cfg.state_file());
            self.set_notice(
                "Psiphon did not reconnect over Tor in time; proxied traffic stays fail-closed."
                    .to_string(),
                true,
            );
            return;
        }
        if next_probe.map_or(true, |t| now >= t) {
            let ready = psiphon::tunnel_ready(socks_port, PSIPHON_PROBE_TIMEOUT);
            if let Some(ps) = self.psiphon.as_mut() {
                if ready {
                    ps.state = PsiphonState::Ready;
                    ps.deadline = None;
                    ps.next_probe_at = None;
                    self.psiphon_restart_failures = 0;
                } else {
                    ps.next_probe_at = Some(Instant::now() + PSIPHON_PROBE_INTERVAL);
                }
            }
            if ready {
                self.on_psiphon_ready();
                self.set_notice(
                    format!(
                        "Psiphon is connected through Tor again; egress Psiphon ({}).",
                        self.region_label()
                    ),
                    false,
                );
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Polling
    // -----------------------------------------------------------------------------------------

    fn tick(&mut self) {
        // 0. Persist traffic totals periodically and discover real Psiphon regions from its log.
        let now = Instant::now();
        if now.duration_since(self.last_traffic_save) >= Duration::from_secs(5) {
            self.last_traffic_save = now;
            let (down, up) = self.counters.snapshot();
            if (down, up) != self.last_saved_traffic
                && stats::save_traffic(&self.cfg.traffic_file(), down, up).is_ok()
            {
                self.last_saved_traffic = (down, up);
            }
        }
        if now.duration_since(self.last_region_scan) >= Duration::from_secs(2) {
            self.last_region_scan = now;
            self.scan_psiphon_regions();
        }

        // 1. Reap a directly spawned Tor process if it exited on its own.
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let status = status.to_string();
                    self.child = None;
                    self.on_owned_exited(Some(status));
                    return;
                }
                Ok(None) => {}
                Err(_) => {}
            }
        }

        // 2. An adopted Tor (no child handle) must still exist as the configured Tor image.
        if let Some(owned) = self.persisted.owned_tor.clone() {
            if self.child.is_none() && !tor::pid_matches_exe(owned.pid, &self.cfg.tor_exe) {
                self.on_owned_exited(None);
                return;
            }
        }

        // 3. Probe Tor.
        self.external_active = false;
        self.external_pid = None;
        let raw_phase = if let Some(owned) = self.persisted.owned_tor.clone() {
            self.probe_owned(&owned)
        } else {
            self.probe_external()
        };

        // 4. A live connection clears a latched startup failure.
        if matches!(raw_phase, TorPhase::Connected) {
            self.fatal = None;
        }

        // 5. Drive pending Psiphon readiness, an active Psiphon switch, or supervision.
        if self.pending_enable.is_some() {
            self.progress_pending_enable();
        } else if self.psiphon_switch_deadline.is_some() {
            self.progress_psiphon_switch();
        } else {
            self.supervise_psiphon(&raw_phase);
        }

        // 6. Engine health, crash recovery (fail-closed kill switch stays armed) and stats.
        //    Tor outages never disable the tunnel; proxied connections simply fail until Tor is
        //    back (the kill switch keeps everything non-proxied fail-closed).
        if self.tunnel_on {
            let now = Instant::now();
            if self.engine.is_some()
                && now.duration_since(self.last_engine_health) >= ENGINE_HEALTH_INTERVAL
            {
                self.last_engine_health = now;
                let health = self.engine.as_mut().map(|e| e.health());
                match health {
                    Some(Health::Running) => {
                        self.engine_running = true;
                        if let Some(eng) = self.engine.as_ref() {
                            if let Some(eg) = eng.active_egress() {
                                self.active_egress = Some(eg);
                            }
                        }
                    }
                    Some(Health::Crashed(reason)) => {
                        // Ownership is proven (spawned or API-adopted); stop leftovers safely but
                        // keep the kill switch armed.
                        let preexisting = self
                            .engine
                            .as_ref()
                            .map_or(false, |e| e.auto_rule_preexisting());
                        if let Some(mut eng) = self.engine.take() {
                            eng.stop();
                        }
                        self.engine_rule_preexisting = preexisting;
                        self.engine_running = false;
                        self.persisted.owned_engine = None;
                        let _ = self.persisted.save(&self.cfg.state_file());
                        self.active_egress = None;
                        self.engine_error = Some(reason.clone());
                        self.engine_restart_attempts = 0;
                        self.engine_restart_at = Some(Instant::now() + Duration::from_millis(200));
                        self.set_notice(
                            format!(
                                "Mihomo engine stopped unexpectedly: {reason}. The fail-closed kill switch remains armed; restarting engine…"
                            ),
                            true,
                        );
                    }
                    None => {}
                }
            }
            if self.engine.is_none() && self.kill_switch.as_ref().map_or(false, |k| k.is_armed()) {
                let due = self
                    .engine_restart_at
                    .map_or(true, |t| Instant::now() >= t);
                if due && self.pending_enable.is_none() && !self.busy {
                    self.engine_restart_at = None;
                    self.restart_engine_after_crash();
                }
            }
            if self.engine.is_some()
                && Instant::now().duration_since(self.last_traffic_poll) >= TRAFFIC_POLL_INTERVAL
            {
                self.last_traffic_poll = Instant::now();
                self.poll_engine_traffic();
            }
            // Periodic per-process traffic report (helps spot what eats bandwidth).
            if self.engine.is_some()
                && Instant::now().duration_since(self.last_consumer_report)
                    >= Duration::from_secs(60)
            {
                self.last_consumer_report = Instant::now();
                if let Some(list) = self.engine.as_mut().and_then(|e| e.top_consumers(6)) {
                    if !list.is_empty() {
                        let text = list
                            .iter()
                            .map(|(name, down, up)| {
                                format!(
                                    "{name} ↓{} ↑{}",
                                    stats::format_bytes(*down),
                                    stats::format_bytes(*up)
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(" · ");
                        alog!("traffic top (open connections): {text}");
                    }
                }
            }
        } else {
            self.engine_running = false;
        }

        // 7. Derive the displayed phase.
        let previous_phase = self.phase.clone();
        self.phase = if self.persisted.owned_tor.is_none() {
            match &self.fatal {
                Some(message) => TorPhase::Error(message.clone()),
                None => raw_phase,
            }
        } else {
            raw_phase
        };
        if self.tunnel_on
            && matches!(
                previous_phase,
                TorPhase::Connected | TorPhase::Reconnecting { .. }
            )
            && matches!(self.phase, TorPhase::Stopped)
        {
            self.set_notice(
                "Tor is no longer running. The tunnel stays ON and fail-closed: proxied connections fail until Tor is started again."
                    .to_string(),
                true,
            );
        }

        // 8. Refresh the egress IP label shown inside the status circle.
        self.poll_egress_probe();
    }

    fn probe_owned(&mut self, owned: &OwnedTor) -> TorPhase {
        if self.owned_connected {
            let now = Instant::now();
            if self.owned_next_handshake.map_or(true, |t| now >= t) {
                let ok = tor::socks_handshake(self.cfg.socks_port, HANDSHAKE_TIMEOUT);
                let done = Instant::now();
                self.owned_next_handshake = Some(done + HANDSHAKE_INTERVAL);
                if ok {
                    self.owned_last_answer = Some(done);
                }
            }
            let answered_recently = self
                .owned_last_answer
                .map_or(false, |t| now.duration_since(t) < RECONNECT_GRACE);
            if answered_recently {
                return TorPhase::Connected;
            }
            self.owned_connected = false;
            self.owned_next_handshake = None;
            self.last_bootstrap_query = None;
            self.last_bootstrap_result = None;
            self.socks_loss_deadline = Some(now);
        }

        let now = Instant::now();
        let due = self
            .last_bootstrap_query
            .map_or(true, |at| now >= at + BOOTSTRAP_QUERY_INTERVAL);
        if due {
            let result =
                tor::query_bootstrap(owned.control_port, &owned.cookie_path, CONTROL_TIMEOUT);
            self.last_bootstrap_query = Some(Instant::now());
            self.last_bootstrap_result = Some(result);
        }
        let result = match self.last_bootstrap_result.clone() {
            Some(result) => result,
            None => Err("no bootstrap query has been made yet".to_string()),
        };

        let now = Instant::now();
        match result {
            Ok(info) if info.progress >= 100 => {
                self.control_fail_since = None;
                let now = Instant::now();
                if tor::socks_handshake(self.cfg.socks_port, HANDSHAKE_TIMEOUT) {
                    self.owned_connected = true;
                    self.owned_ever_connected = true;
                    self.owned_last_answer = Some(Instant::now());
                    self.owned_next_handshake = None;
                    self.socks_loss_deadline = None;
                    self.bootstrap_timed_out = false;
                    self.start_deadline = None;
                    self.control_grace_until = None;
                    return TorPhase::Connected;
                }
                let since = *self.socks_loss_deadline.get_or_insert(now);
                if now.duration_since(since) >= SOCKS_LOSS_GRACE {
                    TorPhase::Error(format!(
                        "Tor is running (PID {}) and reports 100%, but its SOCKS port 127.0.0.1:{} is not answering. Click the circle to stop it, then try again.",
                        owned.pid, self.cfg.socks_port
                    ))
                } else {
                    TorPhase::Reconnecting { progress: Some(100) }
                }
            }
            Ok(info) => {
                self.control_fail_since = None;
                self.socks_loss_deadline = None;
                if self.bootstrap_timed_out {
                    return TorPhase::Error(self.bootstrap_timeout_message(Some(info.progress)));
                }
                if let Some(deadline) = self.start_deadline {
                    if now >= deadline {
                        self.bootstrap_timed_out = true;
                        return TorPhase::Error(self.bootstrap_timeout_message(Some(info.progress)));
                    }
                }
                if self.owned_ever_connected {
                    TorPhase::Reconnecting {
                        progress: Some(info.progress),
                    }
                } else {
                    TorPhase::Connecting {
                        progress: Some(info.progress),
                    }
                }
            }
            Err(err) => {
                let since = *self.control_fail_since.get_or_insert(now);
                let grace = *self.control_grace_until.get_or_insert(now + CONTROL_GRACE);
                if now < grace && self.start_deadline.is_some() {
                    TorPhase::Connecting { progress: None }
                } else if self.bootstrap_timed_out {
                    TorPhase::Error(self.bootstrap_timeout_message(None))
                } else if now.duration_since(since) < CONTROL_LOSS_GRACE {
                    if self.owned_ever_connected {
                        TorPhase::Reconnecting { progress: None }
                    } else {
                        TorPhase::Connecting { progress: None }
                    }
                } else if self.start_deadline.map_or(false, |d| now >= d) {
                    self.bootstrap_timed_out = true;
                    TorPhase::Error(self.bootstrap_timeout_message(None))
                } else {
                    TorPhase::Error(format!(
                        "Tor is running (PID {}) but its control port is not responding: {err}",
                        owned.pid
                    ))
                }
            }
        }
    }

    fn bootstrap_timeout_message(&self, progress: Option<u8>) -> String {
        let stuck = progress
            .map(|p| format!(" (stuck at {p}%)"))
            .unwrap_or_default();
        format!(
            "Tor did not finish connecting within {}s{stuck}. Click the circle to stop it, then try again.",
            BOOTSTRAP_TIMEOUT.as_secs()
        )
    }

    fn probe_external(&mut self) -> TorPhase {
        let now = Instant::now();
        let mut newly_detected = false;
        if self.ext_next_handshake.map_or(true, |t| now >= t) {
            let ok = tor::socks_handshake(self.cfg.socks_port, HANDSHAKE_TIMEOUT);
            let done = Instant::now();
            self.ext_next_handshake = Some(done + HANDSHAKE_INTERVAL);
            if ok {
                let verified_pid = tor::pids_listening_on(self.cfg.socks_port)
                    .into_iter()
                    .find(|pid| tor::pid_matches_exe(*pid, &self.cfg.tor_exe))
                    .or_else(|| {
                        tor::find_processes_by_exe(&self.cfg.tor_exe)
                            .into_iter()
                            .next()
                    });
                if let Some(pid) = verified_pid {
                    self.ext_handshake_ok = true;
                    newly_detected = self.ext_last_answer.is_none();
                    self.ext_last_answer = Some(done);
                    self.external_active = true;
                    self.external_pid = Some(pid);
                } else {
                    // Some other process answers on the SOCKS port (for example a different Tor
                    // installation). It is not the Tor executable this app manages, so it must
                    // never be reported as connected or adopted as an external instance.
                    self.ext_handshake_ok = false;
                    self.ext_last_answer = None;
                    self.external_active = false;
                    self.external_pid = None;
                    self.ext_ready = false;
                    self.ext_ever_ready = false;
                    self.ext_ready_fail_streak = 0;
                    self.ext_next_ready = None;
                    return TorPhase::Stopped;
                }
            } else {
                self.ext_handshake_ok = false;
            }
        }

        let present = self.ext_last_answer.map_or(false, |t| {
            Instant::now().duration_since(t) < EXTERNAL_GONE_GRACE || self.ext_handshake_ok
        });
        if !present {
            self.reset_external();
            return TorPhase::Stopped;
        }
        self.external_active = true;
        if self.external_pid.is_none() && self.ext_handshake_ok {
            self.external_pid = tor::pids_listening_on(self.cfg.socks_port)
                .into_iter()
                .find(|pid| tor::pid_matches_exe(*pid, &self.cfg.tor_exe))
                .or_else(|| {
                    tor::find_processes_by_exe(&self.cfg.tor_exe)
                        .into_iter()
                        .next()
                });
        }

        if newly_detected {
            self.ext_next_ready = Some(Instant::now());
            return TorPhase::Connecting { progress: None };
        }

        let now = Instant::now();
        let answering = self.ext_handshake_ok
            || self
                .ext_last_answer
                .map_or(false, |t| now.duration_since(t) < RECONNECT_GRACE);
        if answering && self.ext_next_ready.map_or(true, |t| now >= t) {
            let ok = tor::socks_probe_ready(self.cfg.socks_port, EXTERNAL_PROBE_TIMEOUT);
            let done = Instant::now();
            if ok {
                self.ext_ready = true;
                self.ext_ever_ready = true;
                self.ext_ready_fail_streak = 0;
                self.ext_last_answer = Some(done);
                self.ext_next_ready = Some(done + EXTERNAL_PROBE_TTL);
            } else {
                self.ext_ready_fail_streak = self.ext_ready_fail_streak.saturating_add(1);
                if self.ext_ready_fail_streak >= 2 {
                    self.ext_ready = false;
                }
                self.ext_next_ready = Some(done + EXTERNAL_PROBE_RETRY);
            }
            self.ext_next_handshake = Some(done + HANDSHAKE_INTERVAL);
        }

        let now = Instant::now();
        let answering_recently = self
            .ext_last_answer
            .map_or(false, |t| now.duration_since(t) < RECONNECT_GRACE);
        if !answering_recently {
            TorPhase::Reconnecting { progress: None }
        } else if self.ext_ready {
            TorPhase::Connected
        } else if self.ext_ever_ready {
            TorPhase::Reconnecting { progress: None }
        } else {
            TorPhase::Connecting { progress: None }
        }
    }

    fn on_owned_exited(&mut self, status: Option<String>) {
        self.child = None;
        self.persisted.owned_tor = None;
        self.bootstrap_timed_out = false;
        self.start_deadline = None;
        self.control_grace_until = None;
        self.reset_owned_probe();
        let _ = self.persisted.save(&self.cfg.state_file());

        let message = match status {
            Some(status) => format!(
                "Tor exited unexpectedly ({status}). It may be unable to bind its SOCKS port, or its data directory may already be in use."
            ),
            None => "The Tor process started by this app is no longer running.".to_string(),
        };
        self.fatal = Some(message);

        if self.pending_enable.is_some() {
            self.fail_pending_enable("Tor stopped before the tunnel could be enabled.");
        }
        if self.tunnel_on {
            // Fail-closed policy: never restore direct networking on a Tor outage. The engine and
            // kill switch stay active; proxied connections fail until Tor is running again.
            self.set_notice(
                "Tor stopped unexpectedly. The tunnel stays ON and fail-closed: proxied connections fail until Tor is started again."
                    .to_string(),
                true,
            );
        }
    }

    // -----------------------------------------------------------------------------------------
    // Shutdown and publishing
    // -----------------------------------------------------------------------------------------

    fn shutdown_cleanup(&mut self) {
        // Stop the engine first (while the kill switch is still armed), then remove the kill
        // switch so direct networking is restored only during a deliberate shutdown.
        if self.tunnel_on
            || self.engine.is_some()
            || self.kill_switch.is_some()
            || self.pending_enable.is_some()
        {
            self.disable_tunnel(None, false);
        }
        self.kill_switch = None;
        self.pending_enable = None;
        self.stop_psiphon();
        self.busy = false;
        self.psiphon_switch_deadline = None;

        // Legacy snapshot safety net (normally handled at startup).
        if let Some(snapshot) = self.persisted.proxy_snapshot.clone() {
            let applied = self
                .persisted
                .applied_proxy_server
                .clone()
                .unwrap_or_default();
            if winproxy::read_current()
                .map(|current| winproxy::applied_matches(&current, &applied))
                .unwrap_or(false)
                && winproxy::restore(&snapshot).is_ok()
            {
                self.persisted.proxy_snapshot = None;
                self.persisted.applied_proxy_server = None;
            }
        }

        if self.persisted.owned_tor.is_some() {
            let _ = self.graceful_stop_owned(Duration::from_secs(4), Duration::from_secs(10));
        }
        let (down, up) = self.counters.snapshot();
        let _ = stats::save_traffic(&self.cfg.traffic_file(), down, up);
        let _ = self.persisted.save(&self.cfg.state_file());
    }

    fn region_label(&self) -> String {
        if self.settings.psiphon_region.is_empty() {
            "Auto".to_string()
        } else {
            self.settings.psiphon_region.clone()
        }
    }

    fn scan_psiphon_regions(&mut self) {
        let mut regions = psiphon::scan_regions(&self.cfg.psiphon_log_file());
        if self.settings.psiphon_region.len() == 2 {
            regions.push(self.settings.psiphon_region.clone());
        }
        let before = self.settings.known_regions.len();
        let mut changed = false;
        for code in regions {
            if !self.settings.known_regions.contains(&code) {
                self.settings.known_regions.push(code);
                changed = true;
            }
        }
        if changed {
            self.settings.known_regions.sort();
            self.settings.known_regions.dedup();
            if self.settings.known_regions.len() != before {
                self.save_settings();
            }
        }
    }

    fn phase_code(&self) -> u8 {
        match &self.phase {
            TorPhase::Stopped => 0,
            TorPhase::Connecting { .. } => 1,
            TorPhase::Connected => 2,
            TorPhase::Stopping => 3,
            TorPhase::Error(_) => 4,
            TorPhase::Reconnecting { .. } => 5,
        }
    }

    fn build_view(&self) -> ViewState {
        let engine_restarting = self.tunnel_on && self.engine.is_none();
        ViewState {
            phase: self.phase.clone(),
            owned: self.persisted.owned_tor.is_some(),
            external: self.external_active,
            external_pid: self.external_pid,
            tunnel_on: self.tunnel_on,
            tunnel_pending: self.pending_enable.is_some(),
            psiphon_enabled: self.settings.psiphon_enabled,
            psiphon_region: self.settings.psiphon_region.clone(),
            psiphon_regions: self.settings.known_regions.clone(),
            psiphon_switching: self.psiphon_switch_deadline.is_some(),
            engine_running: self.tunnel_on && self.engine.is_some() && self.engine_running,
            engine_restarting,
            kill_switch_armed: self.kill_switch.as_ref().map_or(false, |k| k.is_armed()),
            active_egress: self.active_egress.map(|e| e.proxy_name().to_string()),
            engine_error: self.engine_error.clone(),
            excluded_apps: self.settings.excluded_apps.clone(),
            tor_apps: self.settings.tor_apps.clone(),
            direct_domains: self.settings.direct_domains.clone(),
            block_domains: self.settings.block_domains.clone(),
            default_tunnel: self.settings.default_tunnel,
            language: self.settings.language.clone(),
            egress_ip: self.egress_ip.clone(),
            egress_cc: self.egress_cc.clone(),
            busy: self.busy,
            notice: self.notice.clone(),
            socks_port: self.cfg.socks_port,
        }
    }

    fn set_notice(&mut self, text: String, error: bool) {
        self.notice = Some(Notice { text, error });
    }

    fn publish(&mut self, force: bool) {
        self.tray
            .set_tunnel(self.tunnel_on || self.pending_enable.is_some());
        self.tray.set_psiphon(self.settings.psiphon_enabled);
        self.tray.set_tor(
            self.phase_code(),
            self.persisted.owned_tor.is_some(),
            self.external_active,
        );
        self.tray.set_busy(self.busy);
        self.tray
            .set_language(self.settings.language == "fa");
        let view = self.build_view();
        if force || self.last_view.as_ref() != Some(&view) {
            self.last_view = Some(view.clone());
            if self.tx.send(view).is_ok() {
                self.ctx.request_repaint();
            }
        }
    }
}

impl Health {
    fn is_running(&self) -> bool {
        matches!(self, Health::Running)
    }
}

// Keep the unused import warning for `engine` module helpers referenced in docs/tests.
#[allow(dead_code)]
fn _engine_module_anchor() {
    let _ = engine::DEFAULT_TUN_NAME;
}
