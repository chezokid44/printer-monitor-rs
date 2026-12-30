//! The web dashboard: login (admin/manager-created accounts only, no public
//! sign-up -- mirrors the Django version's "admin creates accounts"
//! choice), a fleet-overview dashboard with charts, a per-printer report
//! page (on-screen + downloadable CSV), and manager-only pages to add a
//! printer, an SNMP credential profile, or a user. There is no Django-admin
//! equivalent here, so "add SNMP profile" and "add user" are new pages that
//! didn't exist in the Python version (which used `/admin/` for both).
//!
//! Sessions are a signed cookie holding the user's id (via
//! `axum-extra`'s `SignedCookieJar`) -- there is no CSRF token implemented
//! (the Django version relies on Django's built-in middleware for this);
//! the session cookie defaults to `SameSite=Lax`, which blocks the classic
//! cross-site form-post CSRF pattern, but a real CSRF token would be a
//! worthwhile follow-up hardening pass. See the README.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use axum_extra::extract::cookie::{Cookie, Key, SameSite, SignedCookieJar};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Deserialize;

use crate::crypto;
use crate::db::{Db, DbError, DELETED_PRINTER_RETENTION_DAYS};
use crate::discover::SiteScans;
use crate::details::{self, PrinterDetails};
use crate::models::{
    LogLevel, LogSource, NewLogEntry, PollResult, Printer, PrinterInput, Role, Site, SnmpCredentialProfile, SnmpVersionChoice, User,
};
use crate::poll::{self, PollingConfig};

const LOW_SUPPLY_THRESHOLD: f64 = 15.0;
const UPTIME_TREND_DAYS: i64 = 14;
const MAX_FLEET_SUPPLY_CHART_PRINTERS: usize = 30;

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Db>,
    pub cookie_key: Key,
    /// Printers with a "Scan now" in progress, so repeated clicks don't pile up.
    pub scanning: Arc<Mutex<HashSet<i64>>>,
    pub site_scans: SiteScans,
}

impl axum::extract::FromRef<AppState> for Key {
    fn from_ref(state: &AppState) -> Key {
        state.cookie_key.clone()
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/login", get(login_get).post(login_post))
        .route("/logout", post(logout_post))
        .route("/", get(dashboard))
        .route("/tree", get(tree))
        .route("/static/chart-4.4.4.umd.js", get(chart_js))
        .route("/printers/add", get(add_printer_get).post(add_printer_post))
        .route("/printers/deleted", get(deleted_printers_get))
        .route("/printers/:id/edit", get(edit_printer_get).post(edit_printer_post))
        .route("/printers/:id/delete", post(delete_printer_post))
        .route("/printers/:id/scan", post(scan_printer_post))
        .route("/printers/:id/restore", post(restore_printer_post))
        .route("/printers/:id", get(printer_report))
        .route("/printers/:id/report.csv", get(printer_report_csv))
        .route("/snmp-profiles/add", get(add_snmp_profile_get).post(add_snmp_profile_post))
        .route("/users/add", get(add_user_get).post(add_user_post))
        .route("/settings", get(settings_get))
        .route("/settings/schedule", post(schedule_post))
        .route("/settings/snmp", post(default_community_post))
        .route("/settings/subnet-scans", post(subnet_scans_post))
        .route("/logs", get(logs_get))
        .route("/logs/retention", post(logs_retention_post))
        .route("/logs/stream", get(logs_stream))
        .merge(crate::web_sites::routes())
        .with_state(state)
}

pub(crate) async fn current_user(state: &AppState, jar: &SignedCookieJar) -> Option<User> {
    let cookie = jar.get("session")?;
    let user_id: i64 = cookie.value().parse().ok()?;
    state.db.get_user_by_id(user_id).await.ok().flatten()
}

fn safe_redirect_target(next: &str) -> &str {
    if next.starts_with('/') && !next.starts_with("//") {
        next
    } else {
        "/"
    }
}

/// JSON for a `<script type="application/json">` block, where the templates
/// must output it with `|safe`: browsers don't decode HTML entities inside
/// `<script>`, so normal escaping would break the JSON. Instead, the
/// characters that could end the block early become JSON escapes (printer and
/// supply names can contain anything).
fn script_json(value: &impl serde::Serialize) -> String {
    serde_json::to_string(value)
        .unwrap_or_else(|_| "null".to_string())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

/// Chart.js, built in so charts work on networks without internet access. The
/// version is in the URL, so browsers can cache it for good.
async fn chart_js() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8"), (header::CACHE_CONTROL, "public, max-age=31536000, immutable")],
        include_str!("../static/chart-4.4.4.umd.js"),
    )
}

pub(crate) fn fmt_ts(t: &DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M").to_string()
}

// -----------------------------------------------------------------------
// Login / logout
// -----------------------------------------------------------------------

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    error: Option<String>,
    next: String,
    username_value: String,
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    #[serde(default)]
    next: String,
}

async fn login_get(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    if current_user(&state, &jar).await.is_some() {
        return Redirect::to("/").into_response();
    }
    LoginTemplate { current_username: None, can_manage: false, can_edit_printers: false, error: None, next: String::new(), username_value: String::new() }
        .into_response()
}

async fn login_post(State(state): State<AppState>, jar: SignedCookieJar, Form(body): Form<LoginForm>) -> Response {
    let username = body.username.trim().to_string();
    let user = state.db.get_user_by_username(&username).await.ok().flatten();
    let ok = match &user {
        Some(u) => crypto::verify_password(&body.password, &u.password_hash).unwrap_or(false),
        None => false,
    };
    if !ok {
        return LoginTemplate {
            current_username: None,
            can_manage: false,
            can_edit_printers: false,
            error: Some("Incorrect username or password.".to_string()),
            next: body.next,
            username_value: username,
        }
        .into_response();
    }
    let user = user.expect("checked Some above");
    // SameSite=Lax is this app's only CSRF mitigation (see README), so set
    // it explicitly rather than relying on browser defaults.
    let cookie = Cookie::build(("session", user.id.to_string())).path("/").http_only(true).same_site(SameSite::Lax).build();
    let jar = jar.add(cookie);
    (jar, Redirect::to(safe_redirect_target(&body.next))).into_response()
}

async fn logout_post(jar: SignedCookieJar) -> Response {
    let jar = jar.remove(Cookie::build("session").path("/"));
    (jar, Redirect::to("/login")).into_response()
}

// -----------------------------------------------------------------------
// Dashboard
// -----------------------------------------------------------------------

pub(crate) struct PrinterRow {
    pub(crate) id: i64,
    pub(crate) name: String,
    pub(crate) ip_address: String,
    pub(crate) location: String,
    pub(crate) status_label: String, // "never" | "online" | "offline"
    pub(crate) status_message: Option<String>,
    pub(crate) last_polled: Option<String>,
}

struct LowSupplyRow {
    printer_id: i64,
    printer_name: String,
    supply_label: String,
    level_percent: String,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    total: usize,
    online: usize,
    offline: usize,
    low_supply_threshold: f64,
    low_supplies: Vec<LowSupplyRow>,
    groups: Vec<PrinterGroup>,
    has_uptime_data: bool,
    has_supply_data: bool,
    uptime_labels_json: String,
    uptime_values_json: String,
    lowest_supply_labels_json: String,
    lowest_supply_values_json: String,
    low_supply_threshold_json: String,
}

async fn dashboard(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    let Some(user) = current_user(&state, &jar).await else {
        return Redirect::to("/login").into_response();
    };
    let db = &state.db;

    let printers = match db.list_printers(true, None).await {
        Ok(p) => p,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let latest = match db.latest_polls_by_printer().await {
        Ok(l) => l,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };

    let sites = match db.list_sites().await {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };

    let total = printers.len();
    let polled = printers.iter().filter_map(|p| latest.get(&p.id));
    let (online, offline): (Vec<_>, Vec<_>) = polled.partition(|poll| poll.online);
    let (online, offline) = (online.len(), offline.len());

    let latest_poll_ids: Vec<i64> = latest.values().map(|p| p.id).collect();
    let poll_to_printer: HashMap<i64, i64> = latest.iter().map(|(printer_id, poll)| (poll.id, *printer_id)).collect();
    let printer_name_by_id: HashMap<i64, String> = printers.iter().map(|p| (p.id, p.name.clone())).collect();

    let low_supplies = match db.low_supplies(&latest_poll_ids, LOW_SUPPLY_THRESHOLD).await {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let low_supply_rows: Vec<LowSupplyRow> = low_supplies
        .iter()
        .filter_map(|s| {
            let printer_id = *poll_to_printer.get(&s.poll_result_id)?;
            let printer_name = printer_name_by_id.get(&printer_id)?.clone();
            let supply_label = if !s.name.is_empty() {
                s.name.clone()
            } else if !s.colorant.is_empty() {
                s.colorant.clone()
            } else {
                "supply".to_string()
            };
            Some(LowSupplyRow {
                printer_id,
                printer_name,
                supply_label,
                level_percent: format!("{:.1}", s.level_percent.unwrap_or(0.0)),
            })
        })
        .collect();

    let since = Utc::now() - ChronoDuration::days(UPTIME_TREND_DAYS);
    let daily = match db.daily_uptime_trend(since).await {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let uptime_labels: Vec<String> = daily.iter().map(|(day, _, _)| day.clone()).collect();
    let uptime_values: Vec<f64> = daily
        .iter()
        .map(|(_, total, online)| if *total > 0 { (1000.0 * *online as f64 / *total as f64).round() / 10.0 } else { 0.0 })
        .collect();

    let mut lowest_supply_labels = Vec::new();
    let mut lowest_supply_values = Vec::new();
    if !latest_poll_ids.is_empty() {
        let all_supplies = match db.supply_levels_for_polls(&latest_poll_ids).await {
            Ok(v) => v,
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
        };
        let mut worst_per_poll: HashMap<i64, f64> = HashMap::new();
        for s in &all_supplies {
            if let Some(pct) = s.level_percent {
                worst_per_poll.entry(s.poll_result_id).and_modify(|cur| *cur = cur.min(pct)).or_insert(pct);
            }
        }
        let mut rows: Vec<(String, f64)> = latest
            .values()
            .filter_map(|poll| {
                let worst = *worst_per_poll.get(&poll.id)?;
                let name = printer_name_by_id.get(poll_to_printer.get(&poll.id)?)?.clone();
                Some((name, worst))
            })
            .collect();
        rows.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        rows.truncate(MAX_FLEET_SUPPLY_CHART_PRINTERS);
        lowest_supply_labels = rows.iter().map(|(n, _)| n.clone()).collect();
        lowest_supply_values = rows.iter().map(|(_, v)| *v).collect();
    }

    DashboardTemplate {
        current_username: Some(user.username.clone()),
        can_manage: user.role.is_manager(),
        can_edit_printers: user.role.can_edit_printers(),
        total,
        online,
        offline,
        low_supply_threshold: LOW_SUPPLY_THRESHOLD,
        low_supplies: low_supply_rows,
        groups: group_by_site(&printers, &latest, sites).into_iter().filter(|g| !g.printers.is_empty()).collect(),
        has_uptime_data: !uptime_labels.is_empty(),
        has_supply_data: !lowest_supply_labels.is_empty(),
        uptime_labels_json: script_json(&uptime_labels),
        uptime_values_json: script_json(&uptime_values),
        lowest_supply_labels_json: script_json(&lowest_supply_labels),
        lowest_supply_values_json: script_json(&lowest_supply_values),
        low_supply_threshold_json: script_json(&LOW_SUPPLY_THRESHOLD),
    }
    .into_response()
}

// -----------------------------------------------------------------------
// Printer report (on-screen + CSV)
// -----------------------------------------------------------------------

struct PollRow {
    polled_at: String,
    online: bool,
    status_message: String,
    connectivity_label: String,
    snmp_cell: String,
    ipp_cell: String,
}

#[derive(Template)]
#[template(path = "printer_report.html")]
struct PrinterReportTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    printer_name: String,
    printer_ip: String,
    printer_location: String,
    site_name: Option<String>,
    added_by_username: Option<String>,
    total_polls: i64,
    uptime_pct: Option<String>,
    printer_id: i64,
    polls: Vec<PollRow>,
    has_chart_data: bool,
    chart_data_json: String,
    /// Whether this printer is currently in the trash (see "Deleting a
    /// printer" in the README) -- when true, the template shows a notice
    /// plus a Restore button instead of the usual Edit/Delete buttons.
    is_deleted: bool,
    deleted_at_display: Option<String>,
    purge_at_display: Option<String>,
    scan_notice: Option<&'static str>,
    details: Option<DetailsView>,
}

/// The collapsed "Printer details" section.
struct DetailsView {
    /// When these were read -- not necessarily the latest poll, if that failed.
    as_of: String,
    make: String,
    model: String,
    serial: String,
    uptime: String,
    display: String,
    problems: Vec<String>,
    supplies: Vec<SupplyView>,
    trays: Vec<TrayView>,
}

struct SupplyView {
    name: String,
    level: String,
    low: bool,
}

struct TrayView {
    name: String,
    media: String,
    level: String,
    empty: bool,
    fault: bool,
}

async fn load_details(db: &Db, printer_id: i64) -> Result<Option<DetailsView>, DbError> {
    let Some(poll) = db.last_answered_poll(printer_id).await? else { return Ok(None) };
    let d = PrinterDetails::from_raw(poll.raw_snmp.as_ref()).or(PrinterDetails::from_raw(poll.raw_ipp.as_ref()));
    let supplies = db.supplies_for_poll_ids(&[poll.id]).await?.remove(&poll.id).unwrap_or_default();
    Ok(Some(DetailsView {
        as_of: format!("{} UTC", fmt_ts(&poll.polled_at)),
        make: d.make,
        model: d.model,
        serial: d.serial,
        uptime: d.uptime_secs.map(details::uptime_text).unwrap_or_default(),
        display: d.display,
        problems: d.problems,
        supplies: supplies
            .into_iter()
            .map(|s| SupplyView {
                level: match (s.level_percent, s.current_level) {
                    (Some(pct), _) => format!("{pct:.0}%"),
                    (None, Some(-3)) => "Some left (amount not reported)".to_string(),
                    _ => "Not reported".to_string(),
                },
                low: s.level_percent.is_some_and(|pct| pct < LOW_SUPPLY_THRESHOLD),
                name: if !s.name.is_empty() {
                    s.name
                } else if !s.colorant.is_empty() {
                    s.colorant
                } else {
                    format!("Supply {}", s.index)
                },
            })
            .collect(),
        trays: d
            .trays
            .iter()
            .map(|t| TrayView { name: t.name.clone(), media: t.media.clone(), level: t.level_text(), empty: t.is_empty(), fault: t.fault })
            .collect(),
    }))
}

#[derive(Deserialize, Default)]
struct ReportQuery {
    /// Set by the redirect after "Scan now".
    #[serde(default)]
    scan: String,
}

fn poll_cell(attempted: bool, success: bool, error: &str) -> String {
    if !attempted {
        "-".to_string()
    } else if success {
        "ok".to_string()
    } else if !error.is_empty() {
        error.to_string()
    } else {
        "failed".to_string()
    }
}

async fn printer_report(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>, Query(q): Query<ReportQuery>) -> Response {
    let Some(user) = current_user(&state, &jar).await else {
        return Redirect::to("/login").into_response();
    };
    let db = &state.db;

    let printer = match db.get_printer(id).await {
        Ok(Some(p)) => p,
        Ok(None) => return (StatusCode::NOT_FOUND, "printer not found").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let details = match load_details(db, id).await {
        Ok(d) => d,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let is_deleted = printer.is_deleted();
    let deleted_at_display = printer.deleted_at.map(|t| fmt_ts(&t));
    let purge_at_display = printer.deleted_at.map(|t| fmt_ts(&(t + ChronoDuration::days(DELETED_PRINTER_RETENTION_DAYS))));

    let polls = match db.printer_poll_history(id, 100).await {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let (total_polls, online_polls) = match db.printer_poll_counts(id).await {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let uptime_pct = if total_polls > 0 { Some(format!("{:.1}", 100.0 * online_polls as f64 / total_polls as f64)) } else { None };

    let site_name = match printer.site_id {
        Some(site_id) => db.get_site(site_id).await.ok().flatten().map(|s| s.name),
        None => None,
    };

    let added_by_username = match printer.added_by_id {
        Some(uid) => db.get_user_by_id(uid).await.ok().flatten().map(|u| u.username),
        None => None,
    };

    let supply_series = match db.supply_time_series(id, 5000).await {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let mut timestamps: Vec<DateTime<Utc>> = supply_series.iter().map(|(t, _)| *t).collect();
    timestamps.sort();
    timestamps.dedup();
    let ts_index: HashMap<DateTime<Utc>, usize> = timestamps.iter().enumerate().map(|(i, t)| (*t, i)).collect();
    let mut series: HashMap<String, Vec<Option<f64>>> = HashMap::new();
    for (t, s) in &supply_series {
        let key = if !s.name.is_empty() {
            s.name.clone()
        } else if !s.colorant.is_empty() {
            s.colorant.clone()
        } else {
            format!("supply-{}", s.index)
        };
        let arr = series.entry(key).or_insert_with(|| vec![None; timestamps.len()]);
        if let Some(&idx) = ts_index.get(t) {
            arr[idx] = s.level_percent;
        }
    }
    let labels: Vec<String> = timestamps.iter().map(fmt_ts).collect();
    let chart_data = serde_json::json!({ "labels": labels, "series": series });

    let poll_rows: Vec<PollRow> = polls
        .iter()
        .map(|p| PollRow {
            polled_at: fmt_ts(&p.polled_at),
            online: p.online,
            status_message: p.status_message.clone(),
            connectivity_label: p.connectivity_method.label().to_string(),
            snmp_cell: poll_cell(p.snmp_attempted, p.snmp_success, &p.snmp_error),
            ipp_cell: poll_cell(p.ipp_attempted, p.ipp_success, &p.ipp_error),
        })
        .collect();

    PrinterReportTemplate {
        current_username: Some(user.username),
        can_manage: user.role.is_manager(),
        can_edit_printers: user.role.can_edit_printers(),
        printer_name: printer.name,
        printer_ip: printer.ip_address,
        printer_location: printer.location,
        site_name,
        added_by_username,
        total_polls,
        uptime_pct,
        printer_id: id,
        polls: poll_rows,
        has_chart_data: !timestamps.is_empty(),
        chart_data_json: script_json(&chart_data),
        is_deleted,
        deleted_at_display,
        purge_at_display,
        details,
        scan_notice: match q.scan.as_str() {
            "done" => Some("Scan finished. The newest entry under Recent polls shows the result."),
            "busy" => Some("A scan of this printer is already running. Refresh in a few seconds to see the result."),
            _ => None,
        },
    }
    .into_response()
}

async fn printer_report_csv(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    if current_user(&state, &jar).await.is_none() {
        return Redirect::to("/login").into_response();
    }
    let db = &state.db;

    let printer = match db.get_printer(id).await {
        Ok(Some(p)) => p,
        Ok(None) => return (StatusCode::NOT_FOUND, "printer not found").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let polls = match db.printer_poll_history(id, 1000).await {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let poll_ids: Vec<i64> = polls.iter().map(|p| p.id).collect();
    let supplies_by_poll = match db.supplies_for_poll_ids(&poll_ids).await {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };

    let mut writer = csv::Writer::from_writer(Vec::new());
    let header = [
        "polled_at", "online", "connectivity_method", "status_code", "status_message", "snmp_success", "snmp_error",
        "ipp_success", "ipp_error", "supply_name", "supply_colorant", "current_level", "max_capacity", "level_percent",
    ];
    if writer.write_record(header).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "failed to build CSV").into_response();
    }

    for poll in &polls {
        let base = [
            poll.polled_at.to_rfc3339(),
            poll.online.to_string(),
            poll.connectivity_method.as_str().to_string(),
            poll.status_code.clone(),
            poll.status_message.clone(),
            poll.snmp_success.to_string(),
            poll.snmp_error.clone(),
            poll.ipp_success.to_string(),
            poll.ipp_error.clone(),
        ];
        let empty_supplies: Vec<crate::models::SupplyLevel> = Vec::new();
        let supplies = supplies_by_poll.get(&poll.id).unwrap_or(&empty_supplies);
        if supplies.is_empty() {
            let mut row = base.to_vec();
            row.extend(["".to_string(), "".to_string(), "".to_string(), "".to_string(), "".to_string()]);
            if writer.write_record(&row).is_err() {
                return (StatusCode::INTERNAL_SERVER_ERROR, "failed to build CSV").into_response();
            }
            continue;
        }
        for s in supplies {
            let mut row = base.to_vec();
            row.extend([
                s.name.clone(),
                s.colorant.clone(),
                s.current_level.map(|v| v.to_string()).unwrap_or_default(),
                s.max_capacity.map(|v| v.to_string()).unwrap_or_default(),
                s.level_percent.map(|v| format!("{v}")).unwrap_or_default(),
            ]);
            if writer.write_record(&row).is_err() {
                return (StatusCode::INTERNAL_SERVER_ERROR, "failed to build CSV").into_response();
            }
        }
    }

    let csv_bytes = match writer.into_inner() {
        Ok(b) => b,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "failed to build CSV").into_response(),
    };
    let filename = format!("{}-report.csv", printer.name);
    (
        [
            (header::CONTENT_TYPE, "text/csv".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{filename}\"")),
        ],
        csv_bytes,
    )
        .into_response()
}

// -----------------------------------------------------------------------
// Add printer (manager only)
// -----------------------------------------------------------------------

/// One row in the add-printer form's SNMP-profile picker: a checkbox (is
/// this profile used for this printer?) plus a "try order" number. A
/// printer can have zero, one, or several -- SNMPv3's auth/privacy
/// protocol is often hard-coded on the device, so the same fleet can
/// contain printers that only accept SHA1+AES and others that only accept
/// MD5+DES, and an admin may not know in advance which configured profile
/// a given printer wants.
struct SnmpProfileRow {
    id: i64,
    label: String,
    checked: bool,
    order: i64,
}

/// Builds the picker rows for the add-printer form. `selected_ids` is the
/// list of profile ids to pre-check, already in the try order they should
/// display with (used both for a fresh "none selected" form and to
/// redisplay a submitted-but-invalid form with the admin's choices intact).
fn snmp_profile_rows(all: Vec<SnmpCredentialProfile>, selected_ids: &[i64]) -> Vec<SnmpProfileRow> {
    all.into_iter()
        .enumerate()
        .map(|(i, p)| {
            let order = selected_ids.iter().position(|id| *id == p.id).map(|pos| pos as i64).unwrap_or(i as i64);
            SnmpProfileRow { id: p.id, label: format!("{} ({})", p.name, p.version.label()), checked: selected_ids.contains(&p.id), order }
        })
        .collect()
}

struct SiteOption {
    id: i64,
    name: String,
    selected: bool,
}

/// The printers under one site, or under none.
struct PrinterGroup {
    site: Option<(i64, String)>,
    printers: Vec<PrinterRow>,
}

/// Printers by site, in the order of `sites`, then those without one.
/// The last group is left out if it's empty.
fn group_by_site(printers: &[Printer], latest: &HashMap<i64, PollResult>, sites: Vec<Site>) -> Vec<PrinterGroup> {
    let rows = |site_id: Option<i64>| -> Vec<PrinterRow> {
        printers.iter().filter(|p| p.site_id == site_id).map(|p| PrinterRow::new(p, latest.get(&p.id))).collect()
    };
    let mut groups: Vec<PrinterGroup> =
        sites.into_iter().map(|s| PrinterGroup { printers: rows(Some(s.id)), site: Some((s.id, s.name)) }).collect();
    groups.push(PrinterGroup { site: None, printers: rows(None) });
    groups.retain(|g| g.site.is_some() || !g.printers.is_empty());
    groups
}

impl PrinterRow {
    pub(crate) fn new(p: &Printer, latest: Option<&PollResult>) -> Self {
        let status_label = match latest {
            Some(poll) if poll.online => "online",
            Some(_) => "offline",
            None => "never",
        };
        PrinterRow {
            id: p.id,
            name: p.name.clone(),
            ip_address: p.ip_address.clone(),
            location: p.location.clone(),
            status_label: status_label.to_string(),
            status_message: latest.map(|poll| poll.status_message.clone()).filter(|m| !m.is_empty()),
            last_polled: latest.map(|poll| fmt_ts(&poll.polled_at)),
        }
    }
}

#[derive(Template)]
#[template(path = "tree.html")]
struct TreeTemplate {
    groups: Vec<PrinterGroup>,
}

/// The sites and printers on the left of every page, for all roles. Only
/// the list itself: base.html fetches it and puts it in the page.
async fn tree(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    if current_user(&state, &jar).await.is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let load = async {
        let printers = state.db.list_printers(true, None).await?;
        let latest = state.db.latest_polls_by_printer().await?;
        Ok::<_, crate::db::DbError>(TreeTemplate { groups: group_by_site(&printers, &latest, state.db.list_sites().await?) })
    };
    match load.await {
        Ok(t) => t.into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    }
}

/// The "Site" list on the printer forms.
async fn site_options(db: &Db, selected: Option<i64>) -> Vec<SiteOption> {
    let sites = db.list_sites().await.unwrap_or_default();
    sites.into_iter().map(|s| SiteOption { selected: Some(s.id) == selected, id: s.id, name: s.name }).collect()
}

/// The site chosen on a printer form. Blank means none.
async fn parse_site_selection(db: &Db, fields: &HashMap<String, String>, errors: &mut Vec<String>) -> Option<i64> {
    let raw = fields.get("site_id").map(|s| s.trim()).filter(|s| !s.is_empty())?;
    let site = match raw.parse() {
        Ok(id) => db.get_site(id).await,
        Err(_) => Ok(None),
    };
    match site {
        Ok(Some(site)) => return Some(site.id),
        Ok(None) => errors.push("That site no longer exists. Choose another, or None.".to_string()),
        Err(e) => errors.push(format!("Could not check the site: {e}")),
    }
    None
}

async fn load_snmp_profile_rows(db: &Db, selected_ids: &[i64]) -> Vec<SnmpProfileRow> {
    snmp_profile_rows(db.list_snmp_profiles().await.unwrap_or_default(), selected_ids)
}

/// Pulls the submitted SNMP-profile picker rows (see `snmp_profile_rows`'s
/// doc comment) out of the raw form fields: `profile_{i}_id` is a hidden
/// field naming which profile row `i` is, `profile_{i}_use` is present only
/// when its checkbox was checked, and `profile_{i}_order` is the "try
/// order" number next to it. Index-based field names (rather than e.g.
/// repeated `name="snmp_profile_ids"` checkboxes) are used specifically so
/// this can be parsed out of a plain `HashMap<String, String>` form body --
/// see `add_printer_post`'s doc comment for why the whole form uses that
/// instead of a typed struct. Returns profile ids in final try order
/// (ties broken by the order the rows were submitted in, i.e. stable sort).
fn parse_snmp_profile_selection(fields: &HashMap<String, String>) -> Vec<i64> {
    let mut selected: Vec<(i64, i64)> = Vec::new();
    let mut i = 0usize;
    while let Some(id_str) = fields.get(&format!("profile_{i}_id")) {
        if fields.contains_key(&format!("profile_{i}_use")) {
            if let Ok(profile_id) = id_str.trim().parse::<i64>() {
                let order = fields.get(&format!("profile_{i}_order")).and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(i as i64);
                selected.push((profile_id, order));
            }
        }
        i += 1;
    }
    selected.sort_by_key(|(_, order)| *order);
    selected.into_iter().map(|(id, _)| id).collect()
}

#[derive(Template)]
#[template(path = "add_printer.html")]
struct AddPrinterTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    errors: Vec<String>,
    snmp_profile_rows: Vec<SnmpProfileRow>,
    sites: Vec<SiteOption>,
    name: String,
    ip_address: String,
    hostname: String,
    location: String,
    snmp_port: String,
    ipp_enabled: bool,
    ipp_port: String,
    ipp_use_tls: bool,
    snmp_disabled: bool,
    ipp_path: String,
    web_panel_override_url: String,
    enabled: bool,
    notes: String,
}

pub(crate) async fn require_manager(state: &AppState, jar: &SignedCookieJar) -> Result<User, Response> {
    match current_user(state, jar).await {
        None => Err(Redirect::to("/login").into_response()),
        Some(u) if !u.role.is_manager() => {
            Err((StatusCode::FORBIDDEN, "You need Manager access to do this. Ask an existing manager to create you a manager account.")
                .into_response())
        }
        Some(u) => Ok(u),
    }
}

/// Managers and Operators: adding, editing and scanning printers.
pub(crate) async fn require_printer_editor(state: &AppState, jar: &SignedCookieJar) -> Result<User, Response> {
    match current_user(state, jar).await {
        None => Err(Redirect::to("/login").into_response()),
        Some(u) if !u.role.can_edit_printers() => {
            Err((StatusCode::FORBIDDEN, "You need Operator or Manager access to do this. Ask a manager for an account with that role.")
                .into_response())
        }
        Some(u) => Ok(u),
    }
}

#[derive(Deserialize)]
struct AddPrinterQuery {
    /// The site to select, when adding from a site in the tree.
    site: Option<i64>,
}

async fn add_printer_get(State(state): State<AppState>, jar: SignedCookieJar, Query(q): Query<AddPrinterQuery>) -> Response {
    let user = match require_printer_editor(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let snmp_profile_rows = load_snmp_profile_rows(&state.db, &[]).await;
    AddPrinterTemplate {
        current_username: Some(user.username),
        can_manage: user.role.is_manager(),
        can_edit_printers: true,
        errors: Vec::new(),
        snmp_profile_rows,
        sites: site_options(&state.db, q.site).await,
        name: String::new(),
        ip_address: String::new(),
        hostname: String::new(),
        location: String::new(),
        snmp_port: "161".to_string(),
        ipp_enabled: true,
        ipp_port: "631".to_string(),
        ipp_use_tls: false,
        snmp_disabled: false,
        ipp_path: "/ipp/print".to_string(),
        web_panel_override_url: String::new(),
        enabled: true,
        notes: String::new(),
    }
    .into_response()
}

/// Extracts the whole form body as a flat `HashMap<String, String>` rather
/// than a typed `#[derive(Deserialize)]` struct, specifically so the
/// SNMP-profile picker (an admin-chosen, not compile-time-known, number of
/// `profile_{i}_id`/`profile_{i}_use`/`profile_{i}_order` fields -- see
/// `parse_snmp_profile_selection`) can share one request body with the
/// printer's other fields. The fixed fields below are then pulled out of
/// the map by hand, same "parse everything as a String, validate
/// explicitly" convention the rest of this file's forms already use.
async fn add_printer_post(State(state): State<AppState>, jar: SignedCookieJar, Form(fields): Form<HashMap<String, String>>) -> Response {
    let user = match require_printer_editor(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let db = &state.db;
    let get = |k: &str| fields.get(k).cloned().unwrap_or_default();

    let mut errors = Vec::new();
    let name = get("name").trim().to_string();
    if name.is_empty() {
        errors.push("Name is required.".to_string());
    }
    let ip_address = get("ip_address").trim().to_string();
    if ip_address.is_empty() {
        errors.push("IP address is required.".to_string());
    } else if ip_address.parse::<std::net::IpAddr>().is_err() {
        errors.push("Enter a valid IPv4 or IPv6 address.".to_string());
    }

    let snmp_profile_ids = parse_snmp_profile_selection(&fields);
    let site_id = parse_site_selection(db, &fields, &mut errors).await;

    let hostname = get("hostname");
    let location = get("location");
    let snmp_port_raw = get("snmp_port");
    let ipp_enabled = fields.contains_key("ipp_enabled");
    let ipp_port_raw = get("ipp_port");
    let ipp_use_tls = fields.contains_key("ipp_use_tls");
    let snmp_disabled = fields.contains_key("snmp_disabled");
    let ipp_path_raw = get("ipp_path");
    let enabled = fields.contains_key("enabled");
    let notes = get("notes");

    let snmp_port = parse_port_or_default(&snmp_port_raw, 161, &mut errors, "SNMP port");
    let ipp_port = parse_port_or_default(&ipp_port_raw, 631, &mut errors, "IPP port");
    let ipp_path = if ipp_path_raw.trim().is_empty() { "/ipp/print".to_string() } else { ipp_path_raw.trim().to_string() };
    let web_panel_override_url = get("web_panel_override_url").trim().to_string();
    if !web_panel_override_url.is_empty() && !(web_panel_override_url.starts_with("http://") || web_panel_override_url.starts_with("https://")) {
        errors.push("Enter a valid URL (starting with http:// or https://).".to_string());
    }

    if errors.is_empty() {
        let input = PrinterInput {
            name: name.clone(),
            ip_address: ip_address.clone(),
            hostname: hostname.trim().to_string(),
            location: location.trim().to_string(),
            site_id,
            snmp_port,
            ipp_enabled,
            ipp_port,
            ipp_use_tls,
            snmp_disabled,
            ipp_path: ipp_path.clone(),
            web_panel_override_url: web_panel_override_url.clone(),
            enabled,
            notes: notes.trim().to_string(),
        };
        match db.create_printer(&input, &snmp_profile_ids, Some(user.id)).await {
            Ok(id) => return Redirect::to(&format!("/printers/{id}")).into_response(),
            Err(e) => errors.push(format!("Could not save printer: {e}")),
        }
    }

    let snmp_profile_rows = load_snmp_profile_rows(db, &snmp_profile_ids).await;
    AddPrinterTemplate {
        current_username: Some(user.username),
        can_manage: user.role.is_manager(),
        can_edit_printers: true,
        errors,
        snmp_profile_rows,
        sites: site_options(db, site_id).await,
        name,
        ip_address,
        hostname,
        location,
        snmp_port: snmp_port_raw,
        ipp_enabled,
        ipp_port: ipp_port_raw,
        ipp_use_tls,
        snmp_disabled,
        ipp_path,
        web_panel_override_url,
        enabled,
        notes,
    }
    .into_response()
}

fn parse_port_or_default(raw: &str, default: i32, errors: &mut Vec<String>, label: &str) -> i32 {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return default;
    }
    match trimmed.parse::<i32>() {
        Ok(v) if (1..=65535).contains(&v) => v,
        _ => {
            errors.push(format!("{label} must be a number between 1 and 65535."));
            default
        }
    }
}

// -----------------------------------------------------------------------
// Edit printer (manager only). Shares its field-parsing/validation and the
// SNMP-profile picker helpers with "Add printer" above -- the only real
// differences are starting from an existing printer's values instead of
// blank defaults, and calling `Db::update_printer` instead of
// `Db::create_printer`.
// -----------------------------------------------------------------------

#[derive(Template)]
#[template(path = "edit_printer.html")]
struct EditPrinterTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    errors: Vec<String>,
    printer_id: i64,
    printer_name: String,
    snmp_profile_rows: Vec<SnmpProfileRow>,
    sites: Vec<SiteOption>,
    name: String,
    ip_address: String,
    hostname: String,
    location: String,
    snmp_port: String,
    ipp_enabled: bool,
    ipp_port: String,
    ipp_use_tls: bool,
    snmp_disabled: bool,
    ipp_path: String,
    web_panel_override_url: String,
    enabled: bool,
    notes: String,
}

async fn edit_printer_get(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    let user = match require_printer_editor(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let db = &state.db;

    let printer = match db.get_printer(id).await {
        Ok(Some(p)) => p,
        Ok(None) => return (StatusCode::NOT_FOUND, "printer not found").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    if printer.is_deleted() {
        // Editing a deleted printer doesn't make sense -- send them to its
        // report page instead, which shows the "deleted, recoverable"
        // notice and a Restore button.
        return Redirect::to(&format!("/printers/{id}")).into_response();
    }
    let selected_ids = match db.printer_snmp_profile_ids(id).await {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let snmp_profile_rows = load_snmp_profile_rows(db, &selected_ids).await;

    EditPrinterTemplate {
        current_username: Some(user.username),
        can_manage: user.role.is_manager(),
        can_edit_printers: true,
        errors: Vec::new(),
        printer_id: id,
        printer_name: printer.name.clone(),
        snmp_profile_rows,
        sites: site_options(db, printer.site_id).await,
        name: printer.name,
        ip_address: printer.ip_address,
        hostname: printer.hostname,
        location: printer.location,
        snmp_port: printer.snmp_port.to_string(),
        ipp_enabled: printer.ipp_enabled,
        ipp_port: printer.ipp_port.to_string(),
        ipp_use_tls: printer.ipp_use_tls,
        snmp_disabled: printer.snmp_disabled,
        ipp_path: printer.ipp_path,
        web_panel_override_url: printer.web_panel_override_url,
        enabled: printer.enabled,
        notes: printer.notes,
    }
    .into_response()
}

/// See `add_printer_post`'s doc comment for why this parses the whole form
/// as a `HashMap<String, String>` rather than a typed struct.
async fn edit_printer_post(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Path(id): Path<i64>,
    Form(fields): Form<HashMap<String, String>>,
) -> Response {
    let user = match require_printer_editor(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let db = &state.db;

    // Confirm the printer still exists (and isn't deleted) before doing any
    // validation work -- also doubles as this handler's one DB round trip
    // for the name shown if the form needs to be redisplayed with errors.
    let existing_name = match db.get_printer(id).await {
        Ok(Some(p)) if p.is_deleted() => return Redirect::to(&format!("/printers/{id}")).into_response(),
        Ok(Some(p)) => p.name,
        Ok(None) => return (StatusCode::NOT_FOUND, "printer not found").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };

    let get = |k: &str| fields.get(k).cloned().unwrap_or_default();

    let mut errors = Vec::new();
    let name = get("name").trim().to_string();
    if name.is_empty() {
        errors.push("Name is required.".to_string());
    }
    let ip_address = get("ip_address").trim().to_string();
    if ip_address.is_empty() {
        errors.push("IP address is required.".to_string());
    } else if ip_address.parse::<std::net::IpAddr>().is_err() {
        errors.push("Enter a valid IPv4 or IPv6 address.".to_string());
    }

    let snmp_profile_ids = parse_snmp_profile_selection(&fields);
    let site_id = parse_site_selection(db, &fields, &mut errors).await;

    let hostname = get("hostname");
    let location = get("location");
    let snmp_port_raw = get("snmp_port");
    let ipp_enabled = fields.contains_key("ipp_enabled");
    let ipp_port_raw = get("ipp_port");
    let ipp_use_tls = fields.contains_key("ipp_use_tls");
    let snmp_disabled = fields.contains_key("snmp_disabled");
    let ipp_path_raw = get("ipp_path");
    let enabled = fields.contains_key("enabled");
    let notes = get("notes");

    let snmp_port = parse_port_or_default(&snmp_port_raw, 161, &mut errors, "SNMP port");
    let ipp_port = parse_port_or_default(&ipp_port_raw, 631, &mut errors, "IPP port");
    let ipp_path = if ipp_path_raw.trim().is_empty() { "/ipp/print".to_string() } else { ipp_path_raw.trim().to_string() };
    let web_panel_override_url = get("web_panel_override_url").trim().to_string();
    if !web_panel_override_url.is_empty() && !(web_panel_override_url.starts_with("http://") || web_panel_override_url.starts_with("https://")) {
        errors.push("Enter a valid URL (starting with http:// or https://).".to_string());
    }

    if errors.is_empty() {
        let input = PrinterInput {
            name: name.clone(),
            ip_address: ip_address.clone(),
            hostname: hostname.trim().to_string(),
            location: location.trim().to_string(),
            site_id,
            snmp_port,
            ipp_enabled,
            ipp_port,
            ipp_use_tls,
            snmp_disabled,
            ipp_path: ipp_path.clone(),
            web_panel_override_url: web_panel_override_url.clone(),
            enabled,
            notes: notes.trim().to_string(),
        };
        match db.update_printer(id, &input, &snmp_profile_ids).await {
            Ok(true) => return Redirect::to(&format!("/printers/{id}")).into_response(),
            Ok(false) => return (StatusCode::NOT_FOUND, "printer not found").into_response(),
            Err(e) => errors.push(format!("Could not save printer: {e}")),
        }
    }

    let snmp_profile_rows = load_snmp_profile_rows(db, &snmp_profile_ids).await;
    EditPrinterTemplate {
        current_username: Some(user.username),
        can_manage: user.role.is_manager(),
        can_edit_printers: true,
        errors,
        printer_id: id,
        printer_name: existing_name,
        snmp_profile_rows,
        sites: site_options(db, site_id).await,
        name,
        ip_address,
        hostname,
        location,
        snmp_port: snmp_port_raw,
        ipp_enabled,
        ipp_port: ipp_port_raw,
        ipp_use_tls,
        snmp_disabled,
        ipp_path,
        web_panel_override_url,
        enabled,
        notes,
    }
    .into_response()
}

// -----------------------------------------------------------------------
// Delete / restore a printer (manager only). "Delete" soft-deletes --
// see `Db::soft_delete_printer`'s doc comment and "Deleting a printer" in
// the README for the 10-day recoverable-then-gone design.
// -----------------------------------------------------------------------

async fn delete_printer_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let db = &state.db;
    let printer = match db.get_printer(id).await {
        Ok(Some(p)) => p,
        Ok(None) => return (StatusCode::NOT_FOUND, "printer not found").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    match db.soft_delete_printer(id, &printer.name, &user.username).await {
        // `Ok(false)` means it was already deleted (e.g. a double-click) --
        // not an error, just nothing left to do.
        Ok(_) => Redirect::to(&format!("/printers/{id}")).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    }
}

/// "Scan now": polls one printer immediately (even if it's disabled -- the
/// user asked for it) and returns to its report page once that's done.
async fn scan_printer_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    let user = match require_printer_editor(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let printer = match state.db.get_printer(id).await {
        Ok(Some(p)) => p,
        Ok(None) => return (StatusCode::NOT_FOUND, "printer not found").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    if printer.is_deleted() {
        return Redirect::to(&format!("/printers/{id}")).into_response();
    }
    if !state.scanning.lock().unwrap().insert(id) {
        return Redirect::to(&format!("/printers/{id}?scan=busy")).into_response();
    }
    // Clears the "in progress" mark however the scan ends, panics included.
    struct Done(Arc<Mutex<HashSet<i64>>>, i64);
    impl Drop for Done {
        fn drop(&mut self) {
            self.0.lock().unwrap().remove(&self.1);
        }
    }
    let done = Done(state.scanning.clone(), id);

    // Its own task, so closing the browser tab doesn't abandon it half way.
    let scan = tokio::spawn(async move {
        let _done = done;
        log_admin_action(&state.db, Some(id), format!("Scan of '{}' started by {}", printer.name, user.username)).await;
        poll::run_poll(&state.db, Some(&[id]), true, PollingConfig::from_env()).await
    });
    match scan.await {
        Ok(Ok(_)) => Redirect::to(&format!("/printers/{id}?scan=done")).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "the scan failed unexpectedly").into_response(),
    }
}

/// Records a manager's action on the Logs page. Best-effort: failing to log
/// it shouldn't block the action itself.
pub(crate) async fn log_admin_action(db: &Db, printer_id: Option<i64>, message: String) {
    if let Err(e) = db.insert_log(&NewLogEntry { printer_id, level: LogLevel::Info, source: LogSource::Admin, message }).await {
        tracing::warn!("failed to log an admin action: {e}");
    }
}

async fn restore_printer_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let db = &state.db;
    let printer = match db.get_printer(id).await {
        Ok(Some(p)) => p,
        Ok(None) => return (StatusCode::NOT_FOUND, "printer not found").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    match db.restore_printer(id, &printer.name, &user.username).await {
        Ok(_) => Redirect::to(&format!("/printers/{id}")).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    }
}

struct DeletedPrinterRow {
    id: i64,
    name: String,
    ip_address: String,
    deleted_at: String,
    purge_at: String,
}

#[derive(Template)]
#[template(path = "deleted_printers.html")]
struct DeletedPrintersTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    retention_days: i64,
    printers: Vec<DeletedPrinterRow>,
}

async fn deleted_printers_get(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let db = &state.db;
    let deleted = match db.list_deleted_printers().await {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let printers = deleted
        .into_iter()
        .filter_map(|p| {
            // `list_deleted_printers` only ever returns rows with
            // `deleted_at` set, but that's enforced by a WHERE clause, not
            // the type system -- skip (rather than panic on `.unwrap()`)
            // in the theoretical case a row came back without it.
            let deleted_at = p.deleted_at?;
            let purge_at = deleted_at + ChronoDuration::days(DELETED_PRINTER_RETENTION_DAYS);
            Some(DeletedPrinterRow { id: p.id, name: p.name, ip_address: p.ip_address, deleted_at: fmt_ts(&deleted_at), purge_at: fmt_ts(&purge_at) })
        })
        .collect();
    DeletedPrintersTemplate {
        current_username: Some(user.username),
        can_manage: true,
        can_edit_printers: true,
        retention_days: DELETED_PRINTER_RETENTION_DAYS,
        printers,
    }
    .into_response()
}

// -----------------------------------------------------------------------
// Add SNMP credential profile (manager only -- replaces the Django-admin
// page for this model, which has no equivalent here)
// -----------------------------------------------------------------------

struct SelectOption {
    value: String,
    label: String,
    selected: bool,
}

#[derive(Template)]
#[template(path = "add_snmp_profile.html")]
struct AddSnmpProfileTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    errors: Vec<String>,
    name: String,
    version: String,
    community: String,
    snmp_username: String,
    auth_protocol_options: Vec<SelectOption>,
    auth_password: String,
    priv_protocol_options: Vec<SelectOption>,
    priv_password: String,
    context_name: String,
    context_engine_id: String,
}

#[derive(Deserialize, Default)]
struct SnmpProfileFormBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    community: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    auth_protocol: String,
    #[serde(default)]
    auth_password: String,
    #[serde(default)]
    priv_protocol: String,
    #[serde(default)]
    priv_password: String,
    #[serde(default)]
    context_name: String,
    #[serde(default)]
    context_engine_id: String,
}

fn auth_protocol_options(selected: &str) -> Vec<SelectOption> {
    [("none", "None"), ("md5", "MD5 (HMAC-MD5-96)"), ("sha", "SHA-1 (HMAC-SHA-96)"), ("sha224", "SHA-224"), ("sha256", "SHA-256"), ("sha384", "SHA-384"), ("sha512", "SHA-512")]
        .into_iter()
        .map(|(value, label)| SelectOption { value: value.to_string(), label: label.to_string(), selected: value == selected })
        .collect()
}

fn priv_protocol_options(selected: &str) -> Vec<SelectOption> {
    [("none", "None"), ("des", "DES-CBC"), ("aes128", "AES-128-CFB")]
        .into_iter()
        .map(|(value, label)| SelectOption { value: value.to_string(), label: label.to_string(), selected: value == selected })
        .collect()
}

async fn add_snmp_profile_get(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    AddSnmpProfileTemplate {
        current_username: Some(user.username),
        can_manage: true,
        can_edit_printers: true,
        errors: Vec::new(),
        name: String::new(),
        version: "v2c".to_string(),
        community: String::new(),
        snmp_username: String::new(),
        auth_protocol_options: auth_protocol_options("none"),
        auth_password: String::new(),
        priv_protocol_options: priv_protocol_options("none"),
        priv_password: String::new(),
        context_name: String::new(),
        context_engine_id: String::new(),
    }
    .into_response()
}

async fn add_snmp_profile_post(State(state): State<AppState>, jar: SignedCookieJar, Form(body): Form<SnmpProfileFormBody>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let db = &state.db;

    let mut errors = Vec::new();
    let name = body.name.trim().to_string();
    if name.is_empty() {
        errors.push("Name is required.".to_string());
    }
    let version = SnmpVersionChoice::from_str(&body.version);

    let profile = SnmpCredentialProfile {
        id: 0,
        name: name.clone(),
        version,
        community: body.community.trim().to_string(),
        username: body.username.trim().to_string(),
        auth_protocol: if body.auth_protocol.is_empty() { "none".to_string() } else { body.auth_protocol.clone() },
        auth_password: body.auth_password.clone(),
        priv_protocol: if body.priv_protocol.is_empty() { "none".to_string() } else { body.priv_protocol.clone() },
        priv_password: body.priv_password.clone(),
        context_name: body.context_name.trim().to_string(),
        context_engine_id: body.context_engine_id.trim().to_string(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    for (_field, msg) in profile.validate() {
        errors.push(msg);
    }

    if errors.is_empty() {
        match db.create_snmp_profile(&profile).await {
            Ok(_) => return Redirect::to("/printers/add").into_response(),
            Err(e) => errors.push(format!("Could not save profile: {e}")),
        }
    }

    AddSnmpProfileTemplate {
        current_username: Some(user.username),
        can_manage: true,
        can_edit_printers: true,
        errors,
        name,
        version: profile.version.as_str().to_string(),
        community: profile.community,
        snmp_username: profile.username,
        auth_protocol_options: auth_protocol_options(&profile.auth_protocol),
        auth_password: profile.auth_password,
        priv_protocol_options: priv_protocol_options(&profile.priv_protocol),
        priv_password: profile.priv_password,
        context_name: profile.context_name,
        context_engine_id: profile.context_engine_id,
    }
    .into_response()
}

// -----------------------------------------------------------------------
// Add user (manager only -- also new; the Django version used
// /admin/auth/user/add/ plus its Groups page for this)
// -----------------------------------------------------------------------

#[derive(Template)]
#[template(path = "add_user.html")]
struct AddUserTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    errors: Vec<String>,
    username_value: String,
    role: String,
}

#[derive(Deserialize, Default)]
struct AddUserFormBody {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    role: String,
}

async fn add_user_get(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    AddUserTemplate { current_username: Some(user.username), can_manage: true, can_edit_printers: true, errors: Vec::new(), username_value: String::new(), role: "viewer".to_string() }
        .into_response()
}

async fn add_user_post(State(state): State<AppState>, jar: SignedCookieJar, Form(body): Form<AddUserFormBody>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let db = &state.db;

    let mut errors = Vec::new();
    let username = body.username.trim().to_string();
    if username.is_empty() {
        errors.push("Username is required.".to_string());
    }
    if body.password.len() < 8 {
        errors.push("Password must be at least 8 characters.".to_string());
    }
    let role = Role::from_str_opt(&body.role).unwrap_or(Role::Viewer);

    if errors.is_empty() {
        match crypto::hash_password(&body.password) {
            Ok(hash) => match db.create_user(&username, &hash, role).await {
                Ok(_) => return Redirect::to("/").into_response(),
                Err(_) => errors.push("That username is already taken, or the account could not be created.".to_string()),
            },
            Err(e) => errors.push(format!("Could not hash password: {e}")),
        }
    }

    AddUserTemplate {
        current_username: Some(user.username),
        can_manage: true,
        can_edit_printers: true,
        errors,
        username_value: username,
        role: role.as_str().to_string(),
    }
    .into_response()
}

// -----------------------------------------------------------------------
// Settings (manager only): how often `serve` scans every printer (the scans
// themselves are run by `spawn_scheduler_task` in server.rs), and the default
// SNMP community.
// -----------------------------------------------------------------------

/// One week.
const MAX_POLL_INTERVAL_MINUTES: i64 = 7 * 24 * 60;

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    interval_value: String,
    max_interval: i64,
    /// The saved setting, unlike `interval_value`, which may be a rejected entry.
    active: bool,
    last_scan: Option<String>,
    next_scan: Option<String>,
    community_set: bool,
    site_scans_on: bool,
    site_interval_value: String,
    max_site_interval: i64,
    saved: bool,
    schedule_error: Option<String>,
    community_error: Option<&'static str>,
    site_scan_error: Option<String>,
}

/// 30 days.
const MAX_SITE_SCAN_INTERVAL_HOURS: i64 = 30 * 24;

#[derive(Deserialize, Default)]
struct SubnetScansFormBody {
    enabled: Option<String>,
    #[serde(default)]
    interval_hours: String,
}

/// Why a submitted settings form wasn't saved.
enum Rejected {
    /// The entry, to show again, and what's wrong with it.
    Schedule(String, String),
    Community(&'static str),
    SubnetScans(String, String),
}

#[derive(Deserialize, Default)]
struct DefaultCommunityFormBody {
    #[serde(default)]
    community: String,
    /// "remove" for the Remove button.
    #[serde(default)]
    action: String,
}

#[derive(Deserialize, Default)]
struct SettingsQuery {
    #[serde(default)]
    saved: String,
}

#[derive(Deserialize, Default)]
struct ScheduleFormBody {
    #[serde(default)]
    interval_minutes: String,
}

async fn settings_page(db: &Db, user: User, saved: bool, rejected: Option<Rejected>) -> Response {
    let (interval, last) = match (db.poll_interval_minutes().await, db.last_scheduled_poll().await) {
        (Ok(i), Ok(l)) => (i, l),
        (Err(e), _) | (_, Err(e)) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let next_scan = (interval > 0).then(|| match last.map(|l| l + ChronoDuration::minutes(interval)) {
        Some(next) if next > Utc::now() => format!("{} UTC", fmt_ts(&next)),
        _ => "within a few seconds".to_string(),
    });
    let community_set = match db.has_default_snmp_community().await {
        Ok(set) => set,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let (site_scans_on, site_interval) = match (db.site_scans_enabled().await, db.site_scan_interval_hours().await) {
        (Ok(on), Ok(hours)) => (on, hours),
        (Err(e), _) | (_, Err(e)) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let mut interval_value = interval.to_string();
    let mut site_interval_value = site_interval.to_string();
    let (mut schedule_error, mut community_error, mut site_scan_error) = (None, None, None);
    match rejected {
        Some(Rejected::Schedule(value, error)) => (interval_value, schedule_error) = (value, Some(error)),
        Some(Rejected::Community(error)) => community_error = Some(error),
        Some(Rejected::SubnetScans(value, error)) => (site_interval_value, site_scan_error) = (value, Some(error)),
        None => {}
    }
    SettingsTemplate {
        current_username: Some(user.username),
        can_manage: true,
        can_edit_printers: true,
        interval_value,
        max_interval: MAX_POLL_INTERVAL_MINUTES,
        active: interval > 0,
        last_scan: last.map(|l| format!("{} UTC", fmt_ts(&l))),
        next_scan,
        community_set,
        site_scans_on,
        site_interval_value,
        max_site_interval: MAX_SITE_SCAN_INTERVAL_HOURS,
        saved,
        schedule_error,
        community_error,
        site_scan_error,
    }
    .into_response()
}

async fn settings_get(State(state): State<AppState>, jar: SignedCookieJar, Query(q): Query<SettingsQuery>) -> Response {
    match require_manager(&state, &jar).await {
        Ok(user) => settings_page(&state.db, user, q.saved == "1", None).await,
        Err(r) => r,
    }
}

async fn schedule_post(State(state): State<AppState>, jar: SignedCookieJar, Form(body): Form<ScheduleFormBody>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let minutes = match body.interval_minutes.trim().parse::<i64>() {
        Ok(m) if (0..=MAX_POLL_INTERVAL_MINUTES).contains(&m) => m,
        _ => {
            let error = format!("Enter a whole number of minutes from 0 to {MAX_POLL_INTERVAL_MINUTES}.");
            return settings_page(&state.db, user, false, Some(Rejected::Schedule(body.interval_minutes, error))).await;
        }
    };
    if let Err(e) = state.db.set_poll_interval_minutes(minutes).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response();
    }
    let change = if minutes == 0 { "turned off".to_string() } else { format!("set to every {minutes} minute(s)") };
    log_admin_action(&state.db, None, format!("Automatic scanning {change} by {}", user.username)).await;
    Redirect::to("/settings?saved=1").into_response()
}

/// The switch for all subnet scans, and how often sites are scanned.
async fn subnet_scans_post(State(state): State<AppState>, jar: SignedCookieJar, Form(body): Form<SubnetScansFormBody>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let hours = match body.interval_hours.trim().parse::<i64>() {
        Ok(h) if (1..=MAX_SITE_SCAN_INTERVAL_HOURS).contains(&h) => h,
        _ => {
            let error = format!("Enter a whole number of hours from 1 to {MAX_SITE_SCAN_INTERVAL_HOURS}.");
            return settings_page(&state.db, user, false, Some(Rejected::SubnetScans(body.interval_hours, error))).await;
        }
    };
    let enabled = body.enabled.is_some();
    if let Err(e) = state.db.set_site_scan_settings(enabled, hours).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response();
    }
    let change = if enabled { format!("set to on, every {hours} hour(s),") } else { "turned off".to_string() };
    log_admin_action(&state.db, None, format!("Subnet scans for all sites {change} by {}", user.username)).await;
    Redirect::to("/settings?saved=1").into_response()
}

/// Sets or removes the default SNMP community. The current one is never sent
/// back to the browser; the page only says whether there is one.
async fn default_community_post(State(state): State<AppState>, jar: SignedCookieJar, Form(body): Form<DefaultCommunityFormBody>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let remove = body.action == "remove";
    let community = body.community.trim();
    if !remove {
        let error = if community.is_empty() {
            Some("Enter a community, or use Remove to stop using a default.")
        } else if community.len() > 200 {
            Some("The community is too long (200 characters at most).")
        } else {
            None
        };
        if let Some(error) = error {
            return settings_page(&state.db, user, false, Some(Rejected::Community(error))).await;
        }
    }
    if let Err(e) = state.db.set_default_snmp_community((!remove).then_some(community)).await {
        return (StatusCode::INTERNAL_SERVER_ERROR, format!("could not save the setting: {e}")).into_response();
    }
    let change = if remove { "removed" } else { "changed" };
    log_admin_action(&state.db, None, format!("Default SNMP community {change} by {}", user.username)).await;
    Redirect::to("/settings?saved=1").into_response()
}

// -----------------------------------------------------------------------
// Logs (manager only): a live-tailing view of the diagnostic log lines
// `poll.rs` records for every SNMP/IPP attempt (connectivity result,
// success/failure per protocol, overall outcome), plus the admin-settable
// retention period that controls how long they're kept (`Db::purge_old_logs`
// in db.rs actually deletes them; this page just reads/writes the setting).
//
// "Live" here means genuinely live within the cadence the system actually
// generates log lines at: `/logs/stream` is a Server-Sent-Events endpoint
// that polls the database every couple of seconds for rows newer than the
// last one the browser has seen and pushes them down as they appear --
// which, since log lines are only written when a scan finishes (on the
// interval set on the Settings page, not continuously),
// means the page sits quiet between poll cycles and then updates within a
// couple of seconds of the next one landing, with no page refresh needed.
// -----------------------------------------------------------------------

struct LogPrinterOption {
    id: i64,
    name: String,
    selected: bool,
}

struct LogRow {
    created_at: String,
    level: String,
    source: String,
    printer_name: String,
    message: String,
}

#[derive(Template)]
#[template(path = "logs.html")]
struct LogsTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    retention_days: String,
    printers: Vec<LogPrinterOption>,
    level_all_selected: bool,
    level_warn_selected: bool,
    level_error_selected: bool,
    logs: Vec<LogRow>,
    last_log_id: i64,
    stream_query_suffix: String,
}

#[derive(Deserialize, Default)]
struct LogsQuery {
    #[serde(default)]
    printer_id: String,
    #[serde(default)]
    level: String,
}

fn parse_min_level(level: &str) -> Option<LogLevel> {
    match level {
        "warn" => Some(LogLevel::Warn),
        "error" => Some(LogLevel::Error),
        _ => None,
    }
}

async fn logs_get(State(state): State<AppState>, jar: SignedCookieJar, Query(q): Query<LogsQuery>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let db = &state.db;

    let printer_id: Option<i64> = q.printer_id.trim().parse::<i64>().ok();
    let min_level = parse_min_level(q.level.trim());

    let logs = match db.list_recent_logs(printer_id, min_level, 300).await {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let last_log_id = logs.last().map(|l| l.id).unwrap_or(0);
    let log_rows = logs
        .iter()
        .map(|l| LogRow {
            created_at: fmt_ts(&l.created_at),
            level: l.level.as_str().to_string(),
            source: l.source.as_str().to_string(),
            printer_name: l.printer_name.clone().unwrap_or_default(),
            message: l.message.clone(),
        })
        .collect();

    let printers = match db.list_printers(true, None).await {
        Ok(v) => v,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response(),
    };
    let printer_options =
        printers.into_iter().map(|p| LogPrinterOption { id: p.id, selected: Some(p.id) == printer_id, name: p.name }).collect();

    let retention_days = db.log_retention_days().await.unwrap_or(30).to_string();

    // Whitelisted, not just trimmed -- this gets interpolated into the
    // page as a literal (`|safe`) query-string fragment for the SSE
    // EventSource URL, so only values `parse_min_level` itself recognizes
    // are allowed through rather than echoing arbitrary query input.
    let level = q.level.trim();
    let level_param = match min_level {
        Some(LogLevel::Warn) => "warn",
        Some(LogLevel::Error) => "error",
        _ => "",
    };
    let mut stream_query_suffix = String::new();
    if let Some(pid) = printer_id {
        stream_query_suffix.push_str(&format!("&printer_id={pid}"));
    }
    if !level_param.is_empty() {
        stream_query_suffix.push_str(&format!("&level={level_param}"));
    }

    LogsTemplate {
        current_username: Some(user.username),
        can_manage: true,
        can_edit_printers: true,
        retention_days,
        printers: printer_options,
        level_all_selected: level.is_empty(),
        level_warn_selected: level == "warn",
        level_error_selected: level == "error",
        logs: log_rows,
        last_log_id,
        stream_query_suffix,
    }
    .into_response()
}

#[derive(Deserialize, Default)]
struct RetentionFormBody {
    #[serde(default)]
    retention_days: String,
}

/// 0 means "keep forever" (see `Db::purge_old_logs`); 3650 (~10 years) is
/// just a sanity ceiling against a typo locking in an effectively-infinite
/// value by accident.
const MAX_LOG_RETENTION_DAYS: i64 = 3650;

async fn logs_retention_post(State(state): State<AppState>, jar: SignedCookieJar, Form(body): Form<RetentionFormBody>) -> Response {
    if let Err(r) = require_manager(&state, &jar).await {
        return r;
    }
    if let Ok(days) = body.retention_days.trim().parse::<i64>() {
        if (0..=MAX_LOG_RETENTION_DAYS).contains(&days) {
            if let Err(e) = state.db.set_log_retention_days(days).await {
                tracing::warn!("failed to save log retention setting: {e}");
            }
        }
    }
    Redirect::to("/logs").into_response()
}

#[derive(Deserialize, Default)]
struct LogsStreamQuery {
    #[serde(default)]
    after: i64,
    #[serde(default)]
    printer_id: String,
    #[serde(default)]
    level: String,
}

/// Server-Sent-Events tail: every 2 seconds, re-queries for log rows newer
/// than the last one sent and pushes each as its own `data: <json>` event.
/// Filters (`printer_id`/`level`) are fixed for the lifetime of one
/// connection -- changing a filter on the page closes this `EventSource`
/// and opens a new one with the new query string instead of trying to
/// change this stream's filter mid-flight.
async fn logs_stream(State(state): State<AppState>, jar: SignedCookieJar, Query(q): Query<LogsStreamQuery>) -> Response {
    if let Err(r) = require_manager(&state, &jar).await {
        return r;
    }
    let db = state.db.clone();
    let printer_id: Option<i64> = q.printer_id.trim().parse::<i64>().ok();
    let min_level = parse_min_level(q.level.trim());
    let mut last_id = q.after;

    let stream = async_stream::stream! {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            match db.list_logs_after(last_id, printer_id, min_level, 200).await {
                Ok(rows) => {
                    for row in rows {
                        last_id = row.id;
                        let payload = serde_json::to_string(&row).unwrap_or_else(|_| "{}".to_string());
                        yield Ok::<_, Infallible>(Event::default().data(payload));
                    }
                }
                Err(e) => tracing::warn!("logs_stream query failed: {e}"),
            }
        }
    };

    Sse::new(stream).keep_alive(KeepAlive::default()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_json_is_valid_json_that_cannot_close_the_script_block() {
        let nasty = vec!["\"quoted\" </script><script>alert(1)</script> & <!--"];
        let out = script_json(&nasty);
        assert!(!out.contains(['<', '>', '&']), "{out}");
        assert_eq!(serde_json::from_str::<Vec<String>>(&out).unwrap(), nasty);
    }
}
