//! Sites pages: which subnets to search for printers, and the list of what
//! was found, from which printers are added to monitoring. Manager only,
//! except that everyone can see a site's printers. The search itself is in
//! discover.rs.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use axum_extra::extract::cookie::SignedCookieJar;
use serde::Deserialize;

use crate::db::DbError;
use crate::discover;
use crate::folders::{self, PrinterGroup};
use crate::models::{DiscoveredPrinter, Printer, PrinterInput, Site, SiteInput, User};
use crate::web::{current_user, fmt_ts, log_admin_action, require_manager, require_printer_editor, AppState};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/sites", get(sites_get))
        .route("/sites/add", get(add_site_get).post(add_site_post))
        .route("/sites/match", get(match_site_get))
        .route("/sites/:id", get(site_get))
        .route("/sites/:id/claim-printers", post(claim_printers_post))
        .route("/sites/:id/edit", get(edit_site_get).post(edit_site_post))
        .route("/sites/:id/scan", post(scan_site_post))
        .route("/sites/:id/scanning", post(site_scanning_post))
        .route("/sites/:id/add-printers", post(add_printers_post))
        .route("/sites/:id/delete", post(delete_site_post))
}

fn db_error(e: DbError) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response()
}

/// The logged-in manager and the site in the URL.
async fn manager_and_site(state: &AppState, jar: &SignedCookieJar, id: i64) -> Result<(User, Site), Response> {
    let user = require_manager(state, jar).await?;
    match state.db.get_site(id).await {
        Ok(Some(site)) => Ok((user, site)),
        Ok(None) => Err((StatusCode::NOT_FOUND, "site not found").into_response()),
        Err(e) => Err(db_error(e)),
    }
}

/// IP address -> id of every printer that isn't deleted.
async fn monitored_ips(state: &AppState) -> Result<HashMap<String, i64>, DbError> {
    Ok(state.db.list_printers(true, None).await?.into_iter().map(|p| (p.ip_address, p.id)).collect())
}

fn progress(state: &AppState, site_id: i64) -> Option<String> {
    state.site_scans.lock().unwrap().get(&site_id).map(|(done, total)| format!("{done} of {total} addresses"))
}

// ---------------------------------------------------------------------
// List
// ---------------------------------------------------------------------

struct SiteRow {
    id: i64,
    name: String,
    subnets: Vec<String>,
    scan_enabled: bool,
    scanning: Option<String>,
    last_scan: String,
    found: usize,
    new: usize,
}

#[derive(Template)]
#[template(path = "sites.html")]
struct SitesTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    scans_on: bool,
    sites: Vec<SiteRow>,
}

async fn sites_get(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let page = async {
        let monitored = monitored_ips(&state).await?;
        let mut sites = Vec::new();
        for site in state.db.list_sites().await? {
            let found = state.db.list_discovered_printers(site.id).await?;
            sites.push(SiteRow {
                scanning: progress(&state, site.id),
                last_scan: site.last_scan_started_at.map(|t| format!("{} UTC", fmt_ts(&t))).unwrap_or_else(|| "Never".to_string()),
                new: found.iter().filter(|f| !monitored.contains_key(&f.ip_address)).count(),
                found: found.len(),
                id: site.id,
                name: site.name,
                subnets: discover::describe_subnets(&site.subnets),
                scan_enabled: site.scan_enabled,
            });
        }
        Ok(SitesTemplate {
            current_username: Some(user.username),
            can_manage: true,
            can_edit_printers: true,
            scans_on: state.db.site_scans_enabled().await?,
            sites,
        })
    };
    page.await.map(IntoResponse::into_response).unwrap_or_else(db_error)
}

// ---------------------------------------------------------------------
// Add / edit / delete
// ---------------------------------------------------------------------

struct ProfileOption {
    id: i64,
    label: String,
    selected: bool,
}

#[derive(Template)]
#[template(path = "site_form.html")]
struct SiteFormTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    /// `None` when adding.
    site_id: Option<i64>,
    errors: Vec<String>,
    name: String,
    subnets: String,
    scan_enabled: bool,
    slow_scan: bool,
    ipp_only: bool,
    profiles: Vec<ProfileOption>,
    max_addresses: usize,
}

#[derive(Deserialize, Default)]
struct SiteFormBody {
    #[serde(default)]
    name: String,
    #[serde(default)]
    subnets: String,
    #[serde(default)]
    snmp_profile_id: String,
    scan_enabled: Option<String>,
    slow_scan: Option<String>,
    ipp_only: Option<String>,
}

async fn site_form(state: &AppState, user: User, site_id: Option<i64>, input: SiteInput, errors: Vec<String>) -> Response {
    let profiles = match state.db.list_snmp_profiles().await {
        Ok(p) => p,
        Err(e) => return db_error(e),
    };
    SiteFormTemplate {
        current_username: Some(user.username),
        can_manage: true,
        can_edit_printers: true,
        site_id,
        errors,
        name: input.name,
        subnets: input.subnets,
        scan_enabled: input.scan_enabled,
        slow_scan: input.slow_scan,
        ipp_only: input.ipp_only,
        profiles: profiles
            .into_iter()
            .map(|p| ProfileOption {
                id: p.id,
                label: format!("{} ({})", p.name, p.version.label()),
                selected: Some(p.id) == input.snmp_profile_id,
            })
            .collect(),
        max_addresses: discover::MAX_ADDRESSES,
    }
    .into_response()
}

fn check_form(body: SiteFormBody) -> (SiteInput, Vec<String>) {
    let input = SiteInput {
        name: body.name.trim().to_string(),
        subnets: body.subnets.trim().to_string(),
        scan_enabled: body.scan_enabled.is_some(),
        slow_scan: body.slow_scan.is_some(),
        ipp_only: body.ipp_only.is_some(),
        snmp_profile_id: body.snmp_profile_id.parse().ok(),
    };
    let mut errors = Vec::new();
    if input.name.is_empty() {
        errors.push("Name is required.".to_string());
    } else if input.name.chars().count() > 150 {
        errors.push("Name is too long (150 characters at most).".to_string());
    }
    if input.subnets.chars().count() > 1000 {
        errors.push("The subnet list is too long (1000 characters at most).".to_string());
    } else if let Err(e) = discover::parse_subnets(&input.subnets) {
        errors.push(e);
    }
    (input, errors)
}

async fn add_site_get(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    match require_manager(&state, &jar).await {
        Ok(user) => {
            let blank = SiteInput {
                name: String::new(),
                subnets: String::new(),
                scan_enabled: true,
                slow_scan: false,
                ipp_only: false,
                snmp_profile_id: None,
            };
            site_form(&state, user, None, blank, Vec::new()).await
        }
        Err(r) => r,
    }
}

async fn add_site_post(State(state): State<AppState>, jar: SignedCookieJar, Form(body): Form<SiteFormBody>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let (input, errors) = check_form(body);
    if !errors.is_empty() {
        return site_form(&state, user, None, input, errors).await;
    }
    match state.db.create_site(&input).await {
        Ok(id) => {
            log_admin_action(&state.db, None, format!("Site '{}' added by {}", input.name, user.username)).await;
            Redirect::to(&format!("/sites/{id}")).into_response()
        }
        Err(e) => db_error(e),
    }
}

async fn edit_site_get(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    match manager_and_site(&state, &jar, id).await {
        Ok((user, s)) => {
            let input = SiteInput {
                name: s.name,
                subnets: s.subnets,
                scan_enabled: s.scan_enabled,
                slow_scan: s.slow_scan,
                ipp_only: s.ipp_only,
                snmp_profile_id: s.snmp_profile_id,
            };
            site_form(&state, user, Some(id), input, Vec::new()).await
        }
        Err(r) => r,
    }
}

async fn edit_site_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>, Form(body): Form<SiteFormBody>) -> Response {
    let (user, _) = match manager_and_site(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let (input, errors) = check_form(body);
    if !errors.is_empty() {
        return site_form(&state, user, Some(id), input, errors).await;
    }
    let save = async {
        state.db.update_site(id, &input).await?;
        // Forget what was found on subnets that are no longer part of it.
        let addresses = discover::parse_subnets(&input.subnets).unwrap_or_default();
        for f in state.db.list_discovered_printers(id).await? {
            if !f.ip_address.parse::<Ipv4Addr>().is_ok_and(|ip| addresses.contains(&ip)) {
                state.db.delete_discovered_printer(f.id).await?;
            }
        }
        Ok(())
    };
    if let Err(e) = save.await {
        return db_error(e);
    }
    log_admin_action(&state.db, None, format!("Site '{}' edited by {}", input.name, user.username)).await;
    Redirect::to(&format!("/sites/{id}")).into_response()
}

async fn delete_site_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    let (user, site) = match manager_and_site(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(e) = state.db.delete_site(id).await {
        return db_error(e);
    }
    log_admin_action(&state.db, None, format!("Site '{}' deleted by {}", site.name, user.username)).await;
    Redirect::to("/sites").into_response()
}

// ---------------------------------------------------------------------
// One site: found printers, scanning
// ---------------------------------------------------------------------

struct FoundRow {
    id: i64,
    ip_address: String,
    model: String,
    serial: String,
    protocol: String,
    last_seen: String,
    /// Set if this address is already monitored.
    printer_id: Option<i64>,
}

#[derive(Template)]
#[template(path = "site.html")]
struct SiteTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    id: i64,
    name: String,
    subnets: Vec<String>,
    scan_enabled: bool,
    slow_scan: bool,
    ipp_only: bool,
    /// The switch for all sites, on the Settings page.
    scans_on: bool,
    interval_hours: i64,
    has_snmp: bool,
    scanning: Option<String>,
    last_scan: Option<String>,
    last_result: String,
    groups: Vec<PrinterGroup>,
    printer_count: usize,
    folder_error: Option<&'static str>,
    /// Printers on this site's subnets that have no site.
    unassigned: usize,
    found: Vec<FoundRow>,
    new_count: usize,
    added: Option<i64>,
}

#[derive(Deserialize, Default)]
struct SiteQuery {
    /// How many printers were just added.
    added: Option<i64>,
    folder_error: Option<String>,
}

async fn site_get(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>, Query(q): Query<SiteQuery>) -> Response {
    let Some(user) = current_user(&state, &jar).await else {
        return Redirect::to("/login").into_response();
    };
    let site = match state.db.get_site(id).await {
        Ok(Some(site)) => site,
        Ok(None) => return (StatusCode::NOT_FOUND, "site not found").into_response(),
        Err(e) => return db_error(e),
    };
    let page = async {
        let all = state.db.list_printers(true, None).await?;
        let groups = folders::site_groups(&state.db, id).await?;
        let monitored: HashMap<String, i64> = all.iter().map(|p| (p.ip_address.clone(), p.id)).collect();
        let mut found = state.db.list_discovered_printers(id).await?;
        found.sort_by_key(|f| (monitored.contains_key(&f.ip_address), f.ip_address.parse::<Ipv4Addr>().ok()));
        let found: Vec<FoundRow> = found
            .into_iter()
            .map(|f| FoundRow {
                id: f.id,
                printer_id: monitored.get(&f.ip_address).copied(),
                ip_address: f.ip_address,
                model: f.model,
                serial: f.serial,
                protocol: f.protocol.to_uppercase(),
                last_seen: format!("{} UTC", fmt_ts(&f.last_seen_at)),
            })
            .collect();
        Ok(SiteTemplate {
            current_username: Some(user.username),
            can_manage: user.role.is_manager(),
            can_edit_printers: user.role.can_edit_printers(),
            id,
            printer_count: folders::count(&groups),
            groups,
            folder_error: folders::error_message(q.folder_error.as_deref()),
            unassigned: without_site(&all, &site).count(),
            name: site.name,
            subnets: discover::describe_subnets(&site.subnets),
            scan_enabled: site.scan_enabled,
            slow_scan: site.slow_scan,
            ipp_only: site.ipp_only,
            scans_on: state.db.site_scans_enabled().await?,
            interval_hours: state.db.site_scan_interval_hours().await?,
            has_snmp: site.snmp_profile_id.is_some() || state.db.has_default_snmp_community().await?,
            scanning: progress(&state, id),
            last_scan: site.last_scan_started_at.map(|t| format!("{} UTC", fmt_ts(&t))),
            last_result: site.last_result,
            new_count: found.iter().filter(|f| f.printer_id.is_none()).count(),
            found,
            added: q.added,
        })
    };
    page.await.map(IntoResponse::into_response).unwrap_or_else(db_error)
}

/// Printers on the site's subnets that aren't listed under any site.
fn without_site<'a>(printers: &'a [Printer], site: &Site) -> impl Iterator<Item = &'a Printer> {
    let addresses = discover::parse_subnets(&site.subnets).unwrap_or_default();
    let on_site = move |p: &&Printer| p.ip_address.parse::<Ipv4Addr>().is_ok_and(|ip| addresses.contains(&ip));
    printers.iter().filter(|p| p.site_id.is_none()).filter(on_site)
}

/// Lists those printers under this site.
async fn claim_printers_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    let (user, site) = match manager_and_site(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let claim = async {
        for p in without_site(&state.db.list_printers(true, None).await?, &site) {
            if state.db.put_printer_in_site(p.id, id).await? {
                let message = format!("Printer '{}' put in site '{}' by {}", p.name, site.name, user.username);
                log_admin_action(&state.db, Some(p.id), message).await;
            }
        }
        Ok(())
    };
    match claim.await {
        Ok(()) => Redirect::to(&format!("/sites/{id}")).into_response(),
        Err(e) => db_error(e),
    }
}

#[derive(Deserialize)]
struct MatchQuery {
    ip: String,
}

/// The id of the site whose subnets contain an address, or nothing. The
/// "Add a printer" page selects it, so operators can use this too.
async fn match_site_get(State(state): State<AppState>, jar: SignedCookieJar, Query(q): Query<MatchQuery>) -> Response {
    if let Err(r) = require_printer_editor(&state, &jar).await {
        return r;
    }
    let sites = match state.db.list_sites().await {
        Ok(s) => s,
        Err(e) => return db_error(e),
    };
    let Ok(ip) = q.ip.parse::<Ipv4Addr>() else {
        return String::new().into_response();
    };
    let site = sites.iter().find(|s| discover::parse_subnets(&s.subnets).is_ok_and(|a| a.contains(&ip)));
    site.map(|s| s.id.to_string()).unwrap_or_default().into_response()
}

/// "Scan now" for a site: starts the scan and returns straight away, as it
/// can take minutes. The site's page shows the progress.
async fn scan_site_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    let (user, site) = match manager_and_site(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let back = Redirect::to(&format!("/sites/{id}")).into_response();
    match state.db.site_scan_allowed(id).await {
        Ok(true) => {}
        Ok(false) => return back,
        Err(e) => return db_error(e),
    }
    if progress(&state, id).is_some() {
        return back;
    }
    match state.db.start_site_scan(&site).await {
        Ok(true) => {}
        // Someone else started one a moment ago.
        Ok(false) => return back,
        Err(e) => return db_error(e),
    }
    log_admin_action(&state.db, None, format!("Scan of site '{}' started by {}", site.name, user.username)).await;
    tokio::spawn(async move {
        if let Err(e) = discover::scan_site(&state.db, &state.site_scans, &site).await {
            tracing::error!("scan of site '{}' failed: {e}", site.name);
        }
    });
    back
}

#[derive(Deserialize, Default)]
struct ScanningBody {
    #[serde(default)]
    enabled: String,
}

/// Turns this site's scans on or off.
async fn site_scanning_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>, Form(body): Form<ScanningBody>) -> Response {
    let (user, site) = match manager_and_site(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let enabled = body.enabled == "1";
    if let Err(e) = state.db.set_site_scan_enabled(id, enabled).await {
        return db_error(e);
    }
    let change = if enabled { "on" } else { "off" };
    log_admin_action(&state.db, None, format!("Scans of site '{}' turned {change} by {}", site.name, user.username)).await;
    Redirect::to(&format!("/sites/{id}")).into_response()
}

/// Adds the ticked printers (fields `found_<id>`), or every new one if the
/// "add all" button was used, to monitoring.
async fn add_printers_post(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Path(id): Path<i64>,
    Form(fields): Form<HashMap<String, String>>,
) -> Response {
    let (user, site) = match manager_and_site(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let all = fields.contains_key("all");
    let add = async {
        let monitored = monitored_ips(&state).await?;
        let mut added = 0;
        for f in state.db.list_discovered_printers(id).await? {
            let chosen = all || fields.contains_key(&format!("found_{}", f.id));
            if !chosen || monitored.contains_key(&f.ip_address) {
                continue;
            }
            let printer = new_printer(&f, &site);
            let profiles: Vec<i64> = site.snmp_profile_id.into_iter().collect();
            let printer_id = state.db.create_printer(&printer, &profiles, Some(user.id)).await?;
            let message = format!("Printer '{}' added from site '{}' by {}", printer.name, site.name, user.username);
            log_admin_action(&state.db, Some(printer_id), message).await;
            added += 1;
        }
        Ok(added)
    };
    match add.await {
        Ok(added) => Redirect::to(&format!("/sites/{id}?added={added}")).into_response(),
        Err(e) => db_error(e),
    }
}

fn new_printer(f: &DiscoveredPrinter, site: &Site) -> PrinterInput {
    let model = if f.model.is_empty() { "Printer" } else { &f.model };
    PrinterInput {
        name: format!("{model} ({})", f.ip_address),
        ip_address: f.ip_address.clone(),
        hostname: String::new(),
        location: String::new(),
        site_id: Some(site.id),
        folder_id: None,
        snmp_port: 161,
        snmp_disabled: false,
        ipp_enabled: f.protocol == "ipp",
        ipp_port: 631,
        ipp_use_tls: f.ipp_use_tls,
        ipp_path: f.ipp_path.clone(),
        web_panel_override_url: String::new(),
        enabled: true,
        notes: String::new(),
    }
}
