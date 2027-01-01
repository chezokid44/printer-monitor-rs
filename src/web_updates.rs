//! The Updates part of the Settings page. Manager only. See update.rs.

use axum::extract::{Form, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_extra::extract::cookie::SignedCookieJar;
use serde::Deserialize;
use serde_json::json;

use crate::db::{Db, DbError};
use crate::update::{self, Install};
use crate::web::{fmt_ts, log_admin_action, require_manager, settings_page, AppState, Rejected};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/settings/updates", post(checks_post))
        .route("/settings/updates/check", post(check_post))
        .route("/settings/updates/install", post(install_post))
        .route("/settings/updates/status", get(status_get))
}

pub(crate) struct UpdatesView {
    pub(crate) current: &'static str,
    /// A newer version, if there is one.
    pub(crate) available: Option<String>,
    pub(crate) release_url: String,
    pub(crate) last_checked: Option<String>,
    pub(crate) checks_on: bool,
    pub(crate) can_install: bool,
    pub(crate) running: bool,
    /// What the last update, or the current one, had to say.
    pub(crate) message: String,
    pub(crate) failed: bool,
}

pub(crate) async fn updates_view(db: &Db) -> Result<UpdatesView, DbError> {
    update::log_outcome(db).await?;
    let available = update::available(db).await?;
    let status = update::status();
    Ok(UpdatesView {
        current: update::CURRENT_VERSION,
        release_url: available.as_deref().map(update::release_url).unwrap_or_default(),
        available,
        last_checked: update::last_checked(db).await?.map(|t| format!("{} UTC", fmt_ts(&t))),
        checks_on: update::checks_enabled(db).await?,
        can_install: update::install_kind() != Install::Other,
        running: status.as_ref().is_some_and(|s| s.state == update::State::Running),
        failed: status.as_ref().is_some_and(|s| s.state == update::State::Failed),
        message: status.map(|s| s.message).unwrap_or_default(),
    })
}

#[derive(Deserialize, Default)]
struct ChecksFormBody {
    enabled: Option<String>,
}

async fn checks_post(State(state): State<AppState>, jar: SignedCookieJar, Form(body): Form<ChecksFormBody>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let enabled = body.enabled.is_some();
    if let Err(e) = update::set_checks_enabled(&state.db, enabled).await {
        return settings_page(&state.db, user, false, Some(Rejected::Update(e.to_string()))).await;
    }
    let change = if enabled { "on" } else { "off" };
    log_admin_action(&state.db, None, format!("Daily checks for updates turned {change} by {}", user.username)).await;
    Redirect::to("/settings?saved=1").into_response()
}

async fn check_post(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    match update::check(&state.db).await {
        Ok(_) => Redirect::to("/settings#updates").into_response(),
        Err(e) => settings_page(&state.db, user, false, Some(Rejected::Update(format!("Could not check for updates: {e:#}.")))).await,
    }
}

async fn install_post(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    log_admin_action(&state.db, None, format!("Update started by {}", user.username)).await;
    match update::start().await {
        Ok(()) => Redirect::to("/settings#updates").into_response(),
        Err(e) => settings_page(&state.db, user, false, Some(Rejected::Update(format!("Could not update: {e:#}.")))).await,
    }
}

/// Polled by the page during an update.
async fn status_get(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    if let Err(r) = require_manager(&state, &jar).await {
        return r;
    }
    let status = update::status();
    Json(json!({
        "running": status.as_ref().is_some_and(|s| s.state == update::State::Running),
        "message": status.map(|s| s.message).unwrap_or_default(),
    }))
    .into_response()
}
