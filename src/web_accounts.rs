//! The manager-only pages that list, add, edit and delete user accounts and SNMP
//! credential profiles.

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use axum_extra::extract::cookie::SignedCookieJar;
use chrono::Utc;
use serde::Deserialize;

use crate::crypto;
use crate::db::{Db, DbError, UserUpdate};
use crate::folders::Link;
use crate::models::{Role, SnmpCredentialProfile, SnmpVersionChoice, User};
use crate::web::{fmt_ts, log_admin_action, require_manager, session_cookie, AppState};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/users", get(users_get))
        .route("/users/add", get(add_user_get).post(add_user_post))
        .route("/users/:id/edit", get(edit_user_get).post(edit_user_post))
        .route("/users/:id/delete", post(delete_user_post))
        .route("/snmp-profiles", get(profiles_get))
        .route("/snmp-profiles/add", get(add_profile_get).post(add_profile_post))
        .route("/snmp-profiles/:id/edit", get(edit_profile_get).post(edit_profile_post))
        .route("/snmp-profiles/:id/delete", post(delete_profile_post))
}

fn db_error(e: DbError) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response()
}

#[derive(Deserialize, Default)]
struct ListQuery {
    /// Set by the redirect after a form was saved.
    #[serde(default)]
    saved: String,
    /// Likewise after something was deleted.
    #[serde(default)]
    deleted: String,
}

// -----------------------------------------------------------------------
// Users
// -----------------------------------------------------------------------

struct UserRow {
    id: i64,
    username: String,
    role: &'static str,
    created: String,
    is_self: bool,
}

#[derive(Template)]
#[template(path = "users.html")]
struct UsersTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    users: Vec<UserRow>,
    saved: bool,
    deleted: bool,
}

async fn users_get(State(state): State<AppState>, jar: SignedCookieJar, Query(q): Query<ListQuery>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let users = match state.db.list_users().await {
        Ok(v) => v,
        Err(e) => return db_error(e),
    };
    UsersTemplate {
        users: users
            .into_iter()
            .map(|u| UserRow {
                role: match u.role {
                    Role::Manager => "Manager",
                    Role::Operator => "Operator",
                    Role::Viewer => "Viewer",
                },
                created: fmt_ts(&u.created_at),
                is_self: u.id == user.id,
                id: u.id,
                username: u.username,
            })
            .collect(),
        current_username: Some(user.username),
        can_manage: true,
        can_edit_printers: true,
        saved: !q.saved.is_empty(),
        deleted: !q.deleted.is_empty(),
    }
    .into_response()
}

#[derive(Template)]
#[template(path = "user_form.html")]
struct UserFormTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    /// The name of the account being edited; `None` when adding one.
    editing: Option<String>,
    errors: Vec<String>,
    username_value: String,
    role: String,
}

#[derive(Deserialize, Default)]
struct UserFormBody {
    #[serde(default)]
    username: String,
    /// Blank when editing means "leave it as it is".
    #[serde(default)]
    password: String,
    #[serde(default)]
    role: String,
}

fn user_form(user: User, editing: Option<String>, errors: Vec<String>, username_value: String, role: Role) -> Response {
    UserFormTemplate {
        current_username: Some(user.username),
        can_manage: true,
        can_edit_printers: true,
        editing,
        errors,
        username_value,
        role: role.as_str().to_string(),
    }
    .into_response()
}

fn save_error(e: DbError, taken: &str) -> String {
    if e.is_duplicate() {
        taken.to_string()
    } else {
        format!("Could not save: {e}")
    }
}

const USERNAME_TAKEN: &str = "That username is already taken.";

/// The submitted name and, if one was given, the hash of the new password.
fn check_user_form(body: &UserFormBody, password_required: bool) -> Result<(String, Option<String>), Vec<String>> {
    let mut errors = Vec::new();
    let username = body.username.trim().to_string();
    if username.is_empty() {
        errors.push("Username is required.".to_string());
    }
    let change_password = password_required || !body.password.is_empty();
    if change_password && body.password.len() < 8 {
        errors.push("Password must be at least 8 characters.".to_string());
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    if !change_password {
        return Ok((username, None));
    }
    match crypto::hash_password(&body.password) {
        Ok(hash) => Ok((username, Some(hash))),
        Err(e) => Err(vec![format!("Could not hash password: {e}")]),
    }
}

async fn add_user_get(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    match require_manager(&state, &jar).await {
        Ok(user) => user_form(user, None, Vec::new(), String::new(), Role::Viewer),
        Err(r) => r,
    }
}

async fn add_user_post(State(state): State<AppState>, jar: SignedCookieJar, Form(body): Form<UserFormBody>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let role = Role::from_str_opt(&body.role).unwrap_or(Role::Viewer);
    let errors = match check_user_form(&body, true) {
        Ok((username, hash)) => match state.db.create_user(&username, &hash.unwrap_or_default(), role).await {
            Ok(_) => {
                log_admin_action(&state.db, None, format!("User '{username}' added by {}", user.username)).await;
                return Redirect::to("/users?saved=1").into_response();
            }
            Err(e) => vec![save_error(e, USERNAME_TAKEN)],
        },
        Err(errors) => errors,
    };
    user_form(user, None, errors, body.username, role)
}

async fn manager_and_account(state: &AppState, jar: &SignedCookieJar, id: i64) -> Result<(User, User), Response> {
    let user = require_manager(state, jar).await?;
    match state.db.get_user_by_id(id).await {
        Ok(Some(account)) => Ok((user, account)),
        Ok(None) => Err((StatusCode::NOT_FOUND, "user not found").into_response()),
        Err(e) => Err(db_error(e)),
    }
}

async fn edit_user_get(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    match manager_and_account(&state, &jar, id).await {
        Ok((user, account)) => user_form(user, Some(account.username.clone()), Vec::new(), account.username, account.role),
        Err(r) => r,
    }
}

async fn edit_user_post(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Path(id): Path<i64>,
    Form(body): Form<UserFormBody>,
) -> Response {
    let (user, account) = match manager_and_account(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // Unlike when adding, never guess: that could take away someone's access.
    let role = Role::from_str_opt(&body.role).unwrap_or(account.role);
    let errors = match check_user_form(&body, false) {
        Ok((username, hash)) => match state.db.update_user(id, &username, role, hash.as_deref()).await {
            Ok(UserUpdate::Saved) => {
                let mut changes = Vec::new();
                if username != account.username {
                    changes.push(format!("renamed to '{username}'"));
                }
                if role != account.role {
                    changes.push(format!("role changed from {} to {}", account.role.as_str(), role.as_str()));
                }
                if hash.is_some() {
                    changes.push("password changed".to_string());
                }
                if !changes.is_empty() {
                    let message = format!("User '{}' edited by {}: {}", account.username, user.username, changes.join(", "));
                    log_admin_action(&state.db, None, message).await;
                }
                // Managers who gave up their own role can't see the list.
                let next = if id == user.id && !role.is_manager() { "/" } else { "/users?saved=1" };
                if id != user.id {
                    return Redirect::to(next).into_response();
                }
                // Changing a password ends that account's sessions; keep this one.
                return match state.db.get_user_by_id(id).await {
                    Ok(Some(me)) => (jar.add(session_cookie(&me)), Redirect::to(next)).into_response(),
                    Ok(None) => Redirect::to("/login").into_response(),
                    Err(e) => db_error(e),
                };
            }
            Ok(UserUpdate::LastManager) => {
                vec!["This is the only manager account. Make someone else a manager before changing its role.".to_string()]
            }
            Err(e) => vec![save_error(e, USERNAME_TAKEN)],
        },
        Err(errors) => errors,
    };
    user_form(user, Some(account.username), errors, body.username, role)
}

async fn delete_user_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    let (user, account) = match manager_and_account(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if id == user.id {
        return (StatusCode::BAD_REQUEST, "You can't delete your own account. Ask another manager to do it.").into_response();
    }
    match state.db.delete_user(id).await {
        Ok(true) => {
            log_admin_action(&state.db, None, format!("User '{}' deleted by {}", account.username, user.username)).await;
            Redirect::to("/users?deleted=1").into_response()
        }
        // Only if the other managers went in the meantime.
        Ok(false) => (StatusCode::CONFLICT, "This is the only manager account, so it can't be deleted.").into_response(),
        Err(e) => db_error(e),
    }
}

// -----------------------------------------------------------------------
// SNMP credential profiles
// -----------------------------------------------------------------------

struct SelectOption {
    value: String,
    label: String,
    selected: bool,
}

struct ProfileRow {
    id: i64,
    name: String,
    version: &'static str,
    username: String,
    security: String,
    updated: String,
    /// E.g. "2 printers and 1 site"; empty if unused.
    used_by: String,
}

#[derive(Template)]
#[template(path = "snmp_profiles.html")]
struct ProfilesTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    profiles: Vec<ProfileRow>,
    saved: bool,
    deleted: bool,
}

fn version_label(version: SnmpVersionChoice) -> &'static str {
    match version {
        SnmpVersionChoice::V1 => "SNMPv1",
        SnmpVersionChoice::V2c => "SNMPv2c",
        SnmpVersionChoice::V3 => "SNMPv3",
    }
}

fn usage_text(printers: i64, sites: i64) -> String {
    let count = |n: i64, what: &str| (n > 0).then(|| format!("{n} {what}{}", if n == 1 { "" } else { "s" }));
    [count(printers, "printer"), count(sites, "site")].into_iter().flatten().collect::<Vec<_>>().join(" and ")
}

/// Without the part in brackets, to keep the table narrow.
fn label(options: Vec<SelectOption>) -> String {
    let selected = options.into_iter().find(|o| o.selected);
    selected.map(|o| o.label.split(" (").next().unwrap_or_default().to_string()).unwrap_or_else(|| "Unknown".to_string())
}

async fn profiles_get(State(state): State<AppState>, jar: SignedCookieJar, Query(q): Query<ListQuery>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let profiles = match state.db.list_snmp_profiles().await {
        Ok(v) => v,
        Err(e) => return db_error(e),
    };
    let usage = match state.db.snmp_profile_usage().await {
        Ok(v) => v,
        Err(e) => return db_error(e),
    };
    ProfilesTemplate {
        current_username: Some(user.username),
        can_manage: true,
        can_edit_printers: true,
        profiles: profiles
            .into_iter()
            .map(|p| {
                let v3 = p.version == SnmpVersionChoice::V3;
                let (printers, sites) = usage.get(&p.id).copied().unwrap_or_default();
                ProfileRow {
                    id: p.id,
                    name: p.name,
                    version: version_label(p.version),
                    security: match (v3, p.auth_protocol.as_str(), p.priv_protocol.as_str()) {
                        (false, ..) => "Community string".to_string(),
                        (true, "none", _) => "None".to_string(),
                        (true, auth, "none") => label(auth_protocol_options(auth)),
                        (true, auth, privacy) => {
                            format!("{} and {}", label(auth_protocol_options(auth)), label(priv_protocol_options(privacy)))
                        }
                    },
                    username: if v3 { p.username } else { String::new() },
                    updated: fmt_ts(&p.updated_at),
                    used_by: usage_text(printers, sites),
                }
            })
            .collect(),
        saved: !q.saved.is_empty(),
        deleted: !q.deleted.is_empty(),
    }
    .into_response()
}

struct UsingPrinter {
    id: i64,
    name: String,
    ip_address: String,
    deleted: bool,
}

/// What uses the profile being edited. Empty when adding one.
#[derive(Default)]
struct ProfileUse {
    /// As in the list.
    summary: String,
    printers: Vec<UsingPrinter>,
    sites: Vec<Link>,
}

impl ProfileUse {
    /// A long list starts closed, to keep the form in sight.
    fn starts_open(&self) -> bool {
        self.printers.len() + self.sites.len() <= 10
    }
}

async fn profile_use(db: &Db, id: i64) -> Result<ProfileUse, DbError> {
    let printers = db.printers_using_snmp_profile(id).await?;
    let sites: Vec<Link> = db
        .list_sites()
        .await?
        .into_iter()
        .filter(|s| s.snmp_profile_id == Some(id))
        .map(|s| Link { url: format!("/sites/{}", s.id), name: s.name })
        .collect();
    Ok(ProfileUse {
        summary: usage_text(printers.len() as i64, sites.len() as i64),
        printers: printers
            .into_iter()
            .map(|p| UsingPrinter { id: p.id, deleted: p.is_deleted(), name: p.name, ip_address: p.ip_address })
            .collect(),
        sites,
    })
}

#[derive(Template)]
#[template(path = "snmp_profile_form.html")]
struct ProfileFormTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    /// The name of the profile being edited; `None` when adding one.
    editing: Option<String>,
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
    /// Which secrets are saved. Only ever that, never the secrets themselves.
    has_community: bool,
    has_auth_password: bool,
    has_priv_password: bool,
    used_by: ProfileUse,
}

#[derive(Deserialize, Default)]
struct ProfileFormBody {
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
    [
        ("none", "None"),
        ("md5", "MD5 (HMAC-MD5-96)"),
        ("sha", "SHA-1 (HMAC-SHA-96)"),
        ("sha224", "SHA-224"),
        ("sha256", "SHA-256"),
        ("sha384", "SHA-384"),
        ("sha512", "SHA-512"),
    ]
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

/// Shows `body` in the form. `saved` is the profile being edited, if any.
fn profile_form(
    user: User,
    saved: Option<&SnmpCredentialProfile>,
    used_by: ProfileUse,
    errors: Vec<String>,
    body: ProfileFormBody,
) -> Response {
    ProfileFormTemplate {
        current_username: Some(user.username),
        can_manage: true,
        can_edit_printers: true,
        editing: saved.map(|p| p.name.clone()),
        errors,
        name: body.name,
        version: SnmpVersionChoice::from_str(&body.version).as_str().to_string(),
        community: body.community,
        snmp_username: body.username,
        auth_protocol_options: auth_protocol_options(&body.auth_protocol),
        auth_password: body.auth_password,
        priv_protocol_options: priv_protocol_options(&body.priv_protocol),
        priv_password: body.priv_password,
        context_name: body.context_name,
        context_engine_id: body.context_engine_id,
        has_community: saved.is_some_and(|p| !p.community.is_empty()),
        has_auth_password: saved.is_some_and(|p| !p.auth_password.is_empty()),
        has_priv_password: saved.is_some_and(|p| !p.priv_password.is_empty()),
        used_by,
    }
    .into_response()
}

/// The profile to save. A secret left blank keeps the one in `saved`, unless
/// the protocol it was for has been turned off.
fn profile_from_form(body: &ProfileFormBody, saved: Option<&SnmpCredentialProfile>) -> Result<SnmpCredentialProfile, Vec<String>> {
    let protocol = |value: &str| if value.is_empty() { "none".to_string() } else { value.to_string() };
    let secret = |typed: &str, kept: fn(&SnmpCredentialProfile) -> &String| match saved {
        Some(p) if typed.is_empty() => kept(p).clone(),
        _ => typed.to_string(),
    };
    let mut profile = SnmpCredentialProfile {
        id: saved.map(|p| p.id).unwrap_or(0),
        name: body.name.trim().to_string(),
        version: SnmpVersionChoice::from_str(&body.version),
        community: secret(body.community.trim(), |p| &p.community),
        username: body.username.trim().to_string(),
        auth_protocol: protocol(&body.auth_protocol),
        auth_password: secret(&body.auth_password, |p| &p.auth_password),
        priv_protocol: protocol(&body.priv_protocol),
        priv_password: secret(&body.priv_password, |p| &p.priv_password),
        context_name: body.context_name.trim().to_string(),
        context_engine_id: body.context_engine_id.trim().to_string(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    if profile.auth_protocol == "none" {
        profile.auth_password.clear();
    }
    if profile.priv_protocol == "none" {
        profile.priv_password.clear();
    }
    let mut errors = Vec::new();
    if profile.name.is_empty() {
        errors.push("Name is required.".to_string());
    }
    errors.extend(profile.validate().into_iter().map(|(_, message)| message));
    if errors.is_empty() {
        Ok(profile)
    } else {
        Err(errors)
    }
}

const PROFILE_NAME_TAKEN: &str = "There's already a profile with that name.";

async fn add_profile_get(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    match require_manager(&state, &jar).await {
        Ok(user) => {
            let body = ProfileFormBody {
                version: "v2c".to_string(),
                auth_protocol: "none".to_string(),
                priv_protocol: "none".to_string(),
                ..Default::default()
            };
            profile_form(user, None, ProfileUse::default(), Vec::new(), body)
        }
        Err(r) => r,
    }
}

async fn add_profile_post(State(state): State<AppState>, jar: SignedCookieJar, Form(body): Form<ProfileFormBody>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let errors = match profile_from_form(&body, None) {
        Ok(profile) => match state.db.create_snmp_profile(&profile).await {
            Ok(_) => {
                log_admin_action(&state.db, None, format!("SNMP profile '{}' added by {}", profile.name, user.username)).await;
                return Redirect::to("/snmp-profiles?saved=1").into_response();
            }
            Err(e) => vec![save_error(e, PROFILE_NAME_TAKEN)],
        },
        Err(errors) => errors,
    };
    profile_form(user, None, ProfileUse::default(), errors, body)
}

async fn manager_and_profile(state: &AppState, jar: &SignedCookieJar, id: i64) -> Result<(User, SnmpCredentialProfile), Response> {
    let user = require_manager(state, jar).await?;
    match state.db.get_snmp_profile(id).await {
        Ok(Some(profile)) => Ok((user, profile)),
        Ok(None) => Err((StatusCode::NOT_FOUND, "SNMP profile not found").into_response()),
        Err(e) => Err(db_error(e)),
    }
}

async fn edit_profile_get(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    let (user, saved) = match manager_and_profile(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let body = ProfileFormBody {
        name: saved.name.clone(),
        version: saved.version.as_str().to_string(),
        username: saved.username.clone(),
        auth_protocol: saved.auth_protocol.clone(),
        priv_protocol: saved.priv_protocol.clone(),
        context_name: saved.context_name.clone(),
        context_engine_id: saved.context_engine_id.clone(),
        ..Default::default()
    };
    match profile_use(&state.db, id).await {
        Ok(used_by) => profile_form(user, Some(&saved), used_by, Vec::new(), body),
        Err(e) => db_error(e),
    }
}

async fn edit_profile_post(
    State(state): State<AppState>,
    jar: SignedCookieJar,
    Path(id): Path<i64>,
    Form(body): Form<ProfileFormBody>,
) -> Response {
    let (user, saved) = match manager_and_profile(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let errors = match profile_from_form(&body, Some(&saved)) {
        Ok(profile) => match state.db.update_snmp_profile(&profile).await {
            Ok(()) => {
                log_admin_action(&state.db, None, format!("SNMP profile '{}' edited by {}", profile.name, user.username)).await;
                return Redirect::to("/snmp-profiles?saved=1").into_response();
            }
            Err(e) => vec![save_error(e, PROFILE_NAME_TAKEN)],
        },
        Err(errors) => errors,
    };
    match profile_use(&state.db, id).await {
        Ok(used_by) => profile_form(user, Some(&saved), used_by, errors, body),
        Err(e) => db_error(e),
    }
}

async fn delete_profile_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    let (user, profile) = match manager_and_profile(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match state.db.delete_snmp_profile(id).await {
        Ok(true) => {
            log_admin_action(&state.db, None, format!("SNMP profile '{}' deleted by {}", profile.name, user.username)).await;
            Redirect::to("/snmp-profiles?deleted=1").into_response()
        }
        // The list has no Delete link then, but it may have been out of date.
        Ok(false) => (StatusCode::CONFLICT, "This SNMP profile is in use, so it can't be deleted.").into_response(),
        Err(e) => db_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v3() -> ProfileFormBody {
        ProfileFormBody {
            name: "Office".into(),
            version: "v3".into(),
            username: "monitor".into(),
            auth_protocol: "sha".into(),
            auth_password: "auth-secret".into(),
            priv_protocol: "aes128".into(),
            priv_password: "priv-secret".into(),
            ..Default::default()
        }
    }

    #[test]
    fn blank_secrets_keep_the_saved_ones() {
        let saved = profile_from_form(&v3(), None).unwrap();
        let blank = ProfileFormBody { auth_password: String::new(), priv_password: String::new(), ..v3() };
        assert!(profile_from_form(&blank, None).is_err(), "there's nothing to keep when adding");
        let kept = profile_from_form(&blank, Some(&saved)).unwrap();
        assert_eq!((kept.auth_password.as_str(), kept.priv_password.as_str()), ("auth-secret", "priv-secret"));
        let changed = ProfileFormBody { auth_password: "new-secret".into(), ..blank };
        let changed = profile_from_form(&changed, Some(&saved)).unwrap();
        assert_eq!((changed.auth_password.as_str(), changed.priv_password.as_str()), ("new-secret", "priv-secret"));
    }

    #[test]
    fn usage_reads_naturally() {
        assert_eq!(usage_text(0, 0), "");
        assert_eq!(usage_text(1, 0), "1 printer");
        assert_eq!(usage_text(2, 1), "2 printers and 1 site");
    }

    #[test]
    fn turning_a_protocol_off_drops_its_secret() {
        let saved = profile_from_form(&v3(), None).unwrap();
        let body = ProfileFormBody { priv_protocol: "none".into(), priv_password: String::new(), auth_password: String::new(), ..v3() };
        let profile = profile_from_form(&body, Some(&saved)).unwrap();
        assert_eq!((profile.auth_password.as_str(), profile.priv_password.as_str()), ("auth-secret", ""));
    }
}
