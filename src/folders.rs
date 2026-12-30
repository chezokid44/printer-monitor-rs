//! Where printers are: sites, and folders inside them such as buildings and
//! floors. The tree on the left of every page, the grouped lists of printers,
//! and the pages and actions for folders.
//!
//! A place is written `3` (site 3) or `3/12` (folder 12 of site 3), and
//! nothing for no site, in forms and in the tree.

use std::collections::HashMap;

use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::Router;
use axum_extra::extract::cookie::SignedCookieJar;
use serde::Deserialize;

use crate::db::{Db, DbError};
use crate::models::{Folder, PollResult, Printer, Site, User};
use crate::web::{current_user, log_admin_action, require_manager, require_printer_editor, AppState, PrinterRow};

const MAX_NAME: usize = 100;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/tree", get(tree_get))
        .route("/sites/:id/folders", post(add_to_site_post))
        .route("/folders/:id", get(folder_get))
        .route("/folders/:id/folders", post(add_to_folder_post))
        .route("/folders/:id/rename", post(rename_post))
        .route("/folders/:id/delete", post(delete_post))
        .route("/printers/:id/move", post(move_printer_post))
}

fn db_error(e: DbError) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("database error: {e}")).into_response()
}

// ---------------------------------------------------------------------
// Places
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Place {
    pub site_id: Option<i64>,
    /// Only with a site.
    pub folder_id: Option<i64>,
}

impl Place {
    fn site(id: i64) -> Self {
        Place { site_id: Some(id), folder_id: None }
    }

    fn folder(f: &Folder) -> Self {
        Place { site_id: Some(f.site_id), folder_id: Some(f.id) }
    }

    fn url(&self) -> String {
        match (self.site_id, self.folder_id) {
            (_, Some(folder)) => format!("/folders/{folder}"),
            (Some(site), None) => format!("/sites/{site}"),
            (None, None) => "/".to_string(),
        }
    }
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.site_id, self.folder_id) {
            (Some(site), Some(folder)) => write!(f, "{site}/{folder}"),
            (Some(site), None) => write!(f, "{site}"),
            (None, _) => Ok(()),
        }
    }
}

pub struct Link {
    pub url: String,
    pub name: String,
}

/// All sites and their folders.
pub struct Places {
    sites: Vec<Site>,
    folders: Vec<Folder>,
}

impl Places {
    pub async fn load(db: &Db) -> Result<Self, DbError> {
        Ok(Self::new(db.list_sites().await?, db.list_folders().await?))
    }

    fn new(sites: Vec<Site>, mut folders: Vec<Folder>) -> Self {
        // If something was deleted at the same moment as it was used, show
        // what was in it one level up rather than nowhere.
        folders.retain(|f| sites.iter().any(|s| s.id == f.site_id));
        let known: HashMap<i64, i64> = folders.iter().map(|f| (f.id, f.site_id)).collect();
        for f in &mut folders {
            f.parent_id = f.parent_id.filter(|p| known.get(p) == Some(&f.site_id));
        }
        folders.sort_by_cached_key(|f| natural_key(&f.name));
        Places { sites, folders }
    }

    /// The place, or the nearest one that exists.
    fn existing(&self, place: Place) -> Place {
        let site_id = place.site_id.filter(|id| self.sites.iter().any(|s| s.id == *id));
        let folder_id = place.folder_id.filter(|id| self.folders.iter().any(|f| f.id == *id && Some(f.site_id) == site_id));
        Place { site_id, folder_id }
    }

    /// Reads a place from a form. Blank means no site.
    pub fn parse(&self, text: &str) -> Result<Place, String> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(Place::default());
        }
        let (site, folder) = match text.split_once('/') {
            Some((site, folder)) => (site.parse(), Some(folder.parse())),
            None => (text.parse(), None),
        };
        let gone = || "That site or folder no longer exists. Choose another, or None.".to_string();
        let place = Place { site_id: Some(site.map_err(|_| gone())?), folder_id: folder.transpose().map_err(|_| gone())? };
        if self.existing(place) == place {
            Ok(place)
        } else {
            Err(gone())
        }
    }

    fn inside(&self, place: Place) -> impl Iterator<Item = &Folder> {
        self.folders.iter().filter(move |f| Some(f.site_id) == place.site_id && f.parent_id == place.folder_id)
    }

    /// The site, then each folder down to this place.
    pub fn path(&self, place: Place) -> Vec<Link> {
        let place = self.existing(place);
        let mut out = Vec::new();
        let mut next = place.folder_id;
        while let Some(f) = next.and_then(|id| self.folders.iter().find(|f| f.id == id)) {
            out.push(Link { url: Place::folder(f).url(), name: f.name.clone() });
            next = f.parent_id;
        }
        if let Some(s) = self.sites.iter().find(|s| Some(s.id) == place.site_id) {
            out.push(Link { url: Place::site(s.id).url(), name: s.name.clone() });
        }
        out.reverse();
        out
    }

    /// This place and everything below it, top down, with how deep each is.
    fn below(&self, place: Place, depth: usize, out: &mut Vec<(Place, usize)>) {
        out.push((place, depth));
        for f in self.inside(place) {
            self.below(Place::folder(f), depth + 1, out);
        }
    }

    /// The "Site" list on the printer forms.
    pub fn options(&self, selected: Place) -> Vec<PlaceOption> {
        let selected = self.existing(selected);
        let mut places = Vec::new();
        for s in &self.sites {
            self.below(Place::site(s.id), 0, &mut places);
        }
        places
            .into_iter()
            .map(|(place, _)| PlaceOption {
                value: place.to_string(),
                label: self.path(place).into_iter().map(|l| l.name).collect::<Vec<_>>().join(" › "),
                selected: place == selected,
            })
            .collect()
    }
}

pub struct PlaceOption {
    pub value: String,
    pub label: String,
    pub selected: bool,
}

/// Sorts "Floor 2" before "Floor 10".
fn natural_key(name: &str) -> String {
    let mut out = String::new();
    let mut digits = String::new();
    for c in name.to_lowercase().chars().chain(std::iter::once('\0')) {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        if !digits.is_empty() {
            out.push_str(&format!("{:0>20}", digits.trim_start_matches('0')));
            digits.clear();
        }
        out.push(c);
    }
    out
}

// ---------------------------------------------------------------------
// Printers by place
// ---------------------------------------------------------------------

/// The printers in one place, not counting the folders inside it.
pub struct PrinterGroup {
    /// The way to it from the page it's on. Empty for the page's own place.
    pub path: Vec<Link>,
    pub no_site: bool,
    pub printers: Vec<PrinterRow>,
}

pub struct Printers {
    by_place: HashMap<Place, Vec<PrinterRow>>,
}

impl Printers {
    pub fn new(places: &Places, printers: &[Printer], latest: &HashMap<i64, PollResult>) -> Self {
        let mut by_place: HashMap<Place, Vec<PrinterRow>> = HashMap::new();
        for p in printers {
            let place = places.existing(Place { site_id: p.site_id, folder_id: p.folder_id });
            by_place.entry(place).or_default().push(PrinterRow::new(p, latest.get(&p.id)));
        }
        Printers { by_place }
    }

    async fn load(db: &Db, places: &Places) -> Result<Self, DbError> {
        Ok(Self::new(places, &db.list_printers(true, None).await?, &db.latest_polls_by_printer().await?))
    }

    fn take(&mut self, place: Place) -> Vec<PrinterRow> {
        self.by_place.remove(&place).unwrap_or_default()
    }

    /// For the dashboard: every place that has printers, no site last.
    pub fn all_groups(mut self, places: &Places) -> Vec<PrinterGroup> {
        let mut all = Vec::new();
        for s in &places.sites {
            places.below(Place::site(s.id), 0, &mut all);
        }
        all.push((Place::default(), 0));
        all.into_iter()
            .map(|(place, _)| PrinterGroup { path: places.path(place), no_site: place.site_id.is_none(), printers: self.take(place) })
            .filter(|g| !g.printers.is_empty())
            .collect()
    }

    /// For the page of a site or folder: its own printers, then each folder
    /// below it, including empty ones.
    fn groups_in(mut self, places: &Places, place: Place) -> Vec<PrinterGroup> {
        let mut all = Vec::new();
        places.below(place, 0, &mut all);
        let own = places.path(place).len();
        all.into_iter()
            .map(|(p, _)| PrinterGroup { path: places.path(p).split_off(own), no_site: false, printers: self.take(p) })
            .collect()
    }
}

/// The printer list for a site's page.
pub async fn site_groups(db: &Db, site_id: i64) -> Result<Vec<PrinterGroup>, DbError> {
    let places = Places::load(db).await?;
    Ok(Printers::load(db, &places).await?.groups_in(&places, Place::site(site_id)))
}

pub fn count(groups: &[PrinterGroup]) -> usize {
    groups.iter().map(|g| g.printers.len()).sum()
}

// ---------------------------------------------------------------------
// The tree
// ---------------------------------------------------------------------

/// A site or folder and what's in it. Its template includes its children by
/// displaying them.
#[derive(Template)]
#[template(path = "_tree_node.html")]
struct TreeNode {
    /// The place, or "0" for the printers without a site.
    id: String,
    url: Option<String>,
    name: String,
    children: Vec<TreeNode>,
    printers: Vec<PrinterRow>,
}

impl TreeNode {
    fn new(places: &Places, printers: &mut Printers, place: Place, name: &str) -> Self {
        TreeNode {
            id: place.to_string(),
            url: Some(place.url()),
            name: name.to_string(),
            children: places.inside(place).map(|f| Self::new(places, printers, Place::folder(f), &f.name)).collect(),
            printers: printers.take(place),
        }
    }

    fn has_printers(&self) -> bool {
        !self.printers.is_empty() || self.children.iter().any(|c| c.has_printers())
    }
}

#[derive(Template)]
#[template(path = "tree.html")]
struct TreeTemplate {
    nodes: Vec<TreeNode>,
}

/// The sites and printers on the left of every page, for all roles. Only
/// the list itself: base.html fetches it and puts it in the page.
async fn tree_get(State(state): State<AppState>, jar: SignedCookieJar) -> Response {
    if current_user(&state, &jar).await.is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let page = async {
        let places = Places::load(&state.db).await?;
        let mut printers = Printers::load(&state.db, &places).await?;
        let mut nodes: Vec<TreeNode> =
            places.sites.iter().map(|s| TreeNode::new(&places, &mut printers, Place::site(s.id), &s.name)).collect();
        let rest = printers.take(Place::default());
        if !rest.is_empty() {
            let name = if nodes.is_empty() { "Printers" } else { "No site" };
            nodes.push(TreeNode { id: "0".to_string(), url: None, name: name.to_string(), children: Vec::new(), printers: rest });
        }
        Ok(TreeTemplate { nodes })
    };
    page.await.map(IntoResponse::into_response).unwrap_or_else(db_error)
}

// ---------------------------------------------------------------------
// Folder pages
// ---------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct FolderQuery {
    folder_error: Option<String>,
}

/// Why the last change to a folder was refused, from the code in the URL.
pub fn error_message(code: Option<&str>) -> Option<&'static str> {
    match code? {
        "blank" => Some("Enter a name for the folder."),
        "long" => Some("That folder name is too long (100 characters at most)."),
        _ => Some("There's already a folder with that name here."),
    }
}

#[derive(Template)]
#[template(path = "folder.html")]
struct FolderTemplate {
    current_username: Option<String>,
    can_manage: bool,
    can_edit_printers: bool,
    id: i64,
    name: String,
    /// The site and folders it's in.
    parents: Vec<Link>,
    groups: Vec<PrinterGroup>,
    printer_count: usize,
    folder_error: Option<&'static str>,
}

async fn folder_get(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>, Query(q): Query<FolderQuery>) -> Response {
    let Some(user) = current_user(&state, &jar).await else {
        return Redirect::to("/login").into_response();
    };
    let page = async {
        let places = Places::load(&state.db).await?;
        let Some(folder) = places.folders.iter().find(|f| f.id == id) else {
            return Ok((StatusCode::NOT_FOUND, "folder not found").into_response());
        };
        let place = Place::folder(folder);
        let mut parents = places.path(place);
        parents.pop();
        let groups = Printers::load(&state.db, &places).await?.groups_in(&places, place);
        Ok(FolderTemplate {
            current_username: Some(user.username),
            can_manage: user.role.is_manager(),
            can_edit_printers: user.role.can_edit_printers(),
            id,
            name: folder.name.clone(),
            parents,
            printer_count: count(&groups),
            groups,
            folder_error: error_message(q.folder_error.as_deref()),
        }
        .into_response())
    };
    page.await.unwrap_or_else(db_error)
}

#[derive(Deserialize, Default)]
struct NameBody {
    #[serde(default)]
    name: String,
}

/// Checks a folder's new name. The error is a code for `error_message`.
fn check_name(places: &Places, place: Place, own_id: Option<i64>, name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("blank");
    }
    if name.chars().count() > MAX_NAME {
        return Err("long");
    }
    let taken = places.inside(place).any(|f| Some(f.id) != own_id && f.name.to_lowercase() == name.to_lowercase());
    if taken {
        return Err("taken");
    }
    Ok(())
}

/// The logged-in manager, all places, and the folder in the URL.
async fn manager_and_folder(state: &AppState, jar: &SignedCookieJar, id: i64) -> Result<(User, Places, Folder), Response> {
    let user = require_manager(state, jar).await?;
    let places = Places::load(&state.db).await.map_err(db_error)?;
    match places.folders.iter().find(|f| f.id == id).cloned() {
        Some(folder) => Ok((user, places, folder)),
        None => Err((StatusCode::NOT_FOUND, "folder not found").into_response()),
    }
}

async fn add_folder(state: &AppState, user: &User, places: &Places, inside: Place, name: &str) -> Response {
    let name = name.trim();
    let back = inside.url();
    if let Err(code) = check_name(places, inside, None, name) {
        return Redirect::to(&format!("{back}?folder_error={code}")).into_response();
    }
    let Some(site_id) = inside.site_id else {
        return (StatusCode::BAD_REQUEST, "a folder must be in a site").into_response();
    };
    if let Err(e) = state.db.create_folder(site_id, inside.folder_id, name).await {
        return db_error(e);
    }
    let whole: Vec<String> = places.path(inside).into_iter().map(|l| l.name).collect();
    log_admin_action(&state.db, None, format!("Folder '{name}' added to '{}' by {}", whole.join(" › "), user.username)).await;
    Redirect::to(&back).into_response()
}

async fn add_to_site_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>, Form(body): Form<NameBody>) -> Response {
    let user = match require_manager(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let places = match Places::load(&state.db).await {
        Ok(p) => p,
        Err(e) => return db_error(e),
    };
    if !places.sites.iter().any(|s| s.id == id) {
        return (StatusCode::NOT_FOUND, "site not found").into_response();
    }
    add_folder(&state, &user, &places, Place::site(id), &body.name).await
}

async fn add_to_folder_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>, Form(body): Form<NameBody>) -> Response {
    match manager_and_folder(&state, &jar, id).await {
        Ok((user, places, folder)) => add_folder(&state, &user, &places, Place::folder(&folder), &body.name).await,
        Err(r) => r,
    }
}

async fn rename_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>, Form(body): Form<NameBody>) -> Response {
    let (user, places, folder) = match manager_and_folder(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let name = body.name.trim();
    let back = format!("/folders/{id}");
    let inside = Place { site_id: Some(folder.site_id), folder_id: folder.parent_id };
    if let Err(code) = check_name(&places, inside, Some(id), name) {
        return Redirect::to(&format!("{back}?folder_error={code}")).into_response();
    }
    if let Err(e) = state.db.rename_folder(id, name).await {
        return db_error(e);
    }
    log_admin_action(&state.db, None, format!("Folder '{}' renamed to '{name}' by {}", folder.name, user.username)).await;
    Redirect::to(&back).into_response()
}

/// Deletes a folder. What was in it moves up to where the folder was.
async fn delete_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>) -> Response {
    let (user, _, folder) = match manager_and_folder(&state, &jar, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(e) = state.db.delete_folder(&folder).await {
        return db_error(e);
    }
    log_admin_action(&state.db, None, format!("Folder '{}' deleted by {}", folder.name, user.username)).await;
    let up = Place { site_id: Some(folder.site_id), folder_id: folder.parent_id };
    Redirect::to(&up.url()).into_response()
}

#[derive(Deserialize, Default)]
struct MoveBody {
    #[serde(default)]
    place: String,
}

/// Puts a printer in another site or folder: dragging it in the tree.
async fn move_printer_post(State(state): State<AppState>, jar: SignedCookieJar, Path(id): Path<i64>, Form(body): Form<MoveBody>) -> Response {
    let user = match require_printer_editor(&state, &jar).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let printer = match state.db.get_printer(id).await {
        Ok(Some(p)) if !p.is_deleted() => p,
        Ok(_) => return (StatusCode::NOT_FOUND, "That printer no longer exists.").into_response(),
        Err(e) => return db_error(e),
    };
    let places = match Places::load(&state.db).await {
        Ok(p) => p,
        Err(e) => return db_error(e),
    };
    let place = match places.parse(&body.place) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    if let Err(e) = state.db.move_printer(id, place).await {
        return db_error(e);
    }
    let names: Vec<String> = places.path(place).into_iter().map(|l| l.name).collect();
    let to = if names.is_empty() { "no site".to_string() } else { format!("'{}'", names.join(" › ")) };
    log_admin_action(&state.db, Some(id), format!("Printer '{}' moved to {to} by {}", printer.name, user.username)).await;
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(id: i64, name: &str) -> Site {
        Site {
            id,
            name: name.to_string(),
            subnets: String::new(),
            scan_enabled: false,
            slow_scan: false,
            ipp_only: false,
            snmp_profile_id: None,
            last_scan_started_at: None,
            last_result: String::new(),
        }
    }

    fn folder(id: i64, site_id: i64, parent_id: Option<i64>, name: &str) -> Folder {
        Folder { id, site_id, parent_id, name: name.to_string() }
    }

    fn places() -> Places {
        Places::new(
            vec![site(1, "A"), site(2, "B")],
            vec![
                folder(1, 1, None, "Floor 10"),
                folder(2, 1, None, "floor 2"),
                folder(3, 1, Some(2), "East"),
                folder(4, 2, Some(99), "Lost parent"),
                folder(5, 9, None, "Lost site"),
                folder(6, 2, Some(2), "Parent in another site"),
            ],
        )
    }

    #[test]
    fn lists_folders_in_order_below_their_site() {
        let labels: Vec<String> = places().options(Place::default()).into_iter().map(|o| format!("{}={}", o.value, o.label)).collect();
        assert_eq!(
            labels,
            ["1=A", "1/2=A › floor 2", "1/3=A › floor 2 › East", "1/1=A › Floor 10", "2=B", "2/4=B › Lost parent", "2/6=B › Parent in another site"]
        );
    }

    #[test]
    fn parses_only_places_that_exist() {
        let p = places();
        assert_eq!(p.parse(" ").unwrap(), Place::default());
        assert_eq!(p.parse("1").unwrap(), Place::site(1));
        assert_eq!(p.parse("1/3").unwrap(), Place { site_id: Some(1), folder_id: Some(3) });
        for bad in ["9", "2/3", "1/", "/3", "x", "1/3/4", "9/5"] {
            assert!(p.parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn printers_in_a_missing_place_show_one_level_up() {
        let p = places();
        assert_eq!(p.existing(Place { site_id: Some(1), folder_id: Some(77) }), Place::site(1));
        assert_eq!(p.existing(Place { site_id: Some(77), folder_id: Some(1) }), Place::default());
    }

    #[test]
    fn folder_names_must_be_unique_where_they_are() {
        let p = places();
        assert_eq!(check_name(&p, Place::site(1), None, "FLOOR 2"), Err("taken"));
        assert_eq!(check_name(&p, Place::site(1), Some(2), "Floor 2"), Ok(()));
        assert_eq!(check_name(&p, Place::site(2), None, "Floor 2"), Ok(()));
        assert_eq!(check_name(&p, Place::site(1), None, ""), Err("blank"));
        assert_eq!(check_name(&p, Place::site(1), None, &"é".repeat(101)), Err("long"));
    }
}
