use crate::components::{
    kerberos_settings_edit::{Done, KerberosSettingsEdit, Part, settings_notice},
    router::{AppRoute, Link},
    search::SearchControls,
    table_sort::{Sort, compare_text, sort_header},
    toolbar::{page_title, tab_row, toolbar},
};
use crate::infra::{
    form_utils::select_value,
    functional::{LoadableResult, use_graphql_reload},
};
use graphql_client::GraphQLQuery;
use serde::{Deserialize, Serialize};
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_kerberos_heading.graphql",
    response_derives = "Debug,Clone,PartialEq",
    variables_derives = "Clone,PartialEq",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct GetKerberosHeading;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/kerberos_overview.graphql",
    response_derives = "Debug,Clone,PartialEq",
    variables_derives = "Clone,PartialEq",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct KerberosOverviewQuery;

pub const NOT_READY: &str = "The realm is not ready: devices are added, changed and removed only \
    on the server that holds the realm, while it is ready.";
pub const DISABLED: &str = "Kerberos is disabled in this server's configuration \
    (kerberos_options.enabled is false). Set it to true and restart the server to run the realm.";
pub const NOT_HTTPS: &str = "This page is not served over HTTPS. A keytab is a secret and would \
    cross the network in the clear.";

/// The not-ready sentence, then what the server gives admins as the cause.
pub fn not_ready(cause: Option<&str>) -> Html {
    html! {
      <div class="alert alert-warning">
        {NOT_READY}
        { match cause {
            Some(cause) => html! { <><br />{cause}</> },
            None => html! {},
        }}
      </div>
    }
}

/// HTTPS or loopback: the browser's own test of a secure context.
pub fn secure_transport() -> bool {
    web_sys::window().is_some_and(|window| window.is_secure_context())
}

pub fn not_https_warning() -> Html {
    match secure_transport() {
        true => html! {},
        false => html! { <div class="alert alert-warning">{"⚠ "}{NOT_HTTPS}</div> },
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KerberosTab {
    Overview,
    /// The Principals tab, and the pages of one device under it.
    Devices,
    /// The Access tab: who may administer Kerberos with kadmin.
    AdminRights,
}

#[derive(Properties, PartialEq)]
pub struct HeadingProps {
    pub tab: KerberosTab,
    pub info: Option<(String, String)>,
    /// The tab's own toolbar controls, each a column of the row the tabs lead.
    #[prop_or_default]
    pub children: Children,
}

/// The title with the realm and its state, then the toolbar row led by the tabs: the top of
/// every Kerberos page. The row stands at the same height on each tab.
#[function_component(KerberosHeading)]
pub fn kerberos_heading(props: &HeadingProps) -> Html {
    let realm = match &props.info {
        Some((realm, state)) => {
            html! {
              <span class="text-muted">
                {format!("Realm {}  ", realm)}
                <span class={state_class(state)}>{"● "}{state}</span>
              </span>
            }
        }
        None => html! {},
    };
    let tab = |tab: KerberosTab, route: AppRoute, label: &'static str| {
        html! {
          <li class="nav-item">
            <Link classes={classes!("nav-link", (props.tab == tab).then_some("active"))} to={route}>
              {label}
            </Link>
          </li>
        }
    };
    let tabs = tab_row(html! {
      <>
        {tab(KerberosTab::Devices, AppRoute::KerberosDevices, "Principals")}
        {tab(KerberosTab::AdminRights, AppRoute::KerberosAdminRights, "Access")}
        {tab(KerberosTab::Overview, AppRoute::Kerberos, "Overview")}
      </>
    });
    html! {
      <>
        {page_title("Kerberos", realm)}
        {toolbar(tabs, html! { for props.children.iter() })}
      </>
    }
}

/// The colour of the realm's state, wherever it is written.
fn state_class(state: &str) -> &'static str {
    match state {
        "ready" => "text-success",
        "disabled" => "text-muted",
        _ => "text-warning",
    }
}

/// The Principals tab's Show filter, carried in the address: `/kerberos/devices?show=Users`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShowQuery {
    pub show: String,
}

type ShowLink = yew_router::components::Link<AppRoute, ShowQuery>;

pub fn hours(seconds: f64) -> String {
    let hours = seconds / 3600.0;
    match hours >= 48.0 && hours % 24.0 == 0.0 {
        true => format!("{} d", hours / 24.0),
        false => format!("{hours} h"),
    }
}

use kerberos_overview_query::LogKind;

type LogRow = kerberos_overview_query::KerberosOverviewQueryLogs;

/// The changes the overview lists, with the words and the icon each is shown by.
const CHANGES: [(LogKind, &str, &str); 6] = [
    (LogKind::COMPUTER_CREATE, "Device added", "bi-plus-circle"),
    (LogKind::COMPUTER_UPDATE, "Device changed", "bi-pencil"),
    (LogKind::COMPUTER_DELETE, "Device removed", "bi-x-circle"),
    (LogKind::KEYTAB_ROTATE, "Keys rotated", "bi-arrow-repeat"),
    (LogKind::KEYTAB_EXPORT, "Keytab exported", "bi-download"),
    (
        LogKind::KERBEROS_SETTINGS_CHANGE,
        "Settings changed",
        "bi-sliders",
    ),
];
const ALL_CHANGES: &str = "All changes";
const LOG_FIELDS: [&str; 4] = ["Principal", "Change", "By", "When"];
/// Maximum changes shown per page in the overview log table.
const LOG_PAGE: usize = 20;
const LOG_LIMIT: i64 = LOG_PAGE as i64;

/// The words and the icon of one change; a refused one says so.
pub fn change_words(kind: &LogKind, success: bool) -> (String, &'static str) {
    let known = CHANGES.iter().find(|(k, _, _)| k == kind);
    let (words, icon) = match known {
        Some((_, words, icon)) => ((*words).to_owned(), *icon),
        None => (format!("{kind:?}").to_lowercase(), "bi-dot"),
    };
    match success {
        true => (words, icon),
        false => (format!("{words} (refused)"), icon),
    }
}

/// The filter of the log: every change the overview lists, or the one the admin picked.
fn recent_kinds(only: Option<&str>) -> kerberos_overview_query::LogFilter {
    let kinds = CHANGES
        .iter()
        .filter(|(_, words, _)| only.is_none_or(|only| only == *words))
        .map(|(kind, _, _)| kind.clone())
        .collect();
    kerberos_overview_query::LogFilter {
        actor: None,
        target: None,
        kinds: Some(kinds),
        success: None,
        protocol: None,
        peer: None,
        since: None,
        until: None,
        member_of: None,
        member_of_id: None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogColumn {
    When,
    Change,
    Principal,
    By,
}

fn log_when(row: &LogRow) -> String {
    let when = row.timestamp.naive_local();
    when.format("%Y-%m-%d %H:%M").to_string()
}

fn log_text(row: &LogRow, column: LogColumn) -> String {
    match column {
        LogColumn::When => log_when(row),
        LogColumn::Change => change_words(&row.kind, row.success).0,
        LogColumn::Principal => row.target.clone().unwrap_or_else(|| "-".to_owned()),
        LogColumn::By => row.actor.clone().unwrap_or_else(|| "-".to_owned()),
    }
}

pub fn log_pages(total: i64) -> usize {
    usize::try_from((total.max(1) - 1) / LOG_LIMIT + 1).unwrap_or(1)
}

/// What the line under the log says of how much of it is on the page.
pub fn log_count(shown: usize, loaded: usize, page: usize, total: i64, searching: bool) -> String {
    let changes = |n: i64| if n == 1 { "change" } else { "changes" };
    if searching {
        return format!(
            "{shown} of {loaded} on page {} · {total} {} in all",
            page + 1,
            changes(total)
        );
    }
    if shown == 0 {
        return format!("0 of {total} {}", changes(total));
    }
    let first = page * LOG_PAGE + 1;
    let last = page * LOG_PAGE + shown;
    if first == last {
        format!("{first} of {total} {}", changes(total))
    } else {
        format!("{first}–{last} of {total} {}", changes(total))
    }
}

#[function_component(KerberosOverview)]
pub fn kerberos_overview() -> Html {
    let cursors = use_state(|| vec![None::<String>]);
    let only = use_state(|| None::<String>);
    let field = use_state(|| LOG_FIELDS[0].to_owned());
    let term = use_state(String::new);
    let sort = use_state(|| Sort::descending(LogColumn::When));
    let reload = use_state(|| 0_u32);
    let editing = use_state(|| None::<Part>);
    let page = cursors.len().saturating_sub(1);
    let variables = kerberos_overview_query::Variables {
        recent: recent_kinds(only.as_deref()),
        limit: LOG_LIMIT,
        before_id: cursors.last().cloned().flatten(),
    };
    let overview = use_graphql_reload::<KerberosOverviewQuery>(Some(variables), *reload);
    let on_only = {
        let (only, cursors) = (only.clone(), cursors.clone());
        Callback::from(move |e: Event| {
            only.set(Some(select_value(&e)).filter(|words| words != ALL_CHANGES));
            cursors.set(vec![None]);
        })
    };
    let on_page = {
        let cursors = cursors.clone();
        Callback::from(move |next_before: Option<String>| {
            let mut next = (*cursors).clone();
            match next_before {
                Some(before) => next.push(Some(before)),
                None if next.len() > 1 => {
                    next.pop();
                }
                None => return,
            }
            cursors.set(next);
        })
    };
    let on_sort = {
        let sort = sort.clone();
        Callback::from(move |column: LogColumn| sort.set(sort.clicked(column)))
    };
    let on_edit = {
        let editing = editing.clone();
        Callback::from(move |part: Part| editing.set(Some(part)))
    };
    let on_done = {
        let (editing, reload, cursors) = (editing.clone(), reload.clone(), cursors.clone());
        Callback::from(move |done: Done| {
            if done != Done::Reload {
                editing.set(None);
            }
            if done != Done::Cancelled {
                cursors.set(vec![None]);
                reload.set(*reload + 1);
            }
        })
    };
    let (controls, body) = match &*overview {
        LoadableResult::Loading => (html! {}, html! { {"Loading..."} }),
        LoadableResult::Loaded(Err(e)) => (
            html! {},
            html! { <div class="alert alert-danger mt-3">{"Error: "}{e.to_string()}</div> },
        ),
        LoadableResult::Loaded(Ok(data)) if !data.kerberos_overview.enabled => {
            (html! {}, html! { <p>{DISABLED}</p> })
        }
        LoadableResult::Loaded(Ok(data)) => {
            let controls = html! {
              <>
                <div class="col-auto">
                  <select class="form-select" aria-label="Show changes" onchange={on_only}>
                    <option value={ALL_CHANGES} selected={only.is_none()}>{ALL_CHANGES}</option>
                    { for CHANGES.iter().map(|(_, words, _)| html! {
                      <option value={*words} selected={only.as_deref() == Some(*words)}>{*words}</option>
                    })}
                  </select>
                </div>
                <SearchControls
                  after_lead=true
                  search_field={(*field).clone()}
                  search_term={(*term).clone()}
                  search_fields={LOG_FIELDS.map(str::to_owned).to_vec()}
                  on_search_field_changed={{ let field = field.clone(); Callback::from(move |f| field.set(f)) }}
                  on_search_term_changed={{ let term = term.clone(); Callback::from(move |t| term.set(t)) }} />
              </>
            };
            let log = view_log(data, &field, &term, *sort, page, &on_sort, &on_page);
            (
                controls,
                view_overview(data, log, *editing, &on_edit, &on_done),
            )
        }
    };
    let info = match &*overview {
        LoadableResult::Loaded(Ok(data)) => Some((
            data.kerberos_overview.realm.clone(),
            data.kerberos_overview.state.clone(),
        )),
        _ => None,
    };
    html! {
      <div>
        <KerberosHeading tab={KerberosTab::Overview} {info}>{controls}</KerberosHeading>
        {body}
      </div>
    }
}

/// The change log: up to 20 rows per page, sorted and searched on the page, with pagination.
fn view_log(
    data: &kerberos_overview_query::ResponseData,
    field: &str,
    term: &str,
    sort: Sort<LogColumn>,
    page: usize,
    on_sort: &Callback<LogColumn>,
    on_page: &Callback<Option<String>>,
) -> Html {
    let column = match field {
        "Change" => LogColumn::Change,
        "By" => LogColumn::By,
        "When" => LogColumn::When,
        _ => LogColumn::Principal,
    };
    let needle = term.trim().to_lowercase();
    let next_cursor = data.logs.last().map(|row| row.id.clone());
    let mut rows: Vec<&LogRow> = data
        .logs
        .iter()
        .filter(|row| needle.is_empty() || log_text(row, column).to_lowercase().contains(&needle))
        .collect();
    rows.sort_by(|a, b| {
        let ordering = match sort.key {
            LogColumn::When => a.timestamp.cmp(&b.timestamp),
            key => compare_text(&log_text(a, key), &log_text(b, key)),
        };
        sort.directed(ordering)
    });
    let loaded = data.logs.len();
    let total = data
        .log_summary
        .iter()
        .map(|bucket| bucket.count)
        .sum::<i64>()
        .max(i64::try_from(page * LOG_PAGE + loaded).unwrap_or(i64::MAX));
    let pages = log_pages(total);
    let has_prev = page > 0;
    let has_next = loaded == LOG_PAGE
        && next_cursor.is_some()
        && i64::try_from((page + 1) * LOG_PAGE).is_ok_and(|shown_so_far| shown_so_far < total);
    let on_prev_click = {
        let on_page = on_page.clone();
        Callback::from(move |_: MouseEvent| on_page.emit(None))
    };
    let on_next_click = {
        let on_page = on_page.clone();
        Callback::from(move |_: MouseEvent| {
            if let Some(id) = next_cursor.clone() {
                on_page.emit(Some(id));
            }
        })
    };
    let head = |label, key| sort_header(label, None, key, sort, on_sort, "", None);
    let empty = match (loaded, rows.len()) {
        (0, _) => Some("None yet."),
        (_, 0) => Some("No change matches."),
        _ => None,
    };
    html! {
      <>
        <div class="table-responsive">
          <table class="table table-hover">
            <thead>
              <tr>
                {head("When", LogColumn::When)}
                {head("Change", LogColumn::Change)}
                {head("Principal", LogColumn::Principal)}
                {head("By", LogColumn::By)}
              </tr>
            </thead>
            <tbody>
              { match empty {
                  Some(text) => html! { <tr><td colspan="4" class="text-muted">{text}</td></tr> },
                  None => html! { for rows.iter().map(|row| {
                      let (words, icon) = change_words(&row.kind, row.success);
                      html! {
                        <tr>
                          <td class="text-nowrap">{log_when(row)}</td>
                          <td class="text-nowrap">
                            <i class={classes!(icon, "me-2")} aria-hidden="true"></i>
                            {words}
                          </td>
                          <td>{log_text(row, LogColumn::Principal)}</td>
                          <td>{log_text(row, LogColumn::By)}</td>
                        </tr>
                      }
                  })},
              }}
            </tbody>
          </table>
        </div>
        <div class="row justify-content-between align-items-center g-2 mt-3">
          <div class="col-auto">
            <nav aria-label="Changes pages">
              <ul class="pagination pagination-sm mb-0">
                <li class={classes!("page-item", (!has_prev).then_some("disabled"))}>
                  <button type="button" class="page-link" disabled={!has_prev}
                    onclick={on_prev_click}>
                    <i class="bi-chevron-left me-1" aria-hidden="true"></i>
                    {"Previous"}
                  </button>
                </li>
                <li class="page-item disabled">
                  <span class="page-link text-muted">{format!("Page {} of {pages}", page + 1)}</span>
                </li>
                <li class={classes!("page-item", (!has_next).then_some("disabled"))}>
                  <button type="button" class="page-link" disabled={!has_next}
                    onclick={on_next_click}>
                    {"Next"}
                    <i class="bi-chevron-right ms-1" aria-hidden="true"></i>
                  </button>
                </li>
              </ul>
            </nav>
          </div>
          <div class="col-auto text-muted small">
            {log_count(rows.len(), loaded, page, total, !needle.is_empty())}
          </div>
        </div>
      </>
    }
}

/// What the Access card says of the rights in force.
pub fn rights_summary(version: i64, saved: Option<(&str, String)>, file: bool) -> String {
    match (saved, file) {
        (Some((by, at)), _) if version > 0 => {
            format!("The built-in admin line and version {version}, saved {at} by {by}.")
        }
        (_, true) => {
            "The built-in admin line and the configured file (kerberos_options.kadmin_acl)."
                .to_owned()
        }
        _ => "The built-in admin line only.".to_owned(),
    }
}

fn view_overview(
    data: &kerberos_overview_query::ResponseData,
    log: Html,
    editing: Option<Part>,
    on_edit: &Callback<Part>,
    on_done: &Callback<Done>,
) -> Html {
    let o = &data.kerberos_overview;
    let saved = match (&o.admin_rights_saved_by, &o.admin_rights_saved_at) {
        (Some(by), Some(at)) => Some((
            by.as_str(),
            at.naive_local().format("%Y-%m-%d %H:%M").to_string(),
        )),
        _ => None,
    };
    let rights = rights_summary(o.admin_rights_version, saved, o.admin_rights_file);
    let row = |label: &'static str, value: Html| {
        html! {
          <div class="d-flex justify-content-between gap-2 small py-1 border-top">
            <span class="text-muted">{label}</span>
            {value}
          </div>
        }
    };
    let listens = |addresses: &[String]| html! { <code>{addresses.join(", ")}</code> };
    let prefill = o.settings.as_ref().or(o.in_effect.as_ref());
    let held_elsewhere = o.in_effect.is_some() && !o.holds_realm;
    let notice = settings_notice(
        o.settings_version,
        o.settings_in_effect_version,
        o.settings_problem.as_deref(),
        held_elsewhere,
    );
    let kpasswd = match &o.in_effect {
        Some(v) if v.kpasswd_enabled => {
            html! { <code>{format!("{}:{}", v.kpasswd_host, v.kpasswd_port)}</code> }
        }
        Some(_) => html! { <span>{"off"}</span> },
        None => html! { <span>{"-"}</span> },
    };
    let forwardable = match &o.in_effect {
        Some(v) if v.forwardable => "yes",
        Some(_) => "no",
        None => "-",
    };
    let edit_button = |part: Part| {
        let on_edit = on_edit.clone();
        match prefill {
            Some(_) => html! {
              <button type="button" class="btn btn-sm btn-outline-secondary"
                disabled={editing.is_some()}
                onclick={Callback::from(move |_: MouseEvent| on_edit.emit(part))}>
                <i class="bi-pencil me-1" aria-hidden="true"></i>
                {"Edit"}
              </button>
            },
            None => html! {},
        }
    };
    let editor = |part: Part| match prefill {
        Some(values) => html! {
          <KerberosSettingsEdit part={part} values={values.clone()} version={o.settings_version}
            key_type_choices={o.key_type_choices.clone()} held_elsewhere={held_elsewhere}
            on_done={on_done.clone()} />
        },
        None => html! {},
    };
    let tile = |count: i64, label: &'static str, show: &'static str| {
        html! {
          <ShowLink classes="count-tile" to={AppRoute::KerberosDevices}
            query={ShowQuery { show: show.to_owned() }}>
            <div class="big-figure">{count}</div>
            <div class="text-muted count-tile-label">{label}</div>
          </ShowLink>
        }
    };
    html! {
      <>
        { match &o.cause {
            Some(cause) => html! { <div class="alert alert-warning">{cause}</div> },
            None => html! {},
        }}
        { if o.holds_realm { html! {} } else { html! {
            <p class="text-muted">{"Another server holds the realm, or none does now: changes to devices are made on the server that holds it."}</p>
        }}}
        <div class="row g-3">
          <div class="col-lg-8">{log}</div>
          <div class="col-lg-4 order-first order-lg-last card-stack">
            <div class="card"><div class="card-body p-3">
              <div class="d-flex justify-content-between align-items-baseline gap-2">
                <span class="big-figure" id="kerberos-realm">{&o.realm}</span>
                <span class={classes!("text-nowrap", state_class(&o.state))} id="kerberos-state">{"● "}{&o.state}</span>
              </div>
              <div class="d-flex justify-content-between align-items-center gap-2 mb-2">
                <span class="text-muted small">
                  { if o.holds_realm { "This server holds the realm." } else { "" } }
                </span>
                {edit_button(Part::Realm)}
              </div>
              { match editing == Some(Part::Realm) {
                  true => editor(Part::Realm),
                  false => html! {
                    <>
                      {row("KDC listens", listens(&o.kdc_listen))}
                      {row("kadmin listens", listens(&o.kadmin_listen))}
                      {row("kpasswd", kpasswd)}
                    </>
                  },
              }}
              { match &notice {
                  Some(text) => html! {
                    <div class="alert alert-warning small mt-2 mb-0" id="kerberos-settings-notice">
                      {text}
                    </div>
                  },
                  None => html! {},
              }}
            </div></div>
            <div class="card"><div class="card-body p-3">
              <div class="d-flex justify-content-between align-items-center mb-2">
                <h6 class="text-muted mb-0 text-decoration-underline">{"Tickets"}</h6>
                {edit_button(Part::Tickets)}
              </div>
              { match editing == Some(Part::Tickets) {
                  true => editor(Part::Tickets),
                  false => html! {
                    <>
                      {row("Lifetime", html! { <span>{hours(o.ticket_lifetime_seconds)}</span> })}
                      {row("Renewable", html! { <span>{hours(o.renew_lifetime_seconds)}</span> })}
                      {row("Forwardable", html! { <span>{forwardable}</span> })}
                      {row("Key types", html! {
                        <span class="text-end">
                          { for o.enctypes.iter().map(|enctype| html! { <code class="d-block">{enctype}</code> }) }
                        </span>
                      })}
                    </>
                  },
              }}
            </div></div>
            <div class="card"><div class="card-body p-3">
              <h6 class="text-muted mb-2 text-decoration-underline">{"Principals"}</h6>
              <div class="count-tiles">
                {tile(o.users, "Users", "Users")}
                {tile(o.devices, "Devices", "Devices")}
                {tile(o.admin_names, "Admin names", "Admin names")}
                {tile(o.realm_principals, "Realm", "Realm")}
                {tile(o.others, "Other", "All")}
              </div>
            </div></div>
            <div class="card"><div class="card-body p-3">
              <div class="d-flex justify-content-between align-items-center mb-2">
                <h6 class="text-muted mb-0 text-decoration-underline">{"Access"}</h6>
                <Link classes="btn btn-sm btn-outline-secondary" to={AppRoute::KerberosAdminRights}>{"Open Access"}</Link>
              </div>
              <div class="small" id="kerberos-rights">{rights}</div>
            </div></div>
          </div>
        </div>
      </>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_what_the_overview_says_of_a_change_and_of_the_log() {
        assert_eq!(
            [
                change_words(&LogKind::KEYTAB_ROTATE, true),
                change_words(&LogKind::COMPUTER_DELETE, false),
                change_words(&LogKind::BIND, true),
            ],
            [
                ("Keys rotated".to_owned(), "bi-arrow-repeat"),
                ("Device removed (refused)".to_owned(), "bi-x-circle"),
                ("bind".to_owned(), "bi-dot"),
            ]
        );
        let kinds = |only| recent_kinds(only).kinds.map(|kinds| kinds.len());
        assert_eq!(
            [
                kinds(None),
                kinds(Some("Keytab exported")),
                kinds(Some("x"))
            ],
            [Some(6), Some(1), Some(0)]
        );
        assert_eq!(
            [
                log_count(20, 20, 0, 45, false),
                log_count(5, 5, 2, 45, false),
                log_count(1, 1, 0, 1, false),
                log_count(2, 20, 1, 45, true),
            ],
            [
                "1–20 of 45 changes",
                "41–45 of 45 changes",
                "1 of 1 change",
                "2 of 20 on page 2 · 45 changes in all",
            ]
        );
        assert_eq!([log_pages(0), log_pages(20), log_pages(21)], [1, 1, 2]);
    }

    #[test]
    fn test_what_the_access_card_says() {
        let saved = || Some(("admin", "2026-12-02 14:10".to_owned()));
        assert_eq!(
            [
                rights_summary(3, saved(), false),
                rights_summary(0, saved(), true),
                rights_summary(0, None, true),
                rights_summary(0, None, false),
            ],
            [
                "The built-in admin line and version 3, saved 2026-12-02 14:10 by admin.",
                "The built-in admin line and the configured file (kerberos_options.kadmin_acl).",
                "The built-in admin line and the configured file (kerberos_options.kadmin_acl).",
                "The built-in admin line only.",
            ]
        );
    }
}
