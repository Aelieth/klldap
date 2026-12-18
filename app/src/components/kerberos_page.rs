use crate::components::{
    kerberos_settings_edit::{Done, KerberosSettingsEdit, Part, settings_notice},
    router::{AppRoute, Link},
    search::SearchControls,
    table_columns::{ColAction, ColSpec, TableColumns},
    table_pager::{PageAction, Pager, pager_bar},
    table_sort::{Sort, compare_text},
    toolbar::{page_title, tab_row, toolbar},
};
use crate::infra::{
    api::HostService,
    form_utils::select_value,
    functional::{LoadableResult, use_graphql_reload},
};
use graphql_client::GraphQLQuery;
use serde::{Deserialize, Serialize};
use std::{cell::Cell, rc::Rc};
use wasm_bindgen_futures::spawn_local;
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
const LOG_FIELDS: [&str; 4] = ["Principal", "Change", "By", "Date"];
const LOG_COLS: [ColSpec; 4] = [
    ColSpec::resizable("date", 168, 120),
    ColSpec::resizable("change", 266, 140),
    ColSpec::flex("principal", 164, 140),
    ColSpec::resizable("by", 140, 90),
];
/// Maximum changes shown per page in the overview log table.
/// Server's `MAX_PAGE` per request when walking the whole change log for search.
const SEARCH_BATCH: usize = 1000;

enum LogPage {
    Server(PageAction, Option<String>),
    Search(PageAction, usize),
}

#[derive(Clone, PartialEq)]
enum SearchLogs {
    Loading,
    Ready { rows: Vec<LogRow>, total: i64 },
    Failed(String),
}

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

pub fn log_pages(total: i64, size: usize) -> usize {
    let limit = i64::try_from(size.max(1)).unwrap_or(1);
    usize::try_from((total.max(1) - 1) / limit + 1).unwrap_or(1)
}

/// What the line under the server-paged log says of how much of it is on the page.
pub fn log_count(shown: usize, page: usize, size: usize, total: i64) -> String {
    let changes = if total == 1 { "change" } else { "changes" };
    if shown == 0 {
        return format!("0 of {total} {changes}");
    }
    let first = page * size + 1;
    let last = page * size + shown;
    if first == last {
        format!("{first} of {total} {changes}")
    } else {
        format!("{first}–{last} of {total} {changes}")
    }
}

/// What the line under the searched log says of how many matches were found in the whole log.
pub fn search_count(matched: usize, page: usize, size: usize, total: i64) -> String {
    let changes = if total == 1 { "change" } else { "changes" };
    if matched <= size {
        return format!("{matched} of {total} {changes}");
    }
    let first = page * size + 1;
    let last = (page * size + size).min(matched);
    format!("{first}–{last} of {matched} matches ({total} {changes})")
}

fn filter_and_sort_logs<'a>(
    logs: &'a [LogRow],
    field: &str,
    needle: &str,
    sort: Sort<LogColumn>,
) -> Vec<&'a LogRow> {
    let column = match field {
        "Change" => LogColumn::Change,
        "By" => LogColumn::By,
        "Date" => LogColumn::When,
        _ => LogColumn::Principal,
    };
    let mut rows: Vec<&LogRow> = logs
        .iter()
        .filter(|row| needle.is_empty() || log_text(row, column).to_lowercase().contains(needle))
        .collect();
    rows.sort_by(|a, b| {
        let ordering = match sort.key {
            LogColumn::When => a.timestamp.cmp(&b.timestamp),
            key => compare_text(&log_text(a, key), &log_text(b, key)),
        };
        sort.directed(ordering)
    });
    rows
}

#[function_component(KerberosOverview)]
pub fn kerberos_overview() -> Html {
    let cursors = use_state(|| vec![None::<String>]);
    let pager = use_state(Pager::default);
    let only = use_state(|| None::<String>);
    let field = use_state(|| LOG_FIELDS[0].to_owned());
    let term = use_state(String::new);
    let sort = use_state(|| Sort::descending(LogColumn::When));
    let reload = use_state(|| 0_u32);
    let editing = use_state(|| None::<Part>);
    let search_logs = use_state(|| None::<SearchLogs>);
    let columns = use_mut_ref(|| TableColumns::load("kerberos-log"));
    let col_seq = use_mut_ref(|| 0_u32);
    let col_tick = use_state(|| 0_u32);
    let server_page = cursors.len().saturating_sub(1);
    let searching = !term.trim().is_empty();
    let variables = kerberos_overview_query::Variables {
        recent: recent_kinds(only.as_deref()),
        limit: i64::try_from(pager.size).unwrap_or(25),
        before_id: cursors.last().cloned().flatten(),
    };
    let overview = use_graphql_reload::<KerberosOverviewQuery>(Some(variables), *reload);
    {
        let search_logs = search_logs.clone();
        use_effect_with_deps(
            move |(searching, only, _): &(bool, Option<String>, u32)| {
                let cancelled = Rc::new(Cell::new(false));
                if !*searching {
                    search_logs.set(None);
                } else {
                    search_logs.set(Some(SearchLogs::Loading));
                    let only = only.clone();
                    let search_logs = search_logs.clone();
                    let cancelled = cancelled.clone();
                    spawn_local(async move {
                        let mut collected: Vec<LogRow> = Vec::new();
                        let mut before_id: Option<String> = None;
                        let mut total: i64 = 0;
                        loop {
                            let variables = kerberos_overview_query::Variables {
                                recent: recent_kinds(only.as_deref()),
                                limit: i64::try_from(SEARCH_BATCH).unwrap_or(1000),
                                before_id: before_id.clone(),
                            };
                            match HostService::graphql_query::<KerberosOverviewQuery>(
                                variables,
                                "Error loading change log for search",
                            )
                            .await
                            {
                                Ok(resp) => {
                                    if cancelled.get() {
                                        return;
                                    }
                                    let summary: i64 =
                                        resp.log_summary.iter().map(|b| b.count).sum();
                                    total = total.max(summary);
                                    let count = resp.logs.len();
                                    let next_before = resp.logs.last().map(|r| r.id.clone());
                                    collected.extend(resp.logs);
                                    let reached_total = total > 0
                                        && i64::try_from(collected.len()).is_ok_and(|n| n >= total);
                                    if count < SEARCH_BATCH
                                        || reached_total
                                        || next_before.is_none()
                                        || next_before == before_id
                                    {
                                        break;
                                    }
                                    before_id = next_before;
                                }
                                Err(e) => {
                                    if !cancelled.get() {
                                        search_logs.set(Some(SearchLogs::Failed(e.to_string())));
                                    }
                                    return;
                                }
                            }
                        }
                        if cancelled.get() {
                            return;
                        }
                        let loaded = i64::try_from(collected.len()).unwrap_or(i64::MAX);
                        total = total.max(loaded);
                        search_logs.set(Some(SearchLogs::Ready {
                            rows: collected,
                            total,
                        }));
                    });
                }
                move || cancelled.set(true)
            },
            (searching, (*only).clone(), *reload),
        );
    }
    let on_only = {
        let (only, cursors, pager) = (only.clone(), cursors.clone(), pager.clone());
        Callback::from(move |e: Event| {
            only.set(Some(select_value(&e)).filter(|words| words != ALL_CHANGES));
            cursors.set(vec![None]);
            let mut next = *pager;
            next.reset();
            pager.set(next);
        })
    };
    let on_field = {
        let (field, pager) = (field.clone(), pager.clone());
        Callback::from(move |f: String| {
            field.set(f);
            let mut next = *pager;
            next.reset();
            pager.set(next);
        })
    };
    let on_term = {
        let (term, cursors, pager) = (term.clone(), cursors.clone(), pager.clone());
        Callback::from(move |t: String| {
            if t.trim().is_empty() {
                cursors.set(vec![None]);
            }
            term.set(t);
            let mut next = *pager;
            next.reset();
            pager.set(next);
        })
    };
    let on_page = {
        let (cursors, pager) = (cursors.clone(), pager.clone());
        Callback::from(move |action: LogPage| match action {
            LogPage::Server(PageAction::Next, Some(before)) => {
                let mut next = (*cursors).clone();
                next.push(Some(before));
                cursors.set(next);
            }
            LogPage::Server(PageAction::Prev, _) => {
                let mut next = (*cursors).clone();
                if next.len() > 1 {
                    next.pop();
                    cursors.set(next);
                }
            }
            LogPage::Server(PageAction::Size(new_size), _) => {
                let mut next = *pager;
                next.set_size(new_size);
                pager.set(next);
                cursors.set(vec![None]);
            }
            LogPage::Server(PageAction::Next, None) => {}
            LogPage::Search(action, total) => {
                let mut next = *pager;
                next.apply(action, total);
                pager.set(next);
                if matches!(action, PageAction::Size(_)) {
                    cursors.set(vec![None]);
                }
            }
        })
    };
    let on_sort = {
        let (sort, pager) = (sort.clone(), pager.clone());
        Callback::from(move |column: LogColumn| {
            sort.set(sort.clicked(column));
            let mut next = *pager;
            next.reset();
            pager.set(next);
        })
    };
    let on_col = {
        let (columns, col_seq, col_tick) = (columns.clone(), col_seq.clone(), col_tick.clone());
        Callback::from(move |action: ColAction| {
            if columns.borrow_mut().apply(action) {
                let mut seq = col_seq.borrow_mut();
                *seq = seq.wrapping_add(1);
                col_tick.set(*seq);
            }
        })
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
                  on_search_field_changed={on_field}
                  on_search_term_changed={on_term} />
              </>
            };
            let cols = columns.borrow();
            let log = view_log(
                data,
                (*search_logs).as_ref(),
                (&field, &term),
                *sort,
                (server_page, *pager),
                &cols,
                (&on_sort, &on_page, &on_col),
            );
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

/// The change log: server-paged (25 / 50 / 100) while browsing, and full-log searched + paged
/// client-side while a search term is entered.
fn view_log(
    data: &kerberos_overview_query::ResponseData,
    search_logs: Option<&SearchLogs>,
    (field, term): (&str, &str),
    sort: Sort<LogColumn>,
    (server_page, pager): (usize, Pager),
    columns: &TableColumns,
    (on_sort, on_page, on_col): (
        &Callback<LogColumn>,
        &Callback<LogPage>,
        &Callback<ColAction>,
    ),
) -> Html {
    let needle = term.trim().to_lowercase();
    let searching = !needle.is_empty();
    let size = pager.size.max(1);
    let head =
        |spec, label, key| columns.sort_header(spec, (label, None, key), sort, on_sort, on_col, "");

    let (visible, empty, footer) = if searching {
        match search_logs {
            None | Some(SearchLogs::Loading) => (vec![], Some("Searching..."), html! {}),
            Some(SearchLogs::Failed(err)) => (
                vec![],
                None,
                html! { <div class="alert alert-danger mt-3">{"Error: "}{err}</div> },
            ),
            Some(SearchLogs::Ready {
                rows: all_rows,
                total,
            }) => {
                let matched = filter_and_sort_logs(all_rows, field, &needle, sort);
                let count = matched.len();
                let page = pager.clamped_page(count);
                let pages = Pager::page_count(count, size);
                let slice: Vec<&LogRow> = pager.slice(&matched).to_vec();
                let empty = slice.is_empty().then_some("No change matches.");
                let summary = search_count(count, page, size, *total);
                let on_bar = {
                    let on_page = on_page.clone();
                    Callback::from(move |action: PageAction| {
                        on_page.emit(LogPage::Search(action, count));
                    })
                };
                let bar = if *total > 0 {
                    pager_bar(
                        page,
                        pages,
                        size,
                        page > 0,
                        page + 1 < pages,
                        summary,
                        &on_bar,
                    )
                } else {
                    html! {}
                };
                (slice, empty, bar)
            }
        }
    } else {
        let next_cursor = data.logs.last().map(|row| row.id.clone());
        let rows = filter_and_sort_logs(&data.logs, field, "", sort);
        let loaded = data.logs.len();
        let total = data
            .log_summary
            .iter()
            .map(|bucket| bucket.count)
            .sum::<i64>()
            .max(i64::try_from(server_page * size + loaded).unwrap_or(i64::MAX));
        let pages = log_pages(total, size);
        let has_prev = server_page > 0;
        let has_next = loaded == size
            && next_cursor.is_some()
            && i64::try_from((server_page + 1) * size)
                .is_ok_and(|shown_so_far| shown_so_far < total);
        let on_bar = {
            let on_page = on_page.clone();
            Callback::from(move |action: PageAction| {
                on_page.emit(LogPage::Server(action, next_cursor.clone()));
            })
        };
        let empty = (loaded == 0).then_some("None yet.");
        let summary = log_count(rows.len(), server_page, size, total);
        let bar = if total > 0 {
            pager_bar(
                server_page,
                pages,
                size,
                has_prev,
                has_next,
                summary,
                &on_bar,
            )
        } else {
            html! {}
        };
        (rows, empty, bar)
    };

    html! {
      <>
        <div class="table-responsive">
          <table class="table table-hover tbl-cols" style={columns.table_style(&LOG_COLS)}>
            {columns.colgroup(&LOG_COLS)}
            <thead>
              <tr>
                {head(LOG_COLS[0], "Date", LogColumn::When)}
                {head(LOG_COLS[1], "Change", LogColumn::Change)}
                {head(LOG_COLS[2], "Principal", LogColumn::Principal)}
                {head(LOG_COLS[3], "By", LogColumn::By)}
              </tr>
            </thead>
            <tbody>
              { match empty {
                  Some(text) => html! { <tr><td colspan="4" class="text-muted">{text}</td></tr> },
                  None => html! { for visible.iter().map(|row| {
                      let when = log_when(row);
                      let (words, icon) = change_words(&row.kind, row.success);
                      let principal = log_text(row, LogColumn::Principal);
                      let by = log_text(row, LogColumn::By);
                      html! {
                        <tr>
                          <td class="text-nowrap" title={when.clone()}>{when}</td>
                          <td class="text-nowrap" title={words.clone()}>
                            <i class={classes!(icon, "me-2")} aria-hidden="true"></i>
                            {words}
                          </td>
                          <td title={principal.clone()}>{principal}</td>
                          <td title={by.clone()}>{by}</td>
                        </tr>
                      }
                  })},
              }}
            </tbody>
          </table>
        </div>
        {footer}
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
                log_count(25, 0, 25, 60),
                log_count(10, 2, 25, 60),
                log_count(1, 0, 25, 1),
                search_count(3, 0, 25, 1204),
                search_count(60, 1, 25, 1204),
            ],
            [
                "1–25 of 60 changes",
                "51–60 of 60 changes",
                "1 of 1 change",
                "3 of 1204 changes",
                "26–50 of 60 matches (1204 changes)",
            ]
        );
        assert_eq!(
            [log_pages(0, 25), log_pages(25, 25), log_pages(26, 25)],
            [1, 1, 2]
        );
    }

    #[test]
    fn test_log_search_filters_and_pages_whole_log() {
        let base = chrono::DateTime::parse_from_rfc3339("2026-12-17T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let logs: Vec<LogRow> = (1..=60)
            .map(|i| LogRow {
                id: i.to_string(),
                timestamp: base + chrono::Duration::seconds(i),
                kind: LogKind::KEYTAB_ROTATE,
                success: true,
                actor: Some("admin".to_owned()),
                target: Some(if i % 2 == 0 {
                    format!("host/web-{i:02}")
                } else {
                    format!("host/db-{i:02}")
                }),
                detail: None,
            })
            .collect();
        let matched = filter_and_sort_logs(
            &logs,
            "Principal",
            "web-",
            Sort::descending(LogColumn::When),
        );
        assert_eq!(matched.len(), 30);
        let mut pager = Pager::default();
        assert_eq!(pager.slice(&matched).len(), 25);
        assert_eq!(pager.slice(&matched)[0].id, "60");
        pager.next(matched.len());
        assert_eq!(pager.slice(&matched).len(), 5);
        assert_eq!(pager.slice(&matched)[4].id, "2");
        let by_date = filter_and_sort_logs(
            &logs,
            "Date",
            "2026-12-17",
            Sort::descending(LogColumn::When),
        );
        assert_eq!(by_date.len(), 60);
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
