//! The one list of users or groups: its search, its OU filter, its sort, its ticks and its table.
//! The Users and Groups pages, the tabs of a user's groups and of a group's members, and the
//! dialogs that add to them all draw this; a `Row` says what its kind of list holds.
use crate::components::{
    ou_dropdown::{OuDropdown, ou_counts},
    router::{AppRoute, Link},
    search::SearchControls,
    table_bulk_selection::TableBulkSelection,
    table_pager::{PageAction, Pager},
    table_sort::{Sort, sort_header, status_header},
};
use std::{cmp::Ordering, fmt::Display};
use yew::prelude::*;

/// The OU filter that shows every OU, as the directory drop-down names the realm.
pub const ALL_OUS: &str = "All";

/// A column's label, what its name is in full when the label is too short to say, and its key.
pub type Head<C> = (&'static str, Option<&'static str>, C);

/// One row of a list, as the cells that the search, the sort and the table all read.
pub trait Row: Clone + PartialEq + 'static {
    type Id: Clone + PartialEq + Display + 'static;
    /// What the table sorts by.
    type Column: Copy + PartialEq + 'static;
    /// The sets of columns that the table can show.
    type Columns: Copy + PartialEq + 'static;

    /// What the search can look in.
    const FIELDS: &'static [&'static str];
    /// The column that names the row, and that sorts the list at first.
    const NAME: Head<Self::Column>;
    /// What the table says when the search or the filter leaves no row.
    const NO_MATCH: &'static str;
    /// The columns for a reader who is told only the names, and the fields that these answer to.
    const NAMES: Self::Columns;
    const NAMES_FIELDS: &'static [&'static str];

    fn id(&self) -> Self::Id;
    fn name(&self) -> &str;
    fn ou(&self) -> &str;
    /// Whether the row answers `term` (lower case) in the search field named `field`.
    fn matches(&self, field: &str, term: &str) -> bool;
    fn compare(&self, other: &Self, sort: Sort<Self::Column>) -> Ordering;
    /// The columns after the name, and the row's cells under them.
    fn heads(columns: Self::Columns) -> Vec<Head<Self::Column>>;
    fn cells(&self, columns: Self::Columns) -> Vec<Html>;
    /// Where the name leads, if this reader can go there.
    fn route(&self, columns: Self::Columns) -> Option<AppRoute>;
    /// The row's mark when it is switched off.
    fn off(&self) -> Option<&'static str> {
        None
    }
}

/// Where a list stands.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// On a page: a name opens its row's own page.
    Page,
    /// In a dialog that a link would leave: a name ticks its row.
    Dialog,
}

pub enum Change<R: Row> {
    Ou(String),
    Field(String),
    Term(String),
    Sort(R::Column),
    Tick(R::Id),
    /// The header's box: ticks exactly the rows on show, or clears.
    TickAll,
    /// The header's box of a dialog: ticks or clears the rows on show, and keeps the ticks made
    /// under another search.
    TickShown,
    Page(PageAction),
}

/// How a list is shown: kept by its page, which feeds it each `Change`.
pub struct RowList<R: Row> {
    pub ou: String,
    field: String,
    term: String,
    sort: Sort<R::Column>,
    pub ticked: TableBulkSelection<R::Id>,
    pub pager: Pager,
}

impl<R: Row> Default for RowList<R> {
    fn default() -> Self {
        Self {
            ou: ALL_OUS.to_owned(),
            field: R::FIELDS[0].to_owned(),
            term: String::new(),
            sort: Sort::ascending(R::NAME.2),
            ticked: TableBulkSelection { selected: vec![] },
            pager: Pager::default(),
        }
    }
}

impl<R: Row> RowList<R> {
    /// The rows on show, in order: the OU picked, the search, then the sort. The table and the
    /// header's box both read this one list.
    pub fn shown<'a>(&self, rows: &'a [R]) -> Vec<&'a R> {
        let term = self.term.trim().to_lowercase();
        let mut shown: Vec<&R> = rows
            .iter()
            .filter(|r| self.ou == ALL_OUS || r.ou() == self.ou)
            .filter(|r| term.is_empty() || r.matches(&self.field, &term))
            .collect();
        shown.sort_by(|a, b| a.compare(b, self.sort));
        shown
    }

    /// The rows ticked, in the order they were ticked, whatever the search shows now.
    pub fn picked<'a>(&self, rows: &'a [R]) -> Vec<&'a R> {
        let ticked = self.ticked.selected.iter();
        ticked
            .filter_map(|id| rows.iter().find(|r| r.id() == *id))
            .collect()
    }

    pub fn change(&mut self, change: Change<R>, rows: &[R]) {
        let page_ids = |list: &Self| {
            let shown = list.shown(rows);
            list.pager
                .slice(&shown)
                .iter()
                .map(|r| r.id())
                .collect::<Vec<_>>()
        };
        match change {
            Change::Ou(ou) => {
                self.ou = ou;
                self.pager.reset();
            }
            Change::Field(field) => {
                self.field = field;
                self.pager.reset();
            }
            Change::Term(term) => {
                self.term = term;
                self.pager.reset();
            }
            Change::Sort(column) => {
                self.sort = self.sort.clicked(column);
                self.pager.reset();
            }
            Change::Tick(id) => self.ticked.toggle(id),
            Change::TickAll => {
                let ids = page_ids(self);
                self.ticked.toggle_all(&ids);
            }
            Change::TickShown => {
                let ids = page_ids(self);
                self.ticked.toggle_shown(&ids);
            }
            Change::Page(action) => {
                let total = self.shown(rows).len();
                self.pager.apply(action, total);
            }
        }
    }

    /// The search of the list: its field and its box. Only a toolbar leaves the gap of a lead.
    pub fn search(
        &self,
        columns: R::Columns,
        place: Place,
        on_change: &Callback<Change<R>>,
    ) -> Html {
        let fields = match columns == R::NAMES {
            true => R::NAMES_FIELDS,
            false => R::FIELDS,
        };
        html! {
          <SearchControls
            after_lead={place == Place::Page}
            search_field={self.field.clone()}
            search_term={self.term.clone()}
            search_fields={fields.iter().map(|f| f.to_string()).collect::<Vec<_>>()}
            on_search_field_changed={on_change.reform(Change::Field)}
            on_search_term_changed={on_change.reform(Change::Term)} />
        }
    }

    /// The directory as a filter alone, with how many of `rows` each OU holds.
    pub fn ou_filter(
        &self,
        ous: &[String],
        domain: &Option<String>,
        rows: &[R],
        on_change: &Callback<Change<R>>,
    ) -> Html {
        html! {
          <OuDropdown
            ous={ous.to_vec()}
            domain={domain.clone()}
            current={self.ou.clone()}
            counts={ou_counts(rows.iter().map(|r| r.ou().to_owned()))}
            on_ou_changed={on_change.reform(Change::Ou)}
            manages={false} />
        }
    }

    /// The table. `rows`: none while they load; `nothing`: what it says when there are none at all.
    /// The rows carry no key: Yew 0.19 misplaces keyed rows when a sort reorders them.
    pub fn table(
        &self,
        rows: Option<&[R]>,
        columns: R::Columns,
        place: Place,
        nothing: &str,
        on_change: &Callback<Change<R>>,
    ) -> Html {
        let shown = self.shown(rows.unwrap_or_default());
        let total = shown.len();
        let visible = self.pager.slice(&shown);
        let ids: Vec<R::Id> = visible.iter().map(|r| r.id()).collect();
        let on_sort = on_change.reform(Change::Sort);
        let head = |(label, words, column): Head<R::Column>| {
            sort_header(label, words, column, self.sort, &on_sort, "", None)
        };
        let empty = match (rows, shown.is_empty()) {
            (None, _) => Some("Loading..."),
            (Some([]), _) => Some(nothing),
            (Some(_), true) => Some(R::NO_MATCH),
            (Some(_), false) => None,
        };
        let heads = R::heads(columns);
        let span = (heads.len() + 3).to_string();
        let tick_all = on_change.reform(move |_: MouseEvent| match place {
            Place::Page => Change::TickAll,
            Place::Dialog => Change::TickShown,
        });
        let ticks = if columns == R::NAMES {
            html! {}
        } else {
            html! {
              <>
                <th>
                  <input type="checkbox" aria-label="Select all"
                    checked={self.ticked.all_selected(&ids)} onclick={tick_all} />
                </th>
                {status_header()}
              </>
            }
        };
        let pager = match rows {
            Some(_) => self.pager.view(total, &on_change.reform(Change::Page)),
            None => html! {},
        };
        html! {
          <>
            <div class={if place == Place::Dialog { "pick-list" } else { "table-responsive" }}>
              <table class="table table-hover">
                <thead>
                  <tr>
                    {ticks}
                    {head(R::NAME)}
                    {for heads.into_iter().map(head)}
                  </tr>
                </thead>
                <tbody>
                  { match empty {
                      Some(text) => html! { <tr><td colspan={span} class="text-muted">{text}</td></tr> },
                      None => html! {},
                  } }
                  {for visible.iter().map(|r| self.row(r, columns, place, on_change))}
                </tbody>
              </table>
            </div>
            {pager}
          </>
        }
    }

    fn row(
        &self,
        row: &R,
        columns: R::Columns,
        place: Place,
        on_change: &Callback<Change<R>>,
    ) -> Html {
        let id = row.id();
        let box_id = match place {
            Place::Page => format!("row-{id}"),
            Place::Dialog => format!("pick-{id}"),
        };
        let muted = row.off().map(|_| "text-muted");
        let name = match (place, row.route(columns)) {
            (Place::Dialog, _) => html! {
              <label class="fw-bold d-block" for={box_id.clone()}>{row.name()}</label>
            },
            (Place::Page, Some(to)) => html! {
              <Link {to} classes={classes!(muted)}>{row.name()}</Link>
            },
            (Place::Page, None) => html! { {row.name()} },
        };
        let ticks = if columns == R::NAMES {
            html! {}
        } else {
            let mark = row.off().map(|why| {
                html! { <i class="bi-x-lg text-secondary" role="img" aria-label={why} title={why}></i> }
            });
            html! {
              <>
                <td>
                  <input type="checkbox" id={box_id} aria-label={format!("Select {}", row.name())}
                    checked={self.ticked.is_selected(&id)}
                    onclick={on_change.reform(move |_: MouseEvent| Change::Tick(id.clone()))} />
                </td>
                <td>{for mark}</td>
              </>
            }
        };
        html! {
          <tr class={classes!(muted)}>
            {ticks}
            <td>{name}</td>
            {for row.cells(columns).into_iter().map(|cell| html! { <td>{cell}</td> })}
          </tr>
        }
    }
}
