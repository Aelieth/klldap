//! The one list of users or groups: its search, its OU filter, its sort, its ticks and its table.
//! The Users and Groups pages, the tabs of a user's groups and of a group's members, and the
//! dialogs that add to them all draw this; a `Row` says what its kind of list holds.
use crate::components::{
    ou_dropdown::{OuDropdown, ou_counts},
    router::{AppRoute, Link},
    search::SearchControls,
    table_bulk_selection::TableBulkSelection,
    table_columns::{ColAction, ColSpec, SELECT_COL_WIDTH, STATUS_COL_WIDTH, TableColumns},
    table_pager::{PageAction, Pager},
    table_sort::{Sort, status_header},
};
use std::{cmp::Ordering, fmt::Display};
use yew::prelude::*;

/// The OU filter that shows every OU, as the directory drop-down names the realm.
pub const ALL_OUS: &str = "All";

/// A column's label, what its name is in full when the label is too short to say, and its key.
pub type Head<C> = (&'static str, Option<&'static str>, C);

/// One rendered table cell with optional full-text hover title when truncated.
pub struct Cell {
    pub body: Html,
    pub title: Option<String>,
}

impl Cell {
    pub fn text(value: &str) -> Self {
        Self {
            body: html! { {value} },
            title: (!value.is_empty()).then(|| value.to_owned()),
        }
    }

    pub fn raw(body: Html) -> Self {
        Self { body, title: None }
    }
}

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
    fn cells(&self, columns: Self::Columns) -> Vec<Cell>;
    /// Storage ID and per-column sizing for resizable fixed-layout tables.
    fn table_id(place: Place) -> &'static str;
    fn col_spec(column: Self::Column, place: Place, columns: Self::Columns) -> ColSpec;
    fn head_class(_column: Self::Column) -> &'static str {
        ""
    }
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
    Columns(ColAction),
}

/// How a list is shown: kept by its page, which feeds it each `Change`.
pub struct RowList<R: Row> {
    pub ou: String,
    field: String,
    term: String,
    sort: Sort<R::Column>,
    pub ticked: TableBulkSelection<R::Id>,
    pub pager: Pager,
    columns: TableColumns,
}

impl<R: Row> Default for RowList<R> {
    fn default() -> Self {
        Self::new(Place::Page)
    }
}

impl<R: Row> RowList<R> {
    pub fn new(place: Place) -> Self {
        Self {
            ou: ALL_OUS.to_owned(),
            field: R::FIELDS[0].to_owned(),
            term: String::new(),
            sort: Sort::ascending(R::NAME.2),
            ticked: TableBulkSelection { selected: vec![] },
            pager: Pager::default(),
            columns: TableColumns::load(R::table_id(place)),
        }
    }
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
            Change::Columns(action) => {
                self.columns.apply(action);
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
        let on_col = on_change.reform(Change::Columns);
        let empty = match (rows, shown.is_empty()) {
            (None, _) => Some("Loading..."),
            (Some([]), _) => Some(nothing),
            (Some(_), true) => Some(R::NO_MATCH),
            (Some(_), false) => None,
        };
        let heads = R::heads(columns);
        let has_ticks = columns != R::NAMES;
        let name_spec = R::col_spec(R::NAME.2, place, columns);
        let head_specs: Vec<ColSpec> = heads
            .iter()
            .map(|&(_, _, column)| R::col_spec(column, place, columns))
            .collect();
        let mut specs = Vec::with_capacity(head_specs.len() + if has_ticks { 3 } else { 1 });
        if has_ticks {
            specs.push(ColSpec::fixed(SELECT_COL_WIDTH));
            specs.push(ColSpec::fixed(STATUS_COL_WIDTH));
        }
        specs.push(name_spec);
        specs.extend_from_slice(&head_specs);
        let span = specs.len().to_string();
        let tick_all = on_change.reform(move |_: MouseEvent| match place {
            Place::Page => Change::TickAll,
            Place::Dialog => Change::TickShown,
        });
        let ticks = if !has_ticks {
            html! {}
        } else {
            html! {
              <>
                <th class="select-col">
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
              <table class="table table-hover tbl-cols" style={self.columns.table_style(&specs)}>
                {self.columns.colgroup(&specs)}
                <thead>
                  <tr>
                    {ticks}
                    {self.columns.sort_header(
                      name_spec,
                      R::NAME,
                      self.sort,
                      &on_sort,
                      &on_col,
                      R::head_class(R::NAME.2),
                    )}
                    {for heads.into_iter().zip(head_specs).map(|(h, spec)| {
                      self.columns.sort_header(
                        spec,
                        h,
                        self.sort,
                        &on_sort,
                        &on_col,
                        R::head_class(h.2),
                      )
                    })}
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
                <td class="select-col">
                  <input type="checkbox" id={box_id} aria-label={format!("Select {}", row.name())}
                    checked={self.ticked.is_selected(&id)}
                    onclick={on_change.reform(move |_: MouseEvent| Change::Tick(id.clone()))} />
                </td>
                <td class="status-col">{for mark}</td>
              </>
            }
        };
        html! {
          <tr class={classes!(muted)}>
            {ticks}
            <td title={row.name().to_owned()}>{name}</td>
            {for row.cells(columns).into_iter().map(|cell| html! {
              <td title={cell.title}>{cell.body}</td>
            })}
          </tr>
        }
    }
}
