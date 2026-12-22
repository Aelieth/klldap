//! Who is in what, from either side: a user's groups, or a group's users. The User details and
//! Group details pages keep one `Memberships` for their second tab, and both draw it from here.
use crate::components::{
    add_memberships::AddMemberships,
    remove_memberships::RemoveMemberships,
    row_list::{Change, Place, Row, RowList},
};
use yew::prelude::*;

/// A row that can be put in, or taken out of, what the page is about: its holder.
pub trait Member: Row {
    /// How the server knows the holder: a user by their id, a group by its number.
    type Holder: Clone + PartialEq + 'static;

    /// The columns of the dialog that adds.
    const PICK: Self::Columns;
    const ADD: &'static str;
    const HINT: &'static str;
    /// What the tab says when it has no row, and the dialog when it has none to offer.
    const NONE: &'static str;
    const ALL_HELD: &'static str;

    /// The membership as the server takes it: the user, then the group.
    fn pair(&self, holder: &Self::Holder) -> (String, i64);
    fn add_title(holder: &str) -> String;
    fn add_label(count: usize) -> String;
    fn remove_label(count: usize) -> String;
    fn remove_title(names: &[String], holder: &str) -> String;
    fn remove_warning(count: usize, holder: &str) -> String;
}

/// What the page is about, and what the server told of its memberships.
pub struct Holder<R: Member> {
    pub id: R::Holder,
    pub name: String,
    /// Its members, of which only the names are sure to be filled in.
    pub held: Vec<R>,
    pub domain: Option<String>,
    /// Whether the reader may read and change every column; anyone else is told the names alone.
    pub is_admin: bool,
    /// Every column there is to show.
    pub columns: R::Columns,
}

/// The state of the tab.
pub struct Memberships<R: Member> {
    /// Every row there is, held or not; none while they load, empty when they could not be read.
    pub all: Option<Vec<R>>,
    pub ous: Vec<String>,
    list: RowList<R>,
    /// What went wrong when members were last added or removed.
    pub error: Option<String>,
}

impl<R: Member> Default for Memberships<R> {
    fn default() -> Self {
        Self {
            all: None,
            ous: vec![],
            list: RowList::default(),
            error: None,
        }
    }
}

/// The rows of `all` that are in `held`, then the rest.
fn split<R: Row>(all: &[R], held: &[R]) -> (Vec<R>, Vec<R>) {
    let all = all.iter().cloned();
    all.partition(|row| held.iter().any(|h| h.id() == row.id()))
}

impl<R: Member> Memberships<R> {
    fn columns(&self, of: &Holder<R>) -> R::Columns {
        let told = !matches!(self.all.as_deref(), Some([]));
        match of.is_admin && told {
            true => of.columns,
            false => R::NAMES,
        }
    }

    /// The rows of the tab; none while they load.
    fn rows(&self, of: &Holder<R>) -> Option<Vec<R>> {
        match self.columns(of) == R::NAMES {
            true => Some(of.held.clone()),
            false => Some(split(self.all.as_ref()?, &of.held).0),
        }
    }

    pub fn change(&mut self, change: Change<R>, of: &Holder<R>) -> bool {
        let rows = self.rows(of).unwrap_or_default();
        self.list.change(change, &rows)
    }

    /// One that has left, here or elsewhere, is no longer ticked.
    pub fn keep_ticked(&mut self, held: &[R]) {
        let ticked = &mut self.list.ticked.selected;
        ticked.retain(|id| held.iter().any(|h| h.id() == *id));
    }

    /// The tab's controls, as columns of the toolbar. The button stays mounted while another tab is
    /// on show: it waits for the answers to its own calls.
    pub fn controls(
        &self,
        of: &Holder<R>,
        on_show: bool,
        on_change: &Callback<Change<R>>,
        on_done: &Callback<Result<(), String>>,
    ) -> Html {
        let columns = self.columns(of);
        let search = match on_show {
            true => self.list.search(columns, Place::Page, on_change),
            false => html! {},
        };
        if columns == R::NAMES {
            return search;
        }
        let rows = self.rows(of).unwrap_or_default();
        let others = self.all.as_ref().map(|all| split(all, &of.held).1);
        let class = classes!("col-auto", (!on_show).then_some("d-none"));
        html! {
          <>
            <div class={class.clone()}>
              <AddMemberships<R>
                holder={of.id.clone()}
                holder_name={of.name.clone()}
                rows={others}
                ous={self.ous.clone()}
                domain={of.domain.clone()}
                on_done={on_done.clone()} />
            </div>
            <div {class}>{self.list.ou_filter(&self.ous, &of.domain, &rows, on_change)}</div>
            {search}
          </>
        }
    }

    /// The table, what is done to its ticked rows, and what went wrong.
    pub fn view(
        &self,
        of: &Holder<R>,
        on_change: &Callback<Change<R>>,
        on_done: &Callback<Result<(), String>>,
    ) -> Html {
        let columns = self.columns(of);
        let rows = self.rows(of);
        let ticked = self.list.picked(rows.as_deref().unwrap_or_default());
        let ticked: Vec<R> = ticked.into_iter().cloned().collect();
        let remove = if columns == R::NAMES {
            html! {}
        } else {
            html! {
              <div class="row justify-content-start mt-3">
                <div class="col-auto">
                  <RemoveMemberships<R>
                    holder={of.id.clone()}
                    holder_name={of.name.clone()}
                    rows={ticked}
                    on_done={on_done.clone()} />
                </div>
              </div>
            }
        };
        let error = self.error.as_ref().map(|e| {
            html! { <div class="alert alert-danger mt-3">{"Error: "}{e}</div> }
        });
        html! {
          <>
            {self.list.table(rows.as_deref(), columns, Place::Page, R::NONE, on_change)}
            {remove}
            {for error}
          </>
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::components::group_list::{Cells, Columns};

    fn cells(id: i64, name: &str, members: u64) -> Cells {
        Cells {
            id,
            name: name.to_owned(),
            members,
            ..Cells::default()
        }
    }

    fn bob(is_admin: bool) -> Holder<Cells> {
        Holder {
            id: "bob".to_owned(),
            name: "bob".to_owned(),
            held: vec![cells(2, "media", 0)],
            domain: None,
            is_admin,
            columns: Columns::All,
        }
    }

    #[test]
    fn test_every_row_is_either_held_or_offered() {
        let all = [cells(1, "staff", 4), cells(2, "media", 4)];
        let (mine, others) = split(&all, &bob(true).held);
        assert_eq!(mine, [cells(2, "media", 4)]);
        assert_eq!(others, [cells(1, "staff", 4)]);
    }

    #[test]
    fn test_the_names_alone_stand_in_for_rows_that_are_not_told() {
        let mut tab = Memberships::<Cells>::default();
        assert_eq!(tab.rows(&bob(true)), None, "still loading");
        assert_eq!(tab.rows(&bob(false)), Some(vec![cells(2, "media", 0)]));
        tab.all = Some(vec![]);
        assert!(
            tab.columns(&bob(true)) == Columns::Names,
            "could not be read"
        );
        tab.all = Some(vec![cells(1, "staff", 4), cells(2, "media", 4)]);
        assert!(tab.columns(&bob(true)) == Columns::All);
        assert_eq!(tab.rows(&bob(true)), Some(vec![cells(2, "media", 4)]));
    }
}
