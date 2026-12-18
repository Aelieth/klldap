//! A user as a row of the one list.
use crate::{
    components::{
        memberships::Member,
        router::AppRoute,
        row_list::{Cell, Head, Place, Row},
        table_columns::ColSpec,
        table_sort::{Sort, compare_cells, compare_flags},
    },
    infra::queries::list_users_query,
};
use std::cmp::Ordering;
use yew::prelude::*;

pub type User = list_users_query::ListUsersQueryUsers;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    UserId,
    Ou,
    Email,
    DisplayName,
    FirstName,
    LastName,
    Created,
    Kerberos,
    Mfa,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Columns {
    /// Every column; the second factor's only where the server has it on.
    All {
        mfa: bool,
    },
    /// Enough to know a user by, in a dialog.
    Short,
    Names,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cells {
    pub id: String,
    pub ou: String,
    pub email: String,
    pub display_name: String,
    pub first_name: String,
    pub last_name: String,
    pub created: String,
    pub kerberos: bool,
    pub mfa: bool,
    pub disabled: bool,
}

impl From<&User> for Cells {
    fn from(user: &User) -> Self {
        let attribute = |name: &str| {
            let held = user.attributes.iter().find(|a| a.schema.name == name);
            held.and_then(|a| a.value.first().cloned())
        };
        Self {
            id: user.id.clone(),
            ou: attribute("ou").unwrap_or_else(|| "people".to_owned()),
            email: user.email.clone(),
            display_name: user.display_name.clone(),
            first_name: attribute("firstname").unwrap_or_default(),
            last_name: attribute("lastname").unwrap_or_default(),
            created: user.creation_date.naive_local().date().to_string(),
            kerberos: attribute("kerberossync")
                .and_then(|v| v.parse::<i64>().ok())
                .is_some_and(|i| i != 0),
            mfa: user.mfa_enrolled.unwrap_or(false),
            disabled: user.is_disabled,
        }
    }
}

impl Cells {
    fn text(&self, column: Column) -> &str {
        match column {
            Column::UserId | Column::Kerberos | Column::Mfa => &self.id,
            Column::Ou => &self.ou,
            Column::Email => &self.email,
            Column::DisplayName => &self.display_name,
            Column::FirstName => &self.first_name,
            Column::LastName => &self.last_name,
            Column::Created => &self.created,
        }
    }

    fn cell(&self, column: Column) -> Cell {
        let dash = html! { <span class="text-muted">{"–"}</span> };
        match column {
            Column::Kerberos if self.kerberos => Cell::raw(html! {
              <i class="bi-key" role="img" aria-label="synced" title="Kerberos synced"></i>
            }),
            Column::Mfa if self.mfa => Cell::raw(html! {
              <span class="border rounded px-1" title="MFA enrolled">
                <i class="bi-qr-code" role="img" aria-label="enrolled"></i>
              </span>
            }),
            Column::Kerberos | Column::Mfa => Cell::raw(dash),
            column => Cell::text(self.text(column)),
        }
    }
}

impl Row for Cells {
    type Id = String;
    type Column = Column;
    type Columns = Columns;

    const FIELDS: &'static [&'static str] = &[
        "User ID",
        "Email",
        "Display Name",
        "First Name",
        "Last Name",
        "Created",
    ];
    const NAME: Head<Column> = ("User ID", None, Column::UserId);
    const NO_MATCH: &'static str = "No user matches.";
    const NAMES: Columns = Columns::Names;
    const NAMES_FIELDS: &'static [&'static str] = &["User ID", "Display Name"];

    fn id(&self) -> String {
        self.id.clone()
    }

    fn name(&self) -> &str {
        &self.id
    }

    fn ou(&self) -> &str {
        &self.ou
    }

    fn matches(&self, field: &str, term: &str) -> bool {
        let column = match field {
            "User ID" => Column::UserId,
            "Email" => Column::Email,
            "Display Name" => Column::DisplayName,
            "First Name" => Column::FirstName,
            "Last Name" => Column::LastName,
            "Created" => Column::Created,
            _ => return true,
        };
        self.text(column).to_lowercase().contains(term)
    }

    /// Rows that tie stand by user ID.
    fn compare(&self, other: &Self, sort: Sort<Column>) -> Ordering {
        let order = match sort.key {
            Column::Kerberos => compare_flags(self.kerberos, other.kerberos, sort),
            Column::Mfa => compare_flags(self.mfa, other.mfa, sort),
            column => compare_cells(self.text(column), other.text(column), sort),
        };
        order.then_with(|| self.id.cmp(&other.id))
    }

    fn heads(columns: Columns) -> Vec<Head<Column>> {
        let mut heads = vec![
            ("OU", None, Column::Ou),
            ("Email", None, Column::Email),
            ("Display name", None, Column::DisplayName),
            ("First name", None, Column::FirstName),
            ("Last name", None, Column::LastName),
            ("Created", None, Column::Created),
            ("KRB", Some("Kerberos"), Column::Kerberos),
            ("MFA", None, Column::Mfa),
        ];
        match columns {
            Columns::All { mfa: true } => {}
            Columns::All { mfa: false } => heads.truncate(7),
            Columns::Short => heads.truncate(3),
            Columns::Names => heads = vec![heads[2]],
        }
        heads
    }

    fn cells(&self, columns: Columns) -> Vec<Cell> {
        let heads = Self::heads(columns).into_iter();
        heads.map(|(_, _, column)| self.cell(column)).collect()
    }

    fn table_id(place: Place) -> &'static str {
        match place {
            Place::Page => "users",
            Place::Dialog => "pick-users",
        }
    }

    fn col_spec(column: Column, place: Place, columns: Columns) -> ColSpec {
        match (place, columns, column) {
            (Place::Dialog, _, Column::UserId) => ColSpec::resizable("user_id", 136, 80),
            (Place::Dialog, _, Column::Ou) => ColSpec::resizable("ou", 92, 60),
            (Place::Dialog, _, Column::Email) => ColSpec::flex("email", 230, 100),
            (Place::Dialog, _, Column::DisplayName) => ColSpec::resizable("display_name", 214, 90),
            (_, Columns::Names, Column::UserId) => ColSpec::resizable("user_id", 240, 80),
            (_, Columns::Names, Column::DisplayName) => ColSpec::flex("display_name", 320, 90),
            (_, _, Column::UserId) => ColSpec::resizable("user_id", 124, 80),
            (_, _, Column::Ou) => ColSpec::resizable("ou", 78, 60),
            (_, _, Column::Email) => ColSpec::flex("email", 190, 100),
            (_, _, Column::DisplayName) => ColSpec::resizable("display_name", 156, 90),
            (_, _, Column::FirstName) => ColSpec::resizable("first_name", 132, 70),
            (_, _, Column::LastName) => ColSpec::resizable("last_name", 128, 70),
            (_, _, Column::Created) => ColSpec::resizable("created", 112, 85),
            (_, _, Column::Kerberos | Column::Mfa) => ColSpec::fixed(64),
        }
    }

    fn head_class(column: Column) -> &'static str {
        match column {
            Column::Kerberos | Column::Mfa => "px-1",
            _ => "",
        }
    }

    fn route(&self, _: Columns) -> Option<AppRoute> {
        let user_id = self.id.clone();
        Some(AppRoute::UserDetails { user_id })
    }

    fn off(&self) -> Option<&'static str> {
        self.disabled.then_some("Account Disabled")
    }
}

/// A user as a member of a group, which the page knows by its id.
impl Member for Cells {
    type Holder = i64;

    const PICK: Columns = Columns::Short;
    const ADD: &'static str = "Add members";
    const HINT: &'static str = "Tick the users to add. Ticks stay while you search.";
    const NONE: &'static str = "There are no users in this group.";
    const ALL_HELD: &'static str = "Every user is already in this group.";

    fn pair(&self, group: &i64) -> (String, i64) {
        (self.id.clone(), *group)
    }

    fn add_title(group: &str) -> String {
        format!("Add members to {group}")
    }

    fn add_label(count: usize) -> String {
        match count {
            0 | 1 => "Add member".to_owned(),
            n => format!("Add {n} members"),
        }
    }

    fn remove_label(count: usize) -> String {
        match count {
            0 | 1 => "Remove member".to_owned(),
            n => format!("Remove {n} members"),
        }
    }

    fn remove_title(names: &[String], group: &str) -> String {
        match names {
            [one] => format!("Remove {one} from {group}?"),
            many => format!("Remove {} users from {group}?", many.len()),
        }
    }

    fn remove_warning(count: usize, group: &str) -> String {
        match count {
            1 => format!("This user loses the access that comes with {group}:"),
            _ => format!("These users lose the access that comes with {group}:"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cells(id: &str, last: &str, kerberos: bool) -> Cells {
        Cells {
            id: id.to_owned(),
            ou: "people".to_owned(),
            email: format!("{id}@example.com"),
            last_name: last.to_owned(),
            created: "2026-12-13".to_owned(),
            kerberos,
            ..Cells::default()
        }
    }

    #[test]
    fn test_users_sort_with_empty_cells_last_and_ties_by_id() {
        let rows = [
            cells("carol", "", true),
            cells("bob", "Tanaka", false),
            cells("alice", "Moreau", true),
            cells("admin", "", false),
        ];
        let ids = |sort: Sort<Column>| {
            let mut order: Vec<&Cells> = rows.iter().collect();
            order.sort_by(|a, b| a.compare(b, sort));
            order.iter().map(|c| c.id.as_str()).collect::<Vec<_>>()
        };
        assert_eq!(
            ids(Sort::ascending(Column::LastName)),
            ["alice", "bob", "admin", "carol"]
        );
        assert_eq!(
            ids(Sort::descending(Column::LastName)),
            ["bob", "alice", "admin", "carol"]
        );
        assert_eq!(
            ids(Sort::ascending(Column::Kerberos)),
            ["alice", "carol", "admin", "bob"]
        );
        assert_eq!(
            ids(Sort::descending(Column::UserId)),
            ["carol", "bob", "alice", "admin"]
        );
    }

    #[test]
    fn test_the_search_reads_the_field_it_is_set_to() {
        let row = cells("alice", "Moreau", true);
        assert!(row.matches("Last Name", "more"));
        assert!(!row.matches("User ID", "more"));
        assert!(row.matches("Email", "alice@"));
        assert!(row.matches("Created", "2026-12"));
        assert!(!row.matches("Created", "2025-01"));
    }

    #[test]
    fn test_every_set_of_columns_has_a_cell_for_each_header() {
        let row = cells("alice", "Moreau", true);
        for (columns, count) in [
            (Columns::All { mfa: true }, 8),
            (Columns::All { mfa: false }, 7),
            (Columns::Short, 3),
            (Columns::Names, 1),
        ] {
            assert_eq!(Cells::heads(columns).len(), count, "{columns:?}");
            assert_eq!(row.cells(columns).len(), count, "{columns:?}");
        }
        assert_eq!(Cells::heads(Columns::Names)[0].2, Column::DisplayName);
    }

    #[test]
    fn test_one_member_is_named_and_more_are_counted() {
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let title = |n: &[&str]| Cells::remove_title(&names(n), "wiki");
        assert_eq!(title(&["bob"]), "Remove bob from wiki?");
        assert_eq!(title(&["bob", "erin"]), "Remove 2 users from wiki?");
        assert_eq!(Cells::add_label(1), "Add member");
        assert_eq!(Cells::add_label(2), "Add 2 members");
    }
}
