//! A group as a row of the one list.
use crate::{
    components::{
        memberships::Member,
        router::AppRoute,
        row_list::{Cell, Head, Place, Row},
        table_columns::ColSpec,
        table_sort::{Sort, compare_cells, compare_text},
    },
    infra::queries::get_group_list,
};
use std::cmp::Ordering;

pub type Group = get_group_list::GetGroupListGroups;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    Name,
    Ou,
    Created,
    Members,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Columns {
    All,
    Names,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cells {
    pub id: i64,
    pub name: String,
    pub ou: String,
    pub created: String,
    pub members: u64,
}

impl From<&Group> for Cells {
    fn from(group: &Group) -> Self {
        let ou = group.attributes.iter().find(|a| a.schema.name == "ou");
        Self {
            id: group.id,
            name: group.display_name.clone(),
            ou: ou
                .and_then(|a| a.value.first().cloned())
                .unwrap_or_else(|| "groups".to_owned()),
            created: group.creation_date.naive_local().date().to_string(),
            members: group.member_count.try_into().unwrap_or_default(),
        }
    }
}

impl Row for Cells {
    type Id = i64;
    type Column = Column;
    type Columns = Columns;

    #[rustfmt::skip]
    const FIELDS: &'static [&'static str] = &[
        "Group Name",
        "Created",
        "Member Count <",
        "Member Count >",
    ];
    const NAME: Head<Column> = ("Group name", None, Column::Name);
    const NO_MATCH: &'static str = "No group matches.";
    const NAMES: Columns = Columns::Names;
    const NAMES_FIELDS: &'static [&'static str] = &["Group Name"];

    fn id(&self) -> i64 {
        self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn ou(&self) -> &str {
        &self.ou
    }

    /// The two member counts want a whole number and match nothing without one.
    fn matches(&self, field: &str, term: &str) -> bool {
        let count = term.parse::<u64>().ok();
        match field {
            "Group Name" => self.name.to_lowercase().contains(term),
            "Created" => self.created.contains(term),
            "Member Count <" => count.is_some_and(|n| self.members < n),
            "Member Count >" => count.is_some_and(|n| self.members > n),
            _ => true,
        }
    }

    /// Rows that tie stand by name, then by id.
    fn compare(&self, other: &Self, sort: Sort<Column>) -> Ordering {
        let order = match sort.key {
            Column::Name => compare_cells(&self.name, &other.name, sort),
            Column::Ou => compare_cells(&self.ou, &other.ou, sort),
            Column::Created => compare_cells(&self.created, &other.created, sort),
            Column::Members => sort.directed(self.members.cmp(&other.members)),
        };
        order
            .then_with(|| compare_text(&self.name, &other.name))
            .then_with(|| self.id.cmp(&other.id))
    }

    fn heads(columns: Columns) -> Vec<Head<Column>> {
        match columns {
            Columns::All => vec![
                ("OU", None, Column::Ou),
                ("Created", None, Column::Created),
                ("Members", None, Column::Members),
            ],
            Columns::Names => vec![],
        }
    }

    fn cells(&self, columns: Columns) -> Vec<Cell> {
        match columns {
            Columns::All => vec![
                Cell::text(&self.ou),
                Cell::text(&self.created),
                Cell::text(&self.members.to_string()),
            ],
            Columns::Names => vec![],
        }
    }

    fn table_id(place: Place) -> &'static str {
        match place {
            Place::Page => "groups",
            Place::Dialog => "pick-groups",
        }
    }

    fn col_spec(column: Column, place: Place, columns: Columns) -> ColSpec {
        match (place, columns, column) {
            (Place::Dialog, _, Column::Name) => ColSpec::flex("name", 272, 100),
            (Place::Dialog, _, Column::Ou) => ColSpec::resizable("ou", 170, 60),
            (Place::Dialog, _, Column::Created) => ColSpec::resizable("created", 116, 85),
            (Place::Dialog, _, Column::Members) => ColSpec::resizable("members", 118, 80),
            (_, Columns::Names, Column::Name) => ColSpec::flex("name", 320, 100),
            (_, _, Column::Name) => ColSpec::flex("name", 280, 100),
            (_, _, Column::Ou) => ColSpec::resizable("ou", 170, 60),
            (_, _, Column::Created) => ColSpec::resizable("created", 116, 85),
            (_, _, Column::Members) => ColSpec::resizable("members", 118, 80),
        }
    }

    fn route(&self, columns: Columns) -> Option<AppRoute> {
        let group_id = self.id;
        (columns == Columns::All).then_some(AppRoute::GroupDetails { group_id })
    }
}

/// A group as one that a user is in, whom the page knows by their id.
impl Member for Cells {
    type Holder = String;

    const PICK: Columns = Columns::All;
    const ADD: &'static str = "Add to groups";
    const HINT: &'static str = "Tick the groups to add. Ticks stay while you search.";
    const NONE: &'static str = "This user is not a member of any groups.";
    const ALL_HELD: &'static str = "This user is already in every group.";

    fn pair(&self, user: &String) -> (String, i64) {
        (user.clone(), self.id)
    }

    fn add_title(user: &str) -> String {
        format!("Add {user} to groups")
    }

    fn add_label(count: usize) -> String {
        match count {
            0 | 1 => "Add to group".to_owned(),
            n => format!("Add to {n} groups"),
        }
    }

    fn remove_label(count: usize) -> String {
        match count {
            0 | 1 => "Remove from group".to_owned(),
            n => format!("Remove from {n} groups"),
        }
    }

    fn remove_title(names: &[String], user: &str) -> String {
        match names {
            [one] => format!("Remove {user} from {one}?"),
            many => format!("Remove {user} from {} groups?", many.len()),
        }
    }

    fn remove_warning(_: usize, user: &str) -> String {
        format!("{user} loses the access that comes with:")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::components::row_list::{Change, RowList};

    fn cells(id: i64, name: &str, ou: &str, members: u64) -> Cells {
        Cells {
            id,
            name: name.to_owned(),
            ou: ou.to_owned(),
            created: "2026-12-13".to_owned(),
            members,
        }
    }

    #[test]
    fn test_groups_sort_by_member_count_as_numbers() {
        let rows = [
            cells(1, "staff", "groups", 10),
            cells(2, "labs", "groups", 9),
            cells(3, "admins", "groups", 9),
        ];
        let names = |sort: Sort<Column>| {
            let mut order: Vec<&Cells> = rows.iter().collect();
            order.sort_by(|a, b| a.compare(b, sort));
            order.iter().map(|c| c.name.as_str()).collect::<Vec<_>>()
        };
        assert_eq!(
            names(Sort::ascending(Column::Members)),
            ["admins", "labs", "staff"]
        );
        assert_eq!(
            names(Sort::descending(Column::Members)),
            ["staff", "admins", "labs"]
        );
        assert_eq!(
            names(Sort::ascending(Column::Name)),
            ["admins", "labs", "staff"]
        );
    }

    #[test]
    fn test_the_member_count_searches_want_a_whole_number() {
        let row = cells(1, "staff", "groups", 5);
        assert!(row.matches("Member Count <", "6"));
        assert!(!row.matches("Member Count <", "5"));
        assert!(row.matches("Member Count >", "4"));
        assert!(!row.matches("Member Count >", "four"));
        assert!(row.matches("Group Name", "sta"));
        assert!(row.matches("Created", "2026-12"));
        assert!(!row.matches("Created", "2025-01"));
    }

    #[test]
    fn test_the_ou_the_search_and_the_header_box_read_one_list() {
        let rows = [
            cells(1, "wiki-editors", "apps", 4),
            cells(2, "wiki-readers", "groups", 9),
            cells(3, "media", "apps", 6),
        ];
        let mut list = RowList::<Cells>::default();
        let shown =
            |list: &RowList<Cells>| list.shown(&rows).iter().map(|c| c.id).collect::<Vec<_>>();
        assert_eq!(shown(&list), [3, 1, 2]);
        list.change(Change::Term(" WIKI ".to_owned()), &rows);
        assert_eq!(shown(&list), [1, 2]);
        list.change(Change::Ou("apps".to_owned()), &rows);
        assert_eq!(shown(&list), [1]);
        list.change(Change::TickShown, &rows);
        list.change(Change::Term("media".to_owned()), &rows);
        list.change(Change::TickShown, &rows);
        assert_eq!(list.ticked.selected, [1, 3]);
        list.change(Change::TickAll, &rows);
        assert!(list.ticked.selected.is_empty());
    }

    #[test]
    fn test_the_picked_rows_stand_as_ticked_and_one_gone_is_left_out() {
        let groups = [
            cells(1, "staff", "groups", 1),
            cells(2, "media", "groups", 1),
            cells(3, "wiki", "groups", 1),
        ];
        let mut list = RowList::default();
        for id in [3, 9, 1] {
            list.change(Change::Tick(id), &groups);
        }
        let picked = list.picked(&groups);
        let names: Vec<_> = picked.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["wiki", "staff"]);
    }

    #[test]
    fn test_one_group_is_named_and_more_are_counted() {
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let title = |n: &[&str]| Cells::remove_title(&names(n), "bob");
        assert_eq!(title(&["wiki"]), "Remove bob from wiki?");
        assert_eq!(title(&["wiki", "media"]), "Remove bob from 2 groups?");
        assert_eq!(Cells::add_label(1), "Add to group");
        assert_eq!(Cells::add_label(2), "Add to 2 groups");
    }

    #[test]
    fn test_paging_searches_full_list_and_ticks_current_page_only() {
        use crate::components::table_pager::PageAction;

        let rows: Vec<Cells> = (1..=60)
            .map(|i| cells(i, &format!("g-{i:02}"), "groups", 1))
            .collect();
        let mut list = RowList::<Cells>::default();
        list.change(Change::TickAll, &rows);
        assert_eq!(list.ticked.selected.len(), 25);
        list.change(Change::Page(PageAction::Next), &rows);
        assert_eq!(list.pager.page, 1);
        list.change(Change::Term("g-55".to_owned()), &rows);
        assert_eq!(list.pager.page, 0);
        let shown = list.shown(&rows);
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].id, 55);
    }
}
