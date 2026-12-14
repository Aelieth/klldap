use crate::infra::queries::{GetGroupList, ListOusQuery, get_group_list, list_ous_query};
use crate::{
    components::{
        change_ou::{ChangeOu, OuChangeKind},
        delete_group::DeleteGroup,
        ou_dropdown::{OuDropdown, ou_counts},
        router::{AppRoute, Link},
        search::SearchControls,
        table_bulk_selection::TableBulkSelection,
        table_sort::{Sort, compare_cells, sort_header, status_header},
        toolbar::{page_title, toolbar},
    },
    infra::common_component::{CommonComponent, CommonComponentParts},
};
use anyhow::{Error, Result};
use list_ous_query::ResponseData as OusResponseData;
use std::cmp::Ordering;
use yew::prelude::*;

use get_group_list::ResponseData;

pub type Group = get_group_list::GetGroupListGroups;

const FIELDS: [&str; 4] = [
    "Group Name",
    "Creation Date",
    "Member Count <",
    "Member Count >",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    Name,
    Ou,
    Created,
    Members,
}

/// The cells of one row that the search, the sort and the table all read.
pub struct Cells {
    pub id: i64,
    pub name: String,
    pub ou: String,
    pub created: String,
    pub members: u64,
}

impl Cells {
    /// Whether the row answers `term` (lower case) in the search field named `field`. The two
    /// member counts want a whole number and match nothing without one.
    pub fn matches(&self, field: &str, term: &str) -> bool {
        let count = term.parse::<u64>().ok();
        match field {
            "Group Name" => self.name.to_lowercase().contains(term),
            "Creation Date" => self.created.contains(term),
            "Member Count <" => count.is_some_and(|n| self.members < n),
            "Member Count >" => count.is_some_and(|n| self.members > n),
            _ => true,
        }
    }

    /// The order of two rows under `sort`; rows that tie stand by name, then by id.
    pub fn compare(&self, other: &Self, sort: Sort<Column>) -> Ordering {
        let order = match sort.key {
            Column::Name => compare_cells(&self.name, &other.name, sort),
            Column::Ou => compare_cells(&self.ou, &other.ou, sort),
            Column::Created => compare_cells(&self.created, &other.created, sort),
            Column::Members => sort.directed(self.members.cmp(&other.members)),
        };
        order
            .then_with(|| self.name.to_lowercase().cmp(&other.name.to_lowercase()))
            .then_with(|| self.id.cmp(&other.id))
    }
}

pub struct GroupTable {
    common: CommonComponentParts<Self>,
    groups: Option<Vec<Group>>,
    ou_filter: String,
    search_term: String,
    search_field: String,
    ous: Vec<String>,
    bulk_selection: TableBulkSelection<i64>,
    sort: Sort<Column>,
}

pub enum Msg {
    ListGroupsResponse(Result<ResponseData>),
    ListOusResponse(Result<OusResponseData>),
    OnGroupDeleted(i64),
    OnError(Error),
    OuFilterChanged(String),
    SearchTermChanged(String),
    SearchFieldChanged(String),
    ToggleGroupSelection(i64),
    ToggleSelectAll,
    Sort(Column),
    OuCreated(String),
    OuDeleted(String),
    ChangeOuForSelected(String),
    CreateOuError(String),
}

impl CommonComponent<GroupTable> for GroupTable {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::ListGroupsResponse(groups) => {
                self.groups = Some(groups?.groups.into_iter().collect());
                Ok(true)
            }
            Msg::ListOusResponse(ous) => {
                self.ous = ous?.list_ous;
                Ok(true)
            }
            Msg::OnError(e) => Err(e),
            Msg::CreateOuError(err) => {
                self.common.error = Some(anyhow::Error::msg(err));
                Ok(true)
            }
            Msg::OnGroupDeleted(group_id) => {
                if let Some(groups) = &mut self.groups {
                    groups.retain(|g| g.id != group_id);
                }
                self.bulk_selection.clear();
                Ok(true)
            }
            Msg::OuFilterChanged(ou) => {
                self.ou_filter = ou;
                Ok(true)
            }
            Msg::SearchTermChanged(term) => {
                self.search_term = term;
                Ok(true)
            }
            Msg::SearchFieldChanged(field) => {
                self.search_field = field;
                Ok(true)
            }
            Msg::ToggleGroupSelection(group_id) => {
                self.bulk_selection.toggle(group_id);
                Ok(true)
            }
            Msg::ToggleSelectAll => {
                let shown: Vec<i64> = self.shown().into_iter().map(|(g, _)| g.id).collect();
                self.bulk_selection.toggle_all(&shown);
                Ok(true)
            }
            Msg::Sort(column) => {
                self.sort = self.sort.clicked(column);
                Ok(true)
            }
            Msg::OuCreated(new_ou) => {
                if !new_ou.trim().is_empty() && !self.ous.contains(&new_ou) {
                    self.ous.push(new_ou);
                }
                Ok(true)
            }
            Msg::OuDeleted(deleted_ou) => {
                self.ous.retain(|o| o != &deleted_ou);
                if self.ou_filter == deleted_ou {
                    self.ou_filter = "All".to_string();
                }
                // The OU's members were moved: their rows and the tree's counts are read again.
                self.common.call_graphql::<GetGroupList, _>(
                    ctx,
                    get_group_list::Variables {},
                    Msg::ListGroupsResponse,
                    "Error trying to fetch groups after an OU was deleted",
                );
                Ok(true)
            }
            Msg::ChangeOuForSelected(_new_ou) => {
                self.bulk_selection.clear();
                self.common.call_graphql::<GetGroupList, _>(
                    ctx,
                    get_group_list::Variables {},
                    Msg::ListGroupsResponse,
                    "Error trying to fetch groups after OU change",
                );
                Ok(true)
            }
        }
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl GroupTable {
    fn get_attribute_value(group: &Group, name: &str) -> Option<String> {
        group
            .attributes
            .iter()
            .find(|a| a.schema.name == name)
            .and_then(|a| a.value.first().cloned())
    }

    fn get_ou(group: &Group) -> String {
        Self::get_attribute_value(group, "ou").unwrap_or_else(|| "groups".to_string())
    }

    fn get_creation_date_str(group: &Group) -> String {
        group.creation_date.naive_local().date().to_string()
    }

    fn get_member_count(group: &Group) -> u64 {
        group.member_count as u64
    }

    fn cells(group: &Group) -> Cells {
        Cells {
            id: group.id,
            name: group.display_name.clone(),
            ou: Self::get_ou(group),
            created: Self::get_creation_date_str(group),
            members: Self::get_member_count(group),
        }
    }

    /// The rows on show, in order: the OU picked, the search, then the sort. The table and
    /// "select all" both read this one list.
    fn shown(&self) -> Vec<(&Group, Cells)> {
        let term = self.search_term.to_lowercase();
        let groups = self.groups.iter().flatten();
        let mut shown: Vec<(&Group, Cells)> = groups
            .map(|g| (g, Self::cells(g)))
            .filter(|(_, c)| self.ou_filter == "All" || c.ou == self.ou_filter)
            .filter(|(_, c)| term.is_empty() || c.matches(&self.search_field, &term))
            .collect();
        shown.sort_by(|(_, a), (_, b)| a.compare(b, self.sort));
        shown
    }
}

#[derive(Properties, PartialEq)]
pub struct Props {
    pub domain: Option<String>,
}

impl Component for GroupTable {
    type Message = Msg;
    type Properties = Props;

    fn create(ctx: &Context<Self>) -> Self {
        let mut table = GroupTable {
            common: CommonComponentParts::<Self>::create(),
            groups: None,
            ou_filter: "All".to_string(),
            search_term: String::new(),
            search_field: "Group Name".to_string(),
            ous: vec![],
            bulk_selection: TableBulkSelection::default(),
            sort: Sort::ascending(Column::Name),
        };

        table.common.call_graphql::<GetGroupList, _>(
            ctx,
            get_group_list::Variables {},
            Msg::ListGroupsResponse,
            "Error trying to fetch groups",
        );

        table.common.call_graphql::<ListOusQuery, _>(
            ctx,
            list_ous_query::Variables {},
            Msg::ListOusResponse,
            "Error trying to fetch OUs",
        );

        table
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let counts = ou_counts(self.groups.iter().flatten().map(Self::get_ou));
        let lead = html! {
          <OuDropdown
            ous={self.ous.clone()}
            domain={ctx.props().domain.clone()}
            current={self.ou_filter.clone()}
            counts={counts}
            default_primary="groups"
            on_ou_changed={link.callback(Msg::OuFilterChanged)}
            on_ou_created={link.callback(Msg::OuCreated)}
            on_ou_deleted={link.callback(Msg::OuDeleted)}
            on_error={link.callback(|e: Error| Msg::CreateOuError(e.to_string()))} />
        };
        let controls = html! {
          <>
            <div class="col-auto">
              <Link classes="btn btn-primary" to={AppRoute::CreateGroup}>
                <i class="bi-people-fill me-2" aria-hidden="true"></i>
                {" Create Group"}
              </Link>
            </div>
            <div class="col-auto">
              <ChangeOu
                kind={OuChangeKind::Groups(self.bulk_selection.selected.clone())}
                ous={self.ous.clone()}
                domain={ctx.props().domain.clone()}
                on_ou_changed={link.callback(Msg::ChangeOuForSelected)}
                on_error={link.callback(Msg::OnError)} />
            </div>
            <SearchControls
              after_lead=true
              search_field={self.search_field.clone()}
              search_term={self.search_term.clone()}
              search_fields={FIELDS.map(str::to_owned).to_vec()}
              on_search_field_changed={link.callback(Msg::SearchFieldChanged)}
              on_search_term_changed={link.callback(Msg::SearchTermChanged)} />
          </>
        };

        html! {
            <div>
            {page_title("Groups", html! {})}
            {toolbar(lead, controls)}

            {self.view_groups(ctx)}

            <div class="row justify-content-start mt-3">
                <div class="col-auto">
                    <DeleteGroup
                        selected_groups={self.bulk_selection.selected.clone()}
                        on_group_deleted={link.callback(Msg::OnGroupDeleted)}
                        on_error={link.callback(Msg::OnError)}
                    />
                </div>
            </div>

            {self.view_errors()}
            </div>
        }
    }
}

impl GroupTable {
    /// The rows carry no key: Yew 0.19 misplaces keyed rows when a sort reorders them.
    fn view_groups(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let shown = self.shown();
        let ids: Vec<i64> = shown.iter().map(|(g, _)| g.id).collect();
        let all_selected = self.bulk_selection.all_selected(&ids);
        let on_sort = link.callback(Msg::Sort);
        let head = |label, column| sort_header(label, None, column, self.sort, &on_sort, "", None);
        let empty = match (&self.groups, shown.is_empty()) {
            (None, _) => Some("Loading..."),
            (Some(_), true) => Some("No group matches."),
            (Some(_), false) => None,
        };

        html! {
            <div class="table-responsive">
            <table class="table table-hover">
            <thead>
            <tr>
            <th>
            <input type="checkbox" aria-label="Select all" checked={all_selected}
            onclick={link.callback(|_| Msg::ToggleSelectAll)} />
            </th>
            {status_header()}
            {head("Group name", Column::Name)}
            {head("OU", Column::Ou)}
            {head("Creation date", Column::Created)}
            {head("Members", Column::Members)}
            </tr>
            </thead>
            <tbody>
            { match empty {
                Some(text) => html! { <tr><td colspan="6" class="text-muted">{text}</td></tr> },
                None => html! {},
            } }
            {for shown.iter().map(|(g, c)| self.view_group(ctx, g, c))}
            </tbody>
            </table>
            </div>
        }
    }

    fn view_group(&self, ctx: &Context<Self>, group: &Group, cells: &Cells) -> Html {
        let is_selected = self.bulk_selection.is_selected(&group.id);
        let group_id = group.id;

        html! {
            <tr>
            <td>
            <input type="checkbox" aria-label={format!("Select {}", group.display_name)} checked={is_selected}
            onclick={ctx.link().callback(move |_| Msg::ToggleGroupSelection(group_id))} />
            </td>
            <td></td>
            <td><Link to={AppRoute::GroupDetails{group_id: group.id}}>{&group.display_name}</Link></td>
            <td>{&cells.ou}</td>
            <td>{&cells.created}</td>
            <td>{cells.members}</td>
            </tr>
        }
    }

    fn view_errors(&self) -> Html {
        match &self.common.error {
            None => html! {},
            Some(e) => {
                html! {<div class="alert alert-danger mt-3">{"Error: "}{e.to_string()}</div>}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cells(id: i64, name: &str, members: u64) -> Cells {
        Cells {
            id,
            name: name.to_owned(),
            ou: "groups".to_owned(),
            created: "2026-12-13".to_owned(),
            members,
        }
    }

    #[test]
    fn test_groups_sort_by_member_count_as_numbers() {
        let rows = [
            cells(1, "staff", 10),
            cells(2, "labs", 9),
            cells(3, "admins", 9),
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
        let row = cells(1, "staff", 5);
        assert!(row.matches("Member Count <", "6"));
        assert!(!row.matches("Member Count <", "5"));
        assert!(row.matches("Member Count >", "4"));
        assert!(!row.matches("Member Count >", "four"));
        assert!(row.matches("Group Name", "sta"));
    }
}
