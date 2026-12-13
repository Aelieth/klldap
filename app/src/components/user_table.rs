use crate::infra::queries::{ListOusQuery, list_ous_query};
use crate::{
    components::{
        change_ou::{ChangeOu, OuChangeKind},
        delete_user::DeleteUser,
        ou_dropdown::{OuDropdown, ou_counts},
        router::{AppRoute, Link},
        search::SearchControls,
        table_bulk_selection::TableBulkSelection,
        table_sort::{Sort, compare_cells, compare_flags, sort_header, status_header},
        toolbar::{page_title, toolbar},
    },
    infra::common_component::{CommonComponent, CommonComponentParts},
};
use anyhow::{Error, Result};
use graphql_client::GraphQLQuery;
use list_ous_query::ResponseData as OusResponseData;
use list_users_query::ResponseData;
use std::cmp::Ordering;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/list_users.graphql",
    response_derives = "Debug, Clone",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct ListUsersQuery;

type User = list_users_query::ListUsersQueryUsers;

const FIELDS: [&str; 6] = [
    "User ID",
    "Email",
    "Display Name",
    "First Name",
    "Last Name",
    "Creation Date",
];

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

/// The cells of one row that the search, the sort and the table all read.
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

    /// Whether the row holds `term` (lower case) in the search field named `field`.
    pub fn matches(&self, field: &str, term: &str) -> bool {
        let column = match field {
            "User ID" => Column::UserId,
            "Email" => Column::Email,
            "Display Name" => Column::DisplayName,
            "First Name" => Column::FirstName,
            "Last Name" => Column::LastName,
            "Creation Date" => Column::Created,
            _ => return true,
        };
        self.text(column).to_lowercase().contains(term)
    }

    /// The order of two rows under `sort`; rows that tie stand by user ID.
    pub fn compare(&self, other: &Self, sort: Sort<Column>) -> Ordering {
        let order = match sort.key {
            Column::Kerberos => compare_flags(self.kerberos, other.kerberos, sort),
            Column::Mfa => compare_flags(self.mfa, other.mfa, sort),
            column => compare_cells(self.text(column), other.text(column), sort),
        };
        order.then_with(|| self.id.cmp(&other.id))
    }
}

pub struct UserTable {
    common: CommonComponentParts<Self>,
    users: Option<Vec<User>>,
    ou_filter: String,
    search_term: String,
    search_field: String,
    ous: Vec<String>,
    bulk_selection: TableBulkSelection<String>,
    sort: Sort<Column>,
}

pub enum Msg {
    ListUsersResponse(Result<ResponseData>),
    ListOusResponse(Result<OusResponseData>),
    OnUserDeleted(String),
    OnError(Error),
    OuFilterChanged(String),
    SearchTermChanged(String),
    SearchFieldChanged(String),
    ToggleUserSelection(String),
    ToggleSelectAll,
    Sort(Column),
    OuCreated(String),
    OuDeleted(String),
    ChangeOuForSelected(String),
    CreateOuError(String),
}

impl CommonComponent<UserTable> for UserTable {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::ListUsersResponse(users) => {
                self.users = Some(users?.users.into_iter().collect());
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
            Msg::OnUserDeleted(user_id) => {
                if let Some(users) = &mut self.users {
                    users.retain(|u| u.id != user_id);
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
            Msg::ToggleUserSelection(user_id) => {
                self.bulk_selection.toggle(user_id);
                Ok(true)
            }
            Msg::ToggleSelectAll => {
                let shown: Vec<String> = self
                    .shown()
                    .into_iter()
                    .map(|(u, _)| u.id.clone())
                    .collect();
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
                self.common.call_graphql::<ListUsersQuery, _>(
                    ctx,
                    list_users_query::Variables { where_: None },
                    Msg::ListUsersResponse,
                    "Error trying to fetch users after an OU was deleted",
                );
                Ok(true)
            }
            Msg::ChangeOuForSelected(_new_ou) => {
                self.bulk_selection.clear();
                self.common.call_graphql::<ListUsersQuery, _>(
                    ctx,
                    list_users_query::Variables { where_: None },
                    Msg::ListUsersResponse,
                    "Error trying to fetch users after OU change",
                );
                Ok(true)
            }
        }
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl UserTable {
    fn get_attribute_value(user: &User, name: &str) -> Option<String> {
        user.attributes
            .iter()
            .find(|a| a.schema.name == name)
            .and_then(|a| a.value.first().cloned())
    }

    fn get_kerberos_sync(user: &User) -> bool {
        Self::get_attribute_value(user, "kerberossync")
            .and_then(|v| v.parse::<i64>().ok())
            .is_some_and(|i| i != 0)
    }

    fn get_ou(user: &User) -> String {
        Self::get_attribute_value(user, "ou").unwrap_or_else(|| "people".to_string())
    }

    fn get_creation_date_str(user: &User) -> String {
        user.creation_date.naive_local().date().to_string()
    }

    fn is_user_disabled(user: &User) -> bool {
        user.is_disabled
    }

    fn cells(user: &User) -> Cells {
        Cells {
            id: user.id.clone(),
            ou: Self::get_ou(user),
            email: user.email.clone(),
            display_name: user.display_name.clone(),
            first_name: Self::get_attribute_value(user, "firstname").unwrap_or_default(),
            last_name: Self::get_attribute_value(user, "lastname").unwrap_or_default(),
            created: Self::get_creation_date_str(user),
            kerberos: Self::get_kerberos_sync(user),
            mfa: user.mfa_enrolled.unwrap_or(false),
        }
    }

    /// The rows on show, in order: the OU picked, the search, then the sort. The table and
    /// "select all" both read this one list.
    fn shown(&self) -> Vec<(&User, Cells)> {
        let term = self.search_term.to_lowercase();
        let users = self.users.iter().flatten();
        let mut shown: Vec<(&User, Cells)> = users
            .map(|u| (u, Self::cells(u)))
            .filter(|(_, c)| self.ou_filter == "All" || c.ou == self.ou_filter)
            .filter(|(_, c)| term.is_empty() || c.matches(&self.search_field, &term))
            .collect();
        shown.sort_by(|(_, a), (_, b)| a.compare(b, self.sort));
        shown
    }

    fn selected_with_sync(&self) -> Vec<String> {
        let users = self.users.iter().flatten();
        let chosen = users.filter(|u| self.bulk_selection.is_selected(&u.id));
        let synced = chosen.filter(|u| Self::get_kerberos_sync(u));
        synced.map(|u| u.id.clone()).collect()
    }
}

#[derive(Properties, PartialEq)]
pub struct Props {
    pub mfa_enabled: bool,
    pub domain: Option<String>,
}

impl Component for UserTable {
    type Message = Msg;
    type Properties = Props;

    fn create(ctx: &Context<Self>) -> Self {
        let mut table = UserTable {
            common: CommonComponentParts::<Self>::create(),
            users: None,
            ou_filter: "All".to_string(),
            search_term: String::new(),
            search_field: "User ID".to_string(),
            ous: vec![],
            bulk_selection: TableBulkSelection::default(),
            sort: Sort::ascending(Column::UserId),
        };

        table.common.call_graphql::<ListUsersQuery, _>(
            ctx,
            list_users_query::Variables { where_: None },
            Msg::ListUsersResponse,
            "Error trying to fetch users",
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
        let counts = ou_counts(self.users.iter().flatten().map(Self::get_ou));
        let lead = html! {
          <OuDropdown
            ous={self.ous.clone()}
            domain={ctx.props().domain.clone()}
            current={self.ou_filter.clone()}
            counts={counts}
            default_primary="people"
            on_ou_changed={link.callback(Msg::OuFilterChanged)}
            on_ou_created={link.callback(Msg::OuCreated)}
            on_ou_deleted={link.callback(Msg::OuDeleted)}
            on_error={link.callback(|e: Error| Msg::CreateOuError(e.to_string()))} />
        };
        let controls = html! {
          <>
            <div class="col-auto">
              <Link classes="btn btn-primary" to={AppRoute::CreateUser}>
                <i class="bi-person-plus me-2" aria-hidden="true"></i>
                {" Create User"}
              </Link>
            </div>
            <div class="col-auto">
              <ChangeOu
                kind={OuChangeKind::Users(self.bulk_selection.selected.clone())}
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
            {page_title("Users", html! {})}
            {toolbar(lead, controls)}

            {self.view_users(ctx)}

            <div class="row justify-content-start mt-3">
                <div class="col-auto">
                    <DeleteUser
                        selected_users={self.bulk_selection.selected.clone()}
                        synced_users={self.selected_with_sync()}
                        on_user_deleted={link.callback(Msg::OnUserDeleted)}
                        on_error={link.callback(Msg::OnError)}
                    />
                </div>
            </div>

            {self.view_errors()}
            </div>
        }
    }
}

impl UserTable {
    /// The rows carry no key: Yew 0.19 misplaces keyed rows when a sort reorders them.
    fn view_users(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let shown = self.shown();
        let ids: Vec<String> = shown.iter().map(|(u, _)| u.id.clone()).collect();
        let all_selected = self.bulk_selection.all_selected(&ids);
        let mfa = ctx.props().mfa_enabled;
        let on_sort = link.callback(Msg::Sort);
        let head =
            |label, words, column| sort_header(label, words, column, self.sort, &on_sort, "", None);
        let empty = match (&self.users, shown.is_empty()) {
            (None, _) => Some("Loading..."),
            (Some(_), true) => Some("No user matches."),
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
            {head("User ID", None, Column::UserId)}
            {head("OU", None, Column::Ou)}
            {head("Email", None, Column::Email)}
            {head("Display name", None, Column::DisplayName)}
            {head("First name", None, Column::FirstName)}
            {head("Last name", None, Column::LastName)}
            {head("Creation date", None, Column::Created)}
            {head("KRB", Some("Kerberos"), Column::Kerberos)}
            { if mfa { head("MFA", None, Column::Mfa) } else { html! {} } }
            </tr>
            </thead>
            <tbody>
            { match empty {
                Some(text) => html! {
                    <tr><td colspan={if mfa { "11" } else { "10" }} class="text-muted">{text}</td></tr>
                },
                None => html! {},
            } }
            {for shown.iter().map(|(u, c)| self.view_user(ctx, u, c))}
            </tbody>
            </table>
            </div>
        }
    }

    fn view_user(&self, ctx: &Context<Self>, user: &User, cells: &Cells) -> Html {
        let is_selected = self.bulk_selection.is_selected(&user.id);
        let user_id = user.id.clone();
        let is_disabled = Self::is_user_disabled(user);
        let muted = is_disabled.then_some("text-muted");
        let dash = html! { <span class="text-muted">{"–"}</span> };

        html! {
            <tr class={classes!(muted)}>
            <td>
            <input type="checkbox" aria-label={format!("Select {}", user.id)} checked={is_selected}
            onclick={ctx.link().callback(move |_| Msg::ToggleUserSelection(user_id.clone()))} />
            </td>
            <td>
            {if is_disabled {
                html! { <i class="bi-x-lg text-secondary" role="img" aria-label="Account Disabled" title="Account Disabled"></i> }
            } else {
                html! {}
            }}
            </td>
            <td>
            <Link
                to={AppRoute::UserDetails{user_id: user.id.clone()}}
                classes={classes!(muted)}>
                {&user.id}
            </Link>
            </td>
            <td>{&cells.ou}</td>
            <td>{&cells.email}</td>
            <td>{&cells.display_name}</td>
            <td>{&cells.first_name}</td>
            <td>{&cells.last_name}</td>
            <td>{&cells.created}</td>
            <td>
            {if cells.kerberos {
                html! { <i class="bi-key" role="img" aria-label="synced"></i> }
            } else {
                dash.clone()
            }}
            </td>
            { if ctx.props().mfa_enabled {
                html! {
                    <td>
                    {if cells.mfa {
                        html! { <span class="border rounded px-1"><i class="bi-qr-code" role="img" aria-label="enrolled"></i></span> }
                    } else {
                        dash
                    }}
                    </td>
                }
            } else { html! {} }}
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

    fn cells(id: &str, last: &str, kerberos: bool) -> Cells {
        Cells {
            id: id.to_owned(),
            ou: "people".to_owned(),
            email: format!("{id}@example.com"),
            display_name: String::new(),
            first_name: String::new(),
            last_name: last.to_owned(),
            created: "2026-12-13".to_owned(),
            kerberos,
            mfa: false,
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
        assert!(row.matches("Creation Date", "2026-12"));
    }
}
