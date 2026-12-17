use crate::infra::queries::{ListOusQuery, ListUsersQuery, list_ous_query, list_users_query};
use crate::{
    components::{
        change_ou::{ChangeOu, OuChangeKind},
        delete_user::DeleteUser,
        ou_dropdown::{OuDropdown, ou_counts},
        router::{AppRoute, Link},
        row_list::{ALL_OUS, Change, Place, RowList},
        toolbar::{page_title, toolbar},
        user_list::{Cells, Columns},
    },
    infra::common_component::{CommonComponent, CommonComponentParts},
};
use anyhow::{Error, Result};
use list_ous_query::ResponseData as OusResponseData;
use list_users_query::ResponseData;
use yew::prelude::*;

pub struct UserTable {
    common: CommonComponentParts<Self>,
    users: Option<Vec<Cells>>,
    list: RowList<Cells>,
    ous: Vec<String>,
}

pub enum Msg {
    ListUsersResponse(Result<ResponseData>),
    ListOusResponse(Result<OusResponseData>),
    OnUserDeleted(String),
    OnError(Error),
    List(Change<Cells>),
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
                self.users = Some(users?.users.iter().map(Cells::from).collect());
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
                self.list.ticked.clear();
                Ok(true)
            }
            Msg::List(change) => {
                let rows = self.users.as_deref().unwrap_or_default();
                self.list.change(change, rows);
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
                if self.list.ou == deleted_ou {
                    self.list.ou = ALL_OUS.to_owned();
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
                self.list.ticked.clear();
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
    fn selected_with_sync(&self) -> Vec<String> {
        let chosen = self.list.picked(self.users.as_deref().unwrap_or_default());
        let synced = chosen.into_iter().filter(|u| u.kerberos);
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
            list: RowList::default(),
            ous: vec![],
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
        let counts = ou_counts(self.users.iter().flatten().map(|u| u.ou.clone()));
        let on_change = link.callback(Msg::List);
        let columns = Columns::All {
            mfa: ctx.props().mfa_enabled,
        };
        let lead = html! {
          <OuDropdown
            ous={self.ous.clone()}
            domain={ctx.props().domain.clone()}
            current={self.list.ou.clone()}
            counts={counts}
            default_primary="people"
            on_ou_changed={on_change.reform(Change::Ou)}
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
                kind={OuChangeKind::Users(self.list.ticked.selected.clone())}
                ous={self.ous.clone()}
                domain={ctx.props().domain.clone()}
                on_ou_changed={link.callback(Msg::ChangeOuForSelected)}
                on_error={link.callback(Msg::OnError)} />
            </div>
            {self.list.search(columns, Place::Page, &on_change)}
          </>
        };

        html! {
            <div>
            {page_title("Users", html! {})}
            {toolbar(lead, controls)}

            {self.list.table(self.users.as_deref(), columns, Place::Page, "No user matches.", &on_change)}

            <div class="row justify-content-start mt-3">
                <div class="col-auto">
                    <DeleteUser
                        selected_users={self.list.ticked.selected.clone()}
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
    fn view_errors(&self) -> Html {
        match &self.common.error {
            None => html! {},
            Some(e) => {
                html! {<div class="alert alert-danger mt-3">{"Error: "}{e.to_string()}</div>}
            }
        }
    }
}
