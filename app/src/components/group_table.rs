use crate::infra::queries::{GetGroupList, ListOusQuery, get_group_list, list_ous_query};
use crate::{
    components::{
        change_ou::{ChangeOu, OuChangeKind},
        delete_group::DeleteGroup,
        group_list::{Cells, Columns},
        ou_dropdown::{OuDropdown, ou_counts},
        router::{AppRoute, Link},
        row_list::{ALL_OUS, Change, Place, RowList},
        toolbar::{page_title, toolbar},
    },
    infra::common_component::{CommonComponent, CommonComponentParts},
};
use anyhow::{Error, Result};
use list_ous_query::ResponseData as OusResponseData;
use yew::prelude::*;

use get_group_list::ResponseData;

pub struct GroupTable {
    common: CommonComponentParts<Self>,
    groups: Option<Vec<Cells>>,
    list: RowList<Cells>,
    ous: Vec<String>,
}

pub enum Msg {
    ListGroupsResponse(Result<ResponseData>),
    ListOusResponse(Result<OusResponseData>),
    OnGroupDeleted(i64),
    OnError(Error),
    List(Change<Cells>),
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
                self.groups = Some(groups?.groups.iter().map(Cells::from).collect());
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
                self.list.ticked.clear();
                Ok(true)
            }
            Msg::List(change) => {
                let rows = self.groups.as_deref().unwrap_or_default();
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
                self.common.call_graphql::<GetGroupList, _>(
                    ctx,
                    get_group_list::Variables {},
                    Msg::ListGroupsResponse,
                    "Error trying to fetch groups after an OU was deleted",
                );
                Ok(true)
            }
            Msg::ChangeOuForSelected(_new_ou) => {
                self.list.ticked.clear();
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
            list: RowList::default(),
            ous: vec![],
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
        let counts = ou_counts(self.groups.iter().flatten().map(|c| c.ou.clone()));
        let on_change = link.callback(Msg::List);
        let lead = html! {
          <OuDropdown
            ous={self.ous.clone()}
            domain={ctx.props().domain.clone()}
            current={self.list.ou.clone()}
            counts={counts}
            default_primary="groups"
            on_ou_changed={on_change.reform(Change::Ou)}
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
                kind={OuChangeKind::Groups(self.list.ticked.selected.clone())}
                ous={self.ous.clone()}
                domain={ctx.props().domain.clone()}
                on_ou_changed={link.callback(Msg::ChangeOuForSelected)}
                on_error={link.callback(Msg::OnError)} />
            </div>
            {self.list.search(Columns::All, Place::Page, &on_change)}
          </>
        };

        html! {
            <div>
            {page_title("Groups", html! {})}
            {toolbar(lead, controls)}

            {self.list.table(self.groups.as_deref(), Columns::All, Place::Page, "No group matches.", &on_change)}

            <div class="row justify-content-start mt-3">
                <div class="col-auto">
                    <DeleteGroup
                        selected_groups={self.list.ticked.selected.clone()}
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
    fn view_errors(&self) -> Html {
        match &self.common.error {
            None => html! {},
            Some(e) => {
                html! {<div class="alert alert-danger mt-3">{"Error: "}{e.to_string()}</div>}
            }
        }
    }
}
