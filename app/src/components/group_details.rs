use crate::{
    components::{
        group_details_form::GroupDetailsForm,
        memberships::{Holder, Memberships},
        row_list::Change,
        toolbar::{page_title, tab_button, tab_row, toolbar},
        user_list::{Cells, Columns},
    },
    infra::{
        common_component::{CommonComponent, CommonComponentParts},
        form_utils::GraphQlAttributeSchema,
        queries::{ListOusQuery, ListUsersQuery, list_ous_query, list_users_query},
        schema::AttributeType,
    },
};
use anyhow::{Error, Result, bail};
use graphql_client::GraphQLQuery;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_group_details.graphql",
    response_derives = "Debug, Hash, PartialEq, Eq, Clone",
    custom_scalars_module = "crate::infra::graphql",
    extern_enums("AttributeType")
)]
pub struct GetGroupDetails;

pub type Group = get_group_details::GetGroupDetailsGroup;
pub type Attribute = get_group_details::GetGroupDetailsGroupAttributes;
pub type AttributeSchema = get_group_details::GetGroupDetailsSchemaGroupSchemaAttributes;

impl From<&AttributeSchema> for GraphQlAttributeSchema {
    fn from(attr: &AttributeSchema) -> Self {
        Self {
            name: attr.name.clone(),
            is_list: attr.is_list,
            is_readonly: attr.is_readonly,
            is_editable: attr.is_editable,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Details,
    Members,
}

pub struct GroupDetails {
    common: CommonComponentParts<Self>,
    /// The group info. If none, the error is in `error`. If `error` is None, then we haven't
    /// received the server response yet.
    group_and_schema: Option<(Group, Vec<AttributeSchema>)>,
    tab: Tab,
    /// The Members tab.
    memberships: Memberships<Cells>,
}

/// State machine describing the possible transitions of the component state.
/// It starts out by fetching the group's details from the backend when loading.
pub enum Msg {
    /// Received the group details response, either the group data or an error.
    GroupDetailsResponse(Result<get_group_details::ResponseData>),
    ListUsersResponse(Result<list_users_query::ResponseData>),
    ListOusResponse(Result<list_ous_query::ResponseData>),
    Show(Tab),
    List(Change<Cells>),
    /// Members were added or removed, whole or with what failed.
    MembershipsChanged(std::result::Result<(), String>),
    DisplayNameUpdated,
}

#[derive(yew::Properties, Clone, PartialEq, Eq)]
pub struct Props {
    pub group_id: i64,
    pub is_admin: bool,
    pub mfa_enabled: bool,
    #[prop_or_default]
    pub domain: Option<String>,
}

impl GroupDetails {
    fn get_group_details(&mut self, ctx: &Context<Self>) {
        self.common.call_graphql::<GetGroupDetails, _>(
            ctx,
            get_group_details::Variables {
                id: ctx.props().group_id,
            },
            Msg::GroupDetailsResponse,
            "Error trying to fetch group details",
        );
    }

    fn get_users(&mut self, ctx: &Context<Self>) {
        if ctx.props().is_admin {
            self.common.call_graphql::<ListUsersQuery, _>(
                ctx,
                list_users_query::Variables { where_: None },
                Msg::ListUsersResponse,
                "Error trying to fetch user list",
            );
        }
    }

    fn view_messages(&self, error: &Option<Error>) -> Html {
        if let Some(e) = error {
            html! {
              <div class="alert alert-danger mt-3">
                <span>{"Error: "}{e.to_string()}</span>
              </div>
            }
        } else {
            html! {}
        }
    }

    /// Hides what belongs to another tab, and keeps it mounted.
    fn only_on(&self, tab: Tab) -> Option<&'static str> {
        (self.tab != tab).then_some("d-none")
    }

    /// The tabs, and beside them the controls of the tab on show.
    fn view_toolbar(&self, ctx: &Context<Self>, g: &Group) -> Html {
        let link = ctx.link();
        let tab = |tab: Tab, label: &str| {
            tab_button(
                label,
                self.tab == tab,
                link.callback(move |_| Msg::Show(tab)),
            )
        };
        let tabs = tab_row(html! {
          <>
            {tab(Tab::Details, "Group details")}
            {tab(Tab::Members, "Members")}
          </>
        });
        let controls = self.memberships.controls(
            &holder(ctx, g),
            self.tab == Tab::Members,
            &link.callback(Msg::List),
            &link.callback(Msg::MembershipsChanged),
        );
        toolbar(tabs, controls)
    }
}

/// The group's members, of whom the page is told the names.
fn names(g: &Group) -> Vec<Cells> {
    let users = g.users.iter().map(|u| Cells {
        id: u.id.clone(),
        display_name: u.display_name.clone(),
        ..Cells::default()
    });
    users.collect()
}

fn holder(ctx: &Context<GroupDetails>, g: &Group) -> Holder<Cells> {
    let props = ctx.props();
    Holder {
        id: g.id,
        name: g.display_name.clone(),
        held: names(g),
        domain: props.domain.clone(),
        is_admin: props.is_admin,
        columns: Columns::All {
            mfa: props.mfa_enabled,
        },
    }
}

impl CommonComponent<GroupDetails> for GroupDetails {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::GroupDetailsResponse(response) => match response {
                Ok(group) => {
                    self.memberships.keep_ticked(&names(&group.group));
                    self.group_and_schema =
                        Some((group.group, group.schema.group_schema.attributes))
                }
                Err(e) => {
                    self.group_and_schema = None;
                    bail!("Error getting group details: {}", e);
                }
            },
            Msg::ListUsersResponse(response) => {
                // Without the list the tab shows the names alone; the page says why.
                let users = response.inspect_err(|_| self.memberships.all = Some(vec![]))?;
                self.memberships.all = Some(users.users.iter().map(Cells::from).collect());
            }
            Msg::ListOusResponse(ous) => self.memberships.ous = ous?.list_ous,
            Msg::Show(tab) => {
                self.tab = tab;
                self.memberships.error = None;
            }
            Msg::List(change) => {
                return Ok(self
                    .group_and_schema
                    .as_ref()
                    .is_some_and(|(g, _)| self.memberships.change(change, &holder(ctx, g))));
            }
            Msg::MembershipsChanged(outcome) => {
                self.memberships.error = outcome.err();
                self.get_group_details(ctx);
                self.get_users(ctx);
            }
            Msg::DisplayNameUpdated => self.get_group_details(ctx),
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for GroupDetails {
    type Message = Msg;
    type Properties = Props;

    fn create(ctx: &Context<Self>) -> Self {
        let mut table = Self {
            common: CommonComponentParts::<Self>::create(),
            group_and_schema: None,
            tab: Tab::Details,
            memberships: Memberships::default(),
        };
        table.get_group_details(ctx);
        table.get_users(ctx);
        if ctx.props().is_admin {
            table.common.call_graphql::<ListOusQuery, _>(
                ctx,
                list_ous_query::Variables {},
                Msg::ListOusResponse,
                "Error trying to fetch OUs",
            );
        }
        table
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        match (&self.group_and_schema, &self.common.error) {
            (None, None) => html! {{"Loading..."}},
            (None, Some(e)) => html! {<div>{"Error: "}{e.to_string()}</div>},
            (Some((group, schema)), error) => {
                let link = ctx.link();
                let count = match group.users.len() {
                    1 => "1 member".to_owned(),
                    n => format!("{n} members"),
                };
                html! {
                  <>
                    {page_title(&group.display_name, html! { <span class="text-muted">{count}</span> })}
                    {self.view_toolbar(ctx, group)}
                    // Both tabs stay mounted, so an unsaved edit survives a look at the other.
                    <div class={self.only_on(Tab::Details)}>
                      <GroupDetailsForm
                        group={group.clone()}
                        group_attributes_schema={schema.clone()}
                        is_admin={ctx.props().is_admin}
                        on_display_name_updated={link.callback(|_| Msg::DisplayNameUpdated)} />
                    </div>
                    <div class={self.only_on(Tab::Members)}>
                      {self.memberships.view(
                        &holder(ctx, group),
                        &link.callback(Msg::List),
                        &link.callback(Msg::MembershipsChanged),
                      )}
                    </div>
                    {self.view_messages(error)}
                  </>
                }
            }
        }
    }
}
