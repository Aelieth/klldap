use crate::infra::queries::{
    AddUserToGroup, GetGroupList, ListOusQuery, RemoveUserFromGroup, add_user_to_group,
    get_group_list, list_ous_query, remove_user_from_group,
};
use crate::{
    components::{
        group_list::{Cells, Columns},
        info_tip::InfoTip,
        kerberos_sync_cell::KerberosSyncCell,
        memberships::{Holder, Memberships},
        modal_dialog::ModalDialog,
        reset_mfa::ResetMfa,
        router::{AppRoute, Link},
        row_list::Change,
        sign_in_actions::SignInActions,
        status_strip::{Tone, state_line, status_strip, strip_cell},
        toolbar::{page_title, tab_button, tab_row, toolbar},
        user_details_form::UserDetailsForm,
    },
    infra::{
        common_component::{CommonComponent, CommonComponentParts},
        form_utils::GraphQlAttributeSchema,
        modal::ModalHandle,
        schema::AttributeType,
    },
};
use anyhow::{Error, Result, anyhow, bail};
use graphql_client::GraphQLQuery;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_user_details.graphql",
    response_derives = "Debug, Hash, PartialEq, Eq, Clone",
    custom_scalars_module = "crate::infra::graphql",
    extern_enums("AttributeType")
)]
pub struct GetUserDetails;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/set_code_at_kinit.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct SetCodeAtKinit;

const CODE_AT_KINIT: &str = "kinit then asks your code after a short password ticket \
     (kinit -l 5m, then kinit -T), for a client that can do it.";

pub type User = get_user_details::GetUserDetailsUser;
pub type Group = get_user_details::GetUserDetailsUserGroups;
pub type Attribute = get_user_details::GetUserDetailsUserAttributes;
pub type AttributeSchema = get_user_details::GetUserDetailsSchemaUserSchemaAttributes;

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
    Groups,
}

pub struct UserDetails {
    common: CommonComponentParts<Self>,
    user_and_schema: Option<(User, Vec<AttributeSchema>)>,
    tab: Tab,
    /// The Group memberships tab.
    memberships: Memberships<Cells>,
    lldap_disabled_group_id: Option<i64>,
    sign_in_result: Option<String>,
    /// Asks before the account is disabled.
    disable_modal: ModalHandle,
}

pub enum Msg {
    UserDetailsResponse(Result<get_user_details::ResponseData>),
    OnError(Error),
    Show(Tab),
    List(Change<Cells>),
    ListOusResponse(Result<list_ous_query::ResponseData>),
    /// Groups were added or removed, whole or with what failed.
    MembershipsChanged(std::result::Result<(), String>),
    OnMfaReset,
    ToggleCodeAtKinit(bool),
    CodeAtKinitResponse(Result<set_code_at_kinit::ResponseData>),
    OnSignInAction(String),
    OnSignInActionStarted,
    Refresh,
    AskDisable,
    DismissDisable,
    AddToLldapDisabled,
    AddToLldapDisabledResponse(Result<add_user_to_group::ResponseData>),
    RemoveFromLldapDisabled,
    RemoveFromLldapDisabledResponse(Result<remove_user_from_group::ResponseData>),
    GroupListResponse(Result<get_group_list::ResponseData>),
    GroupListResponseThenAdd(Result<get_group_list::ResponseData>),
}

#[derive(yew::Properties, Clone, PartialEq, Eq)]
pub struct Props {
    pub username: String,
    pub is_admin: bool,
    pub is_self: bool,
    pub mfa_enabled: bool,
    #[prop_or_default]
    pub domain: Option<String>,
}

pub fn blocks_own_reset(is_self: bool, mfa_mode: Option<&str>) -> bool {
    is_self && mfa_mode != Some("enabled")
}

pub fn offers_enrolment(mfa_mode: Option<&str>) -> bool {
    matches!(mfa_mode, Some("enabled" | "always"))
}

/// One's own code at kinit also needs one's own mode on: the server refuses it otherwise.
pub fn offers_code_at_kinit(is_self: bool, mfa_mode: Option<&str>) -> bool {
    !is_self || offers_enrolment(mfa_mode)
}

/// Beside the factor: the user's own switch, a value an admin reads, or nothing.
#[derive(Debug, PartialEq, Eq)]
pub enum CodeAtKinit {
    Switch(bool),
    Shown(bool),
    Hidden,
}

pub fn code_at_kinit(is_self: bool, enrolled: bool, value: Option<bool>) -> CodeAtKinit {
    match (value, enrolled, is_self) {
        (Some(on), true, true) => CodeAtKinit::Switch(on),
        (Some(on), true, false) => CodeAtKinit::Shown(on),
        _ => CodeAtKinit::Hidden,
    }
}

pub fn keeps_sign_in_result(msg: &Msg) -> bool {
    matches!(msg, Msg::OnSignInAction(_))
}

/// Whether `name` is the built-in group `group`, in any case, as the server compares them.
pub fn is_group(name: &str, group: &str) -> bool {
    name.chars()
        .flat_map(char::to_lowercase)
        .eq(group.chars().flat_map(char::to_lowercase))
}

impl CommonComponent<UserDetails> for UserDetails {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::UserDetailsResponse(response) => match response {
                Ok(data) => {
                    let user = data.user;
                    let mut held = user.groups.iter();
                    if let Some(g) = held.find(|g| is_group(&g.display_name, "lldap_disabled")) {
                        self.lldap_disabled_group_id = Some(g.id);
                    }
                    self.memberships.keep_ticked(&names(&user));
                    self.user_and_schema = Some((user, data.schema.user_schema.attributes));
                }
                Err(e) => {
                    self.user_and_schema = None;
                    self.lldap_disabled_group_id = None;
                    bail!("Error getting user details: {}", e);
                }
            },
            Msg::OnError(e) => return Err(e),
            Msg::OnSignInAction(result) => {
                self.sign_in_result = Some(result);
            }
            Msg::OnSignInActionStarted => {}
            Msg::Show(tab) => {
                self.tab = tab;
                self.memberships.error = None;
            }
            Msg::List(change) => {
                if let Some((u, _)) = &self.user_and_schema {
                    self.memberships.change(change, &holder(ctx, u));
                }
            }
            Msg::ListOusResponse(ous) => self.memberships.ous = ous?.list_ous,
            Msg::MembershipsChanged(outcome) => {
                self.memberships.error = outcome.err();
                self.get_user_details(ctx);
                self.get_groups(ctx);
            }
            Msg::OnMfaReset => {
                let user = &mut self.user_and_schema.as_mut().unwrap().0;
                user.mfa_enrolled = Some(false);
                user.code_at_kinit = user.code_at_kinit.map(|_| false);
            }
            Msg::ToggleCodeAtKinit(on) => {
                self.common.call_graphql::<SetCodeAtKinit, _>(
                    ctx,
                    set_code_at_kinit::Variables { on },
                    Msg::CodeAtKinitResponse,
                    "Error changing the code at kinit",
                );
                return Ok(false);
            }
            Msg::CodeAtKinitResponse(response) => {
                response?;
                ctx.link().send_message(Msg::Refresh);
                return Ok(false);
            }
            Msg::Refresh => self.get_user_details(ctx),
            Msg::AskDisable => {
                self.disable_modal.show();
                return Ok(false);
            }
            Msg::DismissDisable => {
                self.disable_modal.hide();
                return Ok(false);
            }
            Msg::AddToLldapDisabled => {
                self.disable_modal.hide();
                if let Some(group_id) = self.lldap_disabled_group_id {
                    self.common.call_graphql::<AddUserToGroup, _>(
                        ctx,
                        add_user_to_group::Variables {
                            user: ctx.props().username.clone(),
                            group: group_id,
                        },
                        Msg::AddToLldapDisabledResponse,
                        "Error trying to add user to lldap_disabled group",
                    );
                } else {
                    // ID missing (user not yet in group) — fetch group list first, then retry
                    self.common.call_graphql::<GetGroupList, _>(
                        ctx,
                        get_group_list::Variables {},
                        Msg::GroupListResponseThenAdd,
                        "Error fetching group list before adding to lldap_disabled",
                    );
                }
                return Ok(false);
            }
            Msg::AddToLldapDisabledResponse(Ok(_)) => {
                ctx.link().send_message(Msg::MembershipsChanged(Ok(())));
                return Ok(true);
            }
            Msg::AddToLldapDisabledResponse(Err(e)) => {
                self.common.error = Some(e);
                return Ok(true);
            }
            Msg::RemoveFromLldapDisabled => {
                if let Some(group_id) = self.lldap_disabled_group_id {
                    self.common.call_graphql::<RemoveUserFromGroup, _>(
                        ctx,
                        remove_user_from_group::Variables {
                            user: ctx.props().username.clone(),
                            group: group_id,
                        },
                        Msg::RemoveFromLldapDisabledResponse,
                        "Error trying to remove user from lldap_disabled group",
                    );
                }
                return Ok(false);
            }
            Msg::RemoveFromLldapDisabledResponse(Ok(_)) => {
                ctx.link().send_message(Msg::MembershipsChanged(Ok(())));
                return Ok(true);
            }
            Msg::RemoveFromLldapDisabledResponse(Err(e)) => {
                self.common.error = Some(e);
                return Ok(true);
            }
            Msg::GroupListResponse(response) => {
                // Without the list the tab shows the names alone; the page says why.
                let groups = response.inspect_err(|_| self.memberships.all = Some(vec![]))?;
                let groups: Vec<Cells> = groups.groups.iter().map(Cells::from).collect();
                self.lldap_disabled_group_id = groups
                    .iter()
                    .find(|g| is_group(&g.name, "lldap_disabled"))
                    .map(|g| g.id);
                self.memberships.all = Some(groups);
            }
            Msg::GroupListResponseThenAdd(Ok(data)) => {
                // Find the lldap_disabled group ID from the fresh list
                if let Some(group) = data
                    .groups
                    .into_iter()
                    .find(|g| is_group(&g.display_name, "lldap_disabled"))
                {
                    self.lldap_disabled_group_id = Some(group.id);
                    self.common.call_graphql::<AddUserToGroup, _>(
                        ctx,
                        add_user_to_group::Variables {
                            user: ctx.props().username.clone(),
                            group: group.id,
                        },
                        Msg::AddToLldapDisabledResponse,
                        "Error trying to add user to lldap_disabled group",
                    );
                } else {
                    self.common.error =
                        Some(anyhow!("lldap_disabled group does not exist in the system"));
                }
                return Ok(false);
            }
            Msg::GroupListResponseThenAdd(Err(e)) => {
                self.common.error = Some(e);
                return Ok(true);
            }
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for UserDetails {
    type Message = Msg;
    type Properties = Props;

    fn create(ctx: &Context<Self>) -> Self {
        let mut component = Self {
            common: CommonComponentParts::<Self>::create(),
            user_and_schema: None,
            tab: Tab::Details,
            memberships: Memberships::default(),
            lldap_disabled_group_id: None,
            sign_in_result: None,
            disable_modal: ModalHandle::new(),
        };
        component.get_user_details(ctx);
        if ctx.props().is_admin {
            component.get_groups(ctx);
            component.common.call_graphql::<ListOusQuery, _>(
                ctx,
                list_ous_query::Variables {},
                Msg::ListOusResponse,
                "Error trying to fetch OUs",
            );
        }
        component
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        if !keeps_sign_in_result(&msg) {
            self.sign_in_result = None;
        }
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn rendered(&mut self, _: &Context<Self>, _: bool) {
        self.disable_modal.init_once();
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        match (&self.user_and_schema, &self.common.error) {
            (Some((u, schema)), error) => {
                let link = ctx.link();
                html! {
                  <>
                  {page_title(&u.id, html! { <span class="text-muted">{&u.display_name}</span> })}
                  {self.view_strip(ctx, u)}
                  { if let Some(result) = &self.sign_in_result {
                    html! { <div class="alert alert-success" id="sign-in-action-result">{result}</div> }
                  } else { html! {} }}
                  {self.view_toolbar(ctx, u)}
                  // Both tabs stay mounted, so an unsaved edit survives a look at the other.
                  <div class={self.only_on(Tab::Details)}>
                    <UserDetailsForm
                      user={u.clone()}
                      user_attributes_schema={schema.clone()}
                      is_admin={ctx.props().is_admin}
                      is_edited_user_admin={u.groups.iter().any(|g| is_group(&g.display_name, "lldap_admin"))}
                      on_updated={link.callback(|_| Msg::Refresh)} />
                  </div>
                  <div class={self.only_on(Tab::Groups)}>
                    {self.memberships.view(
                      &holder(ctx, u),
                      &link.callback(Msg::List),
                      &link.callback(Msg::MembershipsChanged),
                    )}
                  </div>
                  {self.view_messages(error)}
                  </>
                }
            }
            (None, None) => html! {{"Loading user details..."}},
            (None, Some(e)) => {
                html! {<div class="alert alert-danger mt-3">{"Error: "}{e.to_string()}</div>}
            }
        }
    }
}

impl UserDetails {
    fn get_user_details(&mut self, ctx: &Context<Self>) {
        self.common.call_graphql::<GetUserDetails, _>(
            ctx,
            get_user_details::Variables {
                id: ctx.props().username.clone(),
            },
            Msg::UserDetailsResponse,
            "Error trying to fetch user details",
        );
    }

    fn get_groups(&mut self, ctx: &Context<Self>) {
        if ctx.props().is_admin {
            self.common.call_graphql::<GetGroupList, _>(
                ctx,
                get_group_list::Variables {},
                Msg::GroupListResponse,
                "Error trying to fetch group list",
            );
        }
    }

    /// Everything that decides whether the user can sign in, each state with its own buttons.
    fn view_strip(&self, ctx: &Context<Self>, u: &User) -> Html {
        let link = ctx.link();
        let Props {
            is_admin, is_self, ..
        } = *ctx.props();
        let account = if is_admin {
            html! {
              <>
                {self.view_account(ctx, u)}
                <SignInActions
                  username={u.id.clone()}
                  on_start={link.callback(|_| Msg::OnSignInActionStarted)}
                  on_done={link.callback(Msg::OnSignInAction)}
                  on_error={link.callback(Msg::OnError)} />
              </>
            }
        } else {
            html! {}
        };
        let kerberos = if is_admin {
            html! {
              <KerberosSyncCell
                username={u.id.clone()}
                synced={attribute(u, "kerberossync") == Some("1")}
                principal={attribute(u, "krbprincipalname").filter(|name| !name.is_empty()).map(str::to_owned)}
                on_changed={link.callback(|_| Msg::Refresh)}
                on_error={link.callback(Msg::OnError)} />
            }
        } else {
            html! {}
        };
        status_strip(html! {
          <>
            {account}
            { if is_admin || is_self { view_password(u) } else { html! {} } }
            {self.view_two_factor(ctx, u)}
            {kerberos}
          </>
        })
    }

    fn view_account(&self, ctx: &Context<Self>, u: &User) -> Html {
        let link = ctx.link();
        let busy = self.common.is_task_running();
        let disabled = u
            .groups
            .iter()
            .any(|g| is_group(&g.display_name, "lldap_disabled"));
        let state = match disabled {
            true => state_line(Tone::Off, "Disabled", html! {}),
            false => state_line(Tone::Good, "Enabled", html! {}),
        };
        let action = match disabled {
            true => html! {
              <button type="button" class="btn btn-sm btn-primary" id="enable-user" disabled={busy}
                title="Remove from lldap_disabled group (enable user)"
                onclick={link.callback(|_| Msg::RemoveFromLldapDisabled)}>{"Enable"}</button>
            },
            false => html! {
              <button type="button" class="btn btn-sm btn-outline-secondary" id="disable-user" disabled={busy}
                title="Add to lldap_disabled group (disable user)"
                onclick={link.callback(|_| Msg::AskDisable)}>{"Disable"}</button>
            },
        };
        html! {
          <>
            {strip_cell("Account", state, action)}
            <ModalDialog
              id="disableUserModal"
              node_ref={self.disable_modal.node_ref()}
              title={format!("Disable {}?", u.id)}
              on_close={link.callback(|_| Msg::DismissDisable)}
              confirm_label="Disable"
              confirm_disabled={busy}
              on_confirm={link.callback(|_| Msg::AddToLldapDisabled)}>
              <span>{format!("{} cannot sign in until the account is enabled again. Nothing is deleted.", u.id)}</span>
            </ModalDialog>
          </>
        }
    }

    fn view_two_factor(&self, ctx: &Context<Self>, u: &User) -> Html {
        let link = ctx.link();
        let props = ctx.props();
        let mode = u.mfa_mode.as_deref();
        let Some(enrolled) = u.mfa_enrolled.filter(|_| props.mfa_enabled) else {
            return html! {};
        };
        // Under "always" an account may not be left without a factor.
        let own_reset_blocked = blocks_own_reset(props.is_self, mode);
        let factor = enrolled && offers_code_at_kinit(props.is_self, mode);
        let kinit = self.view_code_at_kinit(ctx, u, factor);
        let state = match enrolled {
            true => state_line(Tone::Good, "On", kinit),
            false => state_line(Tone::Off, "Not set up", html! {}),
        };
        let enroll = if props.is_self && offers_enrolment(mode) {
            html! {
              <Link
                to={AppRoute::RegisterMfa{user_id: u.id.clone()}}
                classes="btn btn-sm btn-outline-secondary">
                { if enrolled { "Reconfigure" } else { "Set up" }}
              </Link>
            }
        } else {
            html! {}
        };
        let reset = if own_reset_blocked {
            html! {}
        } else if props.is_admin {
            html! {
              <ResetMfa
                username={u.id.clone()}
                disabled={!enrolled}
                on_mfa_reset={link.callback(|_| Msg::OnMfaReset)}
                on_error={link.callback(Msg::OnError)} />
            }
        } else if enrolled {
            html! {
              <Link
                to={AppRoute::ResetOwnMfa{user_id: u.id.clone()}}
                classes="btn btn-sm btn-outline-danger">
                {"Reset"}
              </Link>
            }
        } else {
            html! {}
        };
        strip_cell("Two-factor", state, html! { <>{enroll}{reset}</> })
    }

    fn view_code_at_kinit(&self, ctx: &Context<Self>, u: &User, enrolled: bool) -> Html {
        match code_at_kinit(ctx.props().is_self, enrolled, u.code_at_kinit) {
            CodeAtKinit::Hidden => html! {},
            CodeAtKinit::Shown(on) => {
                html! { {if on { "Code at kinit: on" } else { "Code at kinit: off" }} }
            }
            CodeAtKinit::Switch(on) => {
                let toggle = ctx.link().callback(move |_| Msg::ToggleCodeAtKinit(!on));
                html! {
                  <div class="form-check form-switch mb-0 mt-1">
                    <input
                      class="form-check-input"
                      type="checkbox"
                      role="switch"
                      id="codeAtKinit"
                      checked={on}
                      disabled={self.common.is_task_running()}
                      onchange={toggle} />
                    <label class="form-check-label" for="codeAtKinit">{"Code at kinit"}</label>
                    <InfoTip text={CODE_AT_KINIT} />
                  </div>
                }
            }
        }
    }

    fn view_messages(&self, error: &Option<Error>) -> Html {
        if let Some(e) = error {
            html! { <div class="alert alert-danger mt-3"><span>{"Error: "}{e.to_string()}</span></div> }
        } else {
            html! {}
        }
    }

    /// Hides what belongs to another tab, and keeps it mounted.
    fn only_on(&self, tab: Tab) -> Option<&'static str> {
        (self.tab != tab).then_some("d-none")
    }

    /// The tabs, and beside them the controls of the tab on show.
    fn view_toolbar(&self, ctx: &Context<Self>, u: &User) -> Html {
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
            {tab(Tab::Details, "User details")}
            {tab(Tab::Groups, "Group memberships")}
          </>
        });
        let controls = self.memberships.controls(
            &holder(ctx, u),
            self.tab == Tab::Groups,
            &link.callback(Msg::List),
            &link.callback(Msg::MembershipsChanged),
        );
        toolbar(tabs, controls)
    }
}

/// The user's groups, of which the page is told the names.
fn names(u: &User) -> Vec<Cells> {
    let groups = u.groups.iter().map(|g| Cells {
        id: g.id,
        name: g.display_name.clone(),
        ..Cells::default()
    });
    groups.collect()
}

fn holder(ctx: &Context<UserDetails>, u: &User) -> Holder<Cells> {
    Holder {
        id: u.id.clone(),
        name: u.id.clone(),
        held: names(u),
        domain: ctx.props().domain.clone(),
        is_admin: ctx.props().is_admin,
        columns: Columns::All,
    }
}

/// The first value the user holds for `name`, if any.
fn attribute<'a>(u: &'a User, name: &str) -> Option<&'a str> {
    let held = u.attributes.iter().find(|a| a.schema.name == name)?;
    held.value.first().map(String::as_str)
}

fn view_password(u: &User) -> Html {
    let changed = attribute(u, "passwordmodifieddate").and_then(|at| at.get(..10));
    let state = match changed {
        Some(day) => html! { <div>{"Changed "}{day}</div> },
        None => html! {},
    };
    let action = html! {
      <Link
        to={AppRoute::ChangePassword{user_id: u.id.clone()}}
        classes="btn btn-sm btn-outline-secondary">
        {"Change"}
      </Link>
    };
    strip_cell("Password", state, action)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_the_result_line_lasts_until_the_next_action() {
        let rows = [
            (
                "its own result",
                Msg::OnSignInAction("Unlocked bob".to_owned()),
                true,
            ),
            ("a sign-in action starts", Msg::OnSignInActionStarted, false),
            ("the disable toggle", Msg::AddToLldapDisabled, false),
            ("a refresh", Msg::Refresh, false),
            ("a two-factor reset", Msg::OnMfaReset, false),
            (
                "the code at kinit switched",
                Msg::ToggleCodeAtKinit(true),
                false,
            ),
            ("an error", Msg::OnError(anyhow!("refused")), false),
        ];
        for (label, msg, kept) in rows {
            assert_eq!(keeps_sign_in_result(&msg), kept, "{label}");
        }
    }

    #[test]
    fn test_the_built_in_groups_are_found_in_any_case() {
        let rows = [
            ("lldap_disabled", "lldap_disabled", true),
            ("LLDAP_Disabled", "lldap_disabled", true),
            ("LLDAP_ADMIN", "lldap_admin", true),
            ("lldap_admins", "lldap_admin", false),
            ("lldap_mfa_disabled", "lldap_disabled", false),
        ];
        for (name, group, found) in rows {
            assert_eq!(is_group(name, group), found, "{name} {group}");
        }
    }

    #[test]
    fn test_the_code_at_kinit_is_the_users_switch_and_a_value_an_admin_reads() {
        use CodeAtKinit::{Hidden, Shown, Switch};
        let rows = [
            ("the user, off", true, true, Some(false), Switch(false)),
            ("the user, on", true, true, Some(true), Switch(true)),
            ("an admin", false, true, Some(true), Shown(true)),
            ("no factor", true, false, Some(false), Hidden),
            ("not given to this reader", false, true, None, Hidden),
        ];
        for (label, is_self, enrolled, value, expected) in rows {
            assert_eq!(code_at_kinit(is_self, enrolled, value), expected, "{label}");
        }
    }

    #[test]
    fn test_the_buttons_follow_the_users_resolved_mode() {
        for (is_self, mode, blocked, offered) in [
            (true, Some("always"), true, true),
            (true, Some("enabled"), false, true),
            (true, Some("off"), true, false),
            (true, None, true, false),
            (false, Some("always"), false, true),
            (false, None, false, false),
        ] {
            assert_eq!(
                (blocks_own_reset(is_self, mode), offers_enrolment(mode)),
                (blocked, offered),
                "{is_self} {mode:?}"
            );
        }
        assert!(!offers_code_at_kinit(true, Some("off")));
        assert!(offers_code_at_kinit(true, Some("enabled")));
        assert!(offers_code_at_kinit(false, None));
    }
}
