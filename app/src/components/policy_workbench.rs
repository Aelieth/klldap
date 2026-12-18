//! The Policies page: the Policy Tree (the directory, with the policy on each OU and the rules
//! each OU resolves to) and the Policy Editor (the policies themselves). Every emit here
//! originates from a DOM event on a plain control — never send_message from
//! view/changed/rendered (the house Select re-emits on every render, which once locked the
//! whole browser).
use crate::{
    components::{
        create_ou::CreateOu,
        delete_ou::DeleteOu,
        info_tip::InfoTip,
        modal_dialog::ModalDialog,
        ou_dropdown::ou_buttons,
        ou_tree::{OuTree, filter_of},
        toolbar::{page_title, tab_button, tab_row, toolbar},
    },
    infra::{
        common_component::{CommonComponent, CommonComponentParts},
        form_utils::{input_checked, input_value, select_value},
        ou_policy::{
            DEFAULT_LOGIN_HOURS, DraftEntry, DurationUnit, LOGIN_DAYS, LoginWindow, ROOT_OU_WIRE,
            RuleGroup, after_save, catalog_text, format_item_value, format_login_windows,
            governing_policy, is_duration, kept_error, login_time_options, note_refusal,
            option_label, ou_display_name, parse_login_windows, policy_color, rule_group,
            seen_as_note, validate_draft_items, value_suffix, zone_note,
        },
        queries::{ListOusQuery, list_ous_query},
        schema::{PolicyScope, PolicyValueKind},
    },
};
use anyhow::{Error, Result, anyhow};
use graphql_client::GraphQLQuery;
use std::collections::{HashMap, HashSet};
use web_sys::Element;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_policy_list.graphql",
    response_derives = "Debug, Clone, PartialEq, Eq",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct GetPolicyList;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_policy_item_catalog.graphql",
    response_derives = "Debug, Clone, PartialEq, Eq",
    custom_scalars_module = "crate::infra::graphql",
    extern_enums("PolicyScope", "PolicyValueKind")
)]
pub struct GetPolicyItemCatalog;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_ou_policy_states.graphql",
    response_derives = "Debug, Clone, PartialEq, Eq",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct GetOuPolicyStates;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_effective_policy_items.graphql",
    response_derives = "Debug, Clone, PartialEq, Eq",
    custom_scalars_module = "crate::infra::graphql",
    extern_enums("PolicyScope")
)]
pub struct GetEffectivePolicyItems;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/create_policy.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct CreatePolicy;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/update_policy.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct UpdatePolicy;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/delete_policy.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct DeletePolicyQuery;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/set_ou_policy.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct SetOuPolicyQuery;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/clear_ou_policy.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct ClearOuPolicyQuery;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/set_ou_policy_inheritance.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct SetOuPolicyInheritanceQuery;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_client_address.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct GetClientAddress;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/check_policy_change.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct CheckPolicyChange;

pub type Policy = get_policy_list::GetPolicyListPolicies;
type PolicyItem = get_policy_list::GetPolicyListPoliciesItems;
type CatalogRow = get_policy_item_catalog::GetPolicyItemCatalogPolicyItemCatalog;
type EffectiveItem = get_effective_policy_items::GetEffectivePolicyItemsEffectivePolicyItems;

const DEFAULT_CHIP_COLOR: &str = "#adb5bd";
const NOT_SET_CLASS: &str = "alert alert-danger mt-3";

/// The two views of the page: the directory with the policy on each OU, and the policies themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Tree,
    Editor,
}

/// The dialog in front of the page, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialog {
    None,
    /// Picks the policy of the selected OU.
    Pick,
    /// Asks before taking the selected OU's policy off it.
    Detach,
    /// Asks before deleting the policy with this id.
    Delete(i64),
}

struct PolicyDraft {
    id: Option<i64>,
    name: String,
    description: String,
    enabled: HashMap<String, bool>,
    values: HashMap<String, String>,
    /// The unit each length of time is typed in.
    units: HashMap<String, DurationUnit>,
    /// The OU a new policy goes on once it is made. Kept here, so that it does not follow the
    /// tree's selection while the editor is open.
    attach_to: Option<String>,
    /// Whether a save or a cancel returns to the Policy Tree, where the editor was opened from.
    back: bool,
    /// The draft as it was opened, to tell whether it has changed.
    opened_as: String,
    error: Option<String>,
}

impl PolicyDraft {
    fn signature(&self) -> String {
        let mut rules: Vec<_> = self
            .enabled
            .iter()
            .map(|(key, on)| (key, on, self.values.get(key), self.units.get(key)))
            .collect();
        rules.sort();
        format!("{:?}", (&self.name, &self.description, rules))
    }

    fn changed(&self) -> bool {
        self.signature() != self.opened_as
    }
}

#[derive(Clone)]
struct PendingUpdate {
    id: i64,
    name: String,
    description: String,
    items: Vec<(String, String)>,
}

enum PendingAction {
    Create(String, String, Vec<(String, String)>, Option<String>),
    Update(PendingUpdate),
    SetOu(String, i64, String),
    ClearOu(String),
    SetInheritance(String, bool),
    DeletePolicy(i64),
}

impl PendingAction {
    fn change_input(&self) -> Option<check_policy_change::PolicyChangeInput> {
        use check_policy_change::{
            PolicyChangeInput as In, PolicyChangeKind as K, PolicyItemInput,
        };
        let (kind, policy_id, ou, blocked, items) = match self {
            Self::Create(_, _, v, Some(ou)) => {
                (K::SET_OU_POLICY, None, Some(&ou[..]), None, Some(&v[..]))
            }
            Self::Create(_, _, _, None) => return None,
            Self::Update(u) => (K::UPDATE_POLICY, Some(u.id), None, None, Some(&u.items[..])),
            Self::SetOu(ou, id, _) => (K::SET_OU_POLICY, Some(*id), Some(&ou[..]), None, None),
            Self::ClearOu(ou) => (K::CLEAR_OU_POLICY, None, Some(&ou[..]), None, None),
            Self::SetInheritance(ou, b) => (
                K::SET_OU_POLICY_INHERITANCE,
                None,
                Some(&ou[..]),
                Some(*b),
                None,
            ),
            Self::DeletePolicy(id) => (K::DELETE_POLICY, Some(*id), None, None, None),
        };
        Some(In {
            kind,
            policy_id,
            ou: ou.map(str::to_owned),
            blocked,
            items: items.map(|v| {
                v.iter()
                    .map(|(k, v)| PolicyItemInput {
                        key: k.clone(),
                        value: v.clone(),
                    })
                    .collect()
            }),
        })
    }
}

struct LockoutWarning {
    action: PendingAction,
    impact: check_policy_change::CheckPolicyChangeCheckPolicyChange,
    acknowledged: bool,
}

#[derive(Properties, PartialEq)]
pub struct Props {
    pub domain: Option<String>,
    #[prop_or_default]
    pub login_hours_timezone: Option<String>,
}

/// A line for each catalog item the server sets for every user: `(item, value)` pairs.
pub fn server_wide_lines<'a>(set: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<String> {
    let named = |item: &str, value: &str| match item {
        "enable-mfa" => Some(("enable_mfa", value.to_owned())),
        "mfa-proof-window-seconds" => Some(("mfa_proof_window", format!("{value} seconds"))),
        "mfa-proof-address" => Some(("mfa_proof_same_address", value.to_owned())),
        _ => None,
    };
    let line = |(item, value): (&str, &str)| {
        let (key, value) = named(item, value)?;
        Some(format!(
            "The server sets {key} = {value} for every user: it overrides the OUs' {item}."
        ))
    };
    set.into_iter().filter_map(line).collect()
}

/// "1 rule", "3 rules": a count with its noun.
pub fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The line at the right of the title: how many policies there are, and how many no OU uses.
pub fn summary_words(policies: usize, unused: usize) -> String {
    let all = counted(policies, "policy", "policies");
    match unused {
        0 => all,
        n => format!("{all} · {n} unused"),
    }
}

/// What the delete dialog says about the OUs a policy is on, by their names.
pub fn delete_words(used_on: &[String]) -> String {
    match used_on {
        [] => "It is not used on any OU.".to_owned(),
        [one] => format!("Used on {one}. It falls back to inherited rules."),
        many => format!(
            "Used on {}. They fall back to inherited rules.",
            many.join(", ")
        ),
    }
}

pub struct PolicyWorkbench {
    common: CommonComponentParts<Self>,
    ous: Option<Vec<String>>,
    policies: Option<Vec<Policy>>,
    catalog: Option<Vec<CatalogRow>>,
    states_loaded: bool,
    direct: HashMap<String, (i64, String)>,
    blocked: HashSet<String>,
    effective: HashMap<String, Vec<EffectiveItem>>,
    selected: String,
    tab: Tab,
    dialog: Dialog,
    /// The policy the Policy Editor shows; the first one when none was picked.
    viewed: Option<i64>,
    hide_defaults: bool,
    draft: Option<PolicyDraft>,
    pending_update: Option<PendingUpdate>,
    pending_action: Option<PendingAction>,
    lockout: Option<LockoutWarning>,
    created_warnings: Vec<String>,
    saved: Vec<(&'static str, String)>,
    client_address: Option<Option<String>>,
    /// Each opens its dialog when its number changes.
    create_ou: u32,
    delete_ou: u32,
    page: NodeRef,
    rules_pane: NodeRef,
    /// The height of the rules pane with the realm selected and its defaults shown: the box at
    /// the left keeps it on both tabs, whatever is selected.
    box_height: i32,
}

pub enum Msg {
    OusResponse(Result<list_ous_query::ResponseData>),
    ClientAddressResponse(Result<get_client_address::ResponseData>),
    PoliciesResponse(Result<get_policy_list::ResponseData>),
    CatalogResponse(Result<get_policy_item_catalog::ResponseData>),
    StatesResponse(Result<get_ou_policy_states::ResponseData>),
    EffectiveResponse(String, Result<get_effective_policy_items::ResponseData>),
    SetTab(Tab),
    SelectOu(String),
    /// Shows an OU on the Policy Tree, from wherever it was named.
    JumpToOu(String),
    ViewPolicy(i64),
    ToggleDefaults,
    OpenDialog(Dialog),
    CloseDialog,
    StartEditor {
        policy_id: Option<i64>,
        attach_to: Option<String>,
        back: bool,
    },
    CancelEdit,
    DraftNameChanged(String),
    DraftDescriptionChanged(String),
    DraftRuleToggled(String),
    DraftValueChanged(String, String),
    DraftUnitChanged(String, String),
    SubmitDraft,
    CreateResponse(Result<create_policy::ResponseData>),
    UpdateResponse(i64, Result<update_policy::ResponseData>),
    UsePolicy(i64),
    SetResponse(
        String,
        i64,
        String,
        /// The policy was created just before: a refused set leaves it on no OU.
        bool,
        Result<set_ou_policy_query::ResponseData>,
    ),
    ConfirmDetach,
    ClearResponse(String, Result<clear_ou_policy_query::ResponseData>),
    ToggleBlock(bool),
    BlockResponse(
        String,
        bool,
        Result<set_ou_policy_inheritance_query::ResponseData>,
    ),
    ConfirmDeletePolicy(i64),
    DeleteResponse(i64, Result<delete_policy_query::ResponseData>),
    ImpactChecked(Result<check_policy_change::ResponseData>),
    ToggleLockoutAck(bool),
    ConfirmLockout,
    AskCreateOu,
    AskDeleteOu,
    OuCreated(String),
    OuDeleted(String),
    OuError(String),
}

impl Msg {
    /// Whether the lines of the last save stay up through this message. They go when the admin
    /// moves on or starts another change; an answer from the server and a change inside the
    /// editor or a dialog leave them.
    fn keeps_saved_lines(&self) -> bool {
        !matches!(
            self,
            Msg::SetTab(..)
                | Msg::SelectOu(..)
                | Msg::JumpToOu(..)
                | Msg::ViewPolicy(..)
                | Msg::StartEditor { .. }
                | Msg::CancelEdit
                | Msg::SubmitDraft
                | Msg::UsePolicy(..)
                | Msg::ConfirmDetach
                | Msg::ToggleBlock(..)
                | Msg::ConfirmDeletePolicy(..)
                | Msg::ConfirmLockout
                | Msg::OuCreated(..)
                | Msg::OuDeleted(..)
        )
    }
}

impl CommonComponent<PolicyWorkbench> for PolicyWorkbench {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::OusResponse(response) => {
                self.ous = Some(response?.list_ous);
                // Asked only after an admin-only read: its answer would clear a refusal.
                self.common.call_graphql::<GetClientAddress, _>(
                    ctx,
                    get_client_address::Variables {},
                    Msg::ClientAddressResponse,
                    "Error trying to fetch the address the server sees",
                );
                Ok(true)
            }
            Msg::ClientAddressResponse(response) => {
                self.client_address = Some(response?.client_address);
                Ok(true)
            }
            Msg::PoliciesResponse(response) => {
                self.policies = Some(response?.policies);
                Ok(true)
            }
            Msg::CatalogResponse(response) => {
                self.catalog = Some(response?.policy_item_catalog);
                Ok(true)
            }
            Msg::StatesResponse(response) => {
                self.direct.clear();
                self.blocked.clear();
                for state in response?.ou_policy_states {
                    if let (Some(id), Some(name)) = (state.policy_id, state.policy_name) {
                        self.direct.insert(state.ou.clone(), (id, name));
                    }
                    if state.block_inheritance {
                        self.blocked.insert(state.ou);
                    }
                }
                self.states_loaded = true;
                Ok(true)
            }
            Msg::EffectiveResponse(ou, response) => {
                let error = match response {
                    Ok(data) => {
                        self.effective.insert(ou, data.effective_policy_items);
                        return Ok(true);
                    }
                    Err(error) => error,
                };
                if note_refusal(&mut self.saved, &error.to_string()) {
                    return Ok(true);
                }
                Err(error)
            }
            Msg::SetTab(tab) => {
                self.tab = tab;
                Ok(true)
            }
            Msg::SelectOu(ou) => {
                self.select_ou(ctx, ou);
                Ok(true)
            }
            Msg::JumpToOu(ou) => {
                self.tab = Tab::Tree;
                self.dialog = Dialog::None;
                self.select_ou(ctx, ou);
                Ok(true)
            }
            Msg::ViewPolicy(id) => {
                self.viewed = Some(id);
                Ok(true)
            }
            Msg::ToggleDefaults => {
                self.hide_defaults = !self.hide_defaults;
                Ok(true)
            }
            Msg::OpenDialog(dialog) => {
                self.dialog = dialog;
                Ok(true)
            }
            Msg::CloseDialog => {
                self.dialog = Dialog::None;
                self.lockout = None;
                Ok(true)
            }
            Msg::StartEditor {
                policy_id,
                attach_to,
                back,
            } => {
                self.start_editor(policy_id, attach_to, back);
                Ok(true)
            }
            Msg::CancelEdit => {
                if self.draft.take().is_some_and(|draft| draft.back) {
                    self.tab = Tab::Tree;
                }
                Ok(true)
            }
            Msg::DraftNameChanged(name) => {
                if let Some(draft) = &mut self.draft {
                    draft.name = name;
                    draft.error = None;
                }
                Ok(true)
            }
            Msg::DraftDescriptionChanged(description) => {
                if let Some(draft) = &mut self.draft {
                    draft.description = description;
                }
                Ok(true)
            }
            Msg::DraftRuleToggled(key) => {
                if let Some(draft) = &mut self.draft {
                    let enabled = draft.enabled.entry(key.clone()).or_insert(false);
                    *enabled = !*enabled;
                    if *enabled
                        && key == "login-hours"
                        && draft.values.get(&key).is_none_or(|v| v.trim().is_empty())
                    {
                        draft.values.insert(key, DEFAULT_LOGIN_HOURS.to_owned());
                    }
                    draft.error = None;
                }
                Ok(true)
            }
            Msg::DraftValueChanged(key, value) => {
                if let Some(draft) = &mut self.draft {
                    draft.values.insert(key, value);
                    draft.error = None;
                }
                Ok(true)
            }
            Msg::DraftUnitChanged(key, token) => {
                if let Some(draft) = &mut self.draft {
                    draft.units.insert(key, DurationUnit::from_token(&token));
                    draft.error = None;
                }
                Ok(true)
            }
            Msg::SubmitDraft => self.submit_draft(ctx),
            Msg::CreateResponse(response) => {
                let created = response?.create_policy;
                let (id, warnings) = (created.id, created.warnings);
                let name = created.name.clone();
                // The OU comes from the draft: the tree's selection may have moved since.
                let draft = self.draft.take();
                let attach_to = draft.as_ref().and_then(|d| d.attach_to.clone());
                if let Some(policies) = &mut self.policies {
                    policies.push(Policy {
                        id,
                        name: created.name,
                        description: created.description,
                        items: created
                            .items
                            .into_iter()
                            .map(|i| PolicyItem {
                                key: i.key,
                                value: i.value,
                            })
                            .collect(),
                        linked_ous: created.linked_ous,
                    });
                }
                self.viewed = Some(id);
                if draft.is_some_and(|d| d.back) {
                    self.tab = Tab::Tree;
                }
                if let Some(ou) = attach_to {
                    self.created_warnings = warnings;
                    let callback_ou = ou.clone();
                    self.common.call_graphql::<SetOuPolicyQuery, _>(
                        ctx,
                        set_ou_policy_query::Variables { ou, policy_id: id },
                        move |response| {
                            Msg::SetResponse(callback_ou.clone(), id, name.clone(), true, response)
                        },
                        "Error trying to set OU policy",
                    );
                } else {
                    self.finish_mutation(ctx, format!("Policy {name} created"), warnings);
                }
                Ok(true)
            }
            Msg::UpdateResponse(id, response) => {
                let pending = self.pending_update.take();
                // A refused save leaves the editor open with what was typed.
                let warnings = response?.update_policy.warnings;
                if let (Some(pending), Some(policies)) =
                    (pending.filter(|p| p.id == id), self.policies.as_mut())
                {
                    if let Some(policy) = policies.iter_mut().find(|p| p.id == id) {
                        policy.name = pending.name.clone();
                        policy.description = pending.description;
                        policy.items = pending
                            .items
                            .into_iter()
                            .map(|(key, value)| PolicyItem { key, value })
                            .collect();
                    }
                    for (_, name) in self.direct.values_mut().filter(|(pid, _)| *pid == id) {
                        *name = pending.name.clone();
                    }
                }
                if self.draft.take().is_some_and(|draft| draft.back) {
                    self.tab = Tab::Tree;
                }
                self.viewed = Some(id);
                self.finish_mutation(ctx, "Policy saved".to_owned(), warnings);
                Ok(true)
            }
            Msg::UsePolicy(id) => {
                let Some(name) = self.policy_name(id) else {
                    return Ok(false);
                };
                self.dialog = Dialog::None;
                let ou = self.selected.clone();
                self.check_and_run(ctx, PendingAction::SetOu(ou, id, name));
                Ok(true)
            }
            Msg::SetResponse(ou, id, name, created, response) => {
                let mut warnings = std::mem::take(&mut self.created_warnings);
                let display = ou_display_name(&ou, ctx.props().domain.as_deref());
                if response.is_err() {
                    // The policy may exist without the link (create→attach chain):
                    // resync instead of guessing.
                    self.refetch_states_and_policies(ctx);
                    if created {
                        // A line, not the error: the resync's answers would clear an error.
                        let text = format!(
                            "Policy {name} was created but not set on {display}. \
                             Set it again from the Policy Tree."
                        );
                        self.saved = vec![(NOT_SET_CLASS, text)];
                        return Ok(true);
                    }
                }
                warnings.extend(response?.set_ou_policy.warnings);
                self.direct.insert(ou.clone(), (id, name.clone()));
                self.finish_mutation(ctx, format!("Policy {name} set on {display}"), warnings);
                Ok(true)
            }
            Msg::ConfirmDetach => {
                self.dialog = Dialog::None;
                let ou = self.selected.clone();
                self.check_and_run(ctx, PendingAction::ClearOu(ou));
                Ok(true)
            }
            Msg::ClearResponse(ou, response) => {
                let warnings = response?.clear_ou_policy.warnings;
                let name = self
                    .direct
                    .remove(&ou)
                    .map(|(_, name)| name)
                    .unwrap_or_default();
                let display = ou_display_name(&ou, ctx.props().domain.as_deref());
                self.finish_mutation(
                    ctx,
                    format!("Policy {name} removed from {display}"),
                    warnings,
                );
                Ok(true)
            }
            Msg::ToggleBlock(blocked) => {
                let ou = self.selected.clone();
                self.check_and_run(ctx, PendingAction::SetInheritance(ou, blocked));
                Ok(true)
            }
            Msg::BlockResponse(ou, blocked, response) => {
                let warnings = response?.set_ou_policy_inheritance.warnings;
                let display = ou_display_name(&ou, ctx.props().domain.as_deref());
                let message = if blocked {
                    self.blocked.insert(ou);
                    format!("Rules from above now blocked for {display}")
                } else {
                    self.blocked.remove(&ou);
                    format!("Rules from above now inherited for {display}")
                };
                self.finish_mutation(ctx, message, warnings);
                Ok(true)
            }
            Msg::ConfirmDeletePolicy(id) => {
                self.dialog = Dialog::None;
                self.check_and_run(ctx, PendingAction::DeletePolicy(id));
                Ok(true)
            }
            Msg::ImpactChecked(response) => {
                let Some(action) = self.pending_action.take() else {
                    return Ok(false);
                };
                let impact = response.map(|d| d.check_policy_change).unwrap_or_else(|_| {
                    check_policy_change::CheckPolicyChangeCheckPolicyChange {
                        caller_blocked: vec![
                            "Impact check could not run; proceed with care".to_owned(),
                        ],
                        last_admin_blocked: false,
                        recovery_command: None,
                    }
                });
                if impact.caller_blocked.is_empty() && !impact.last_admin_blocked {
                    self.execute_action(ctx, action);
                } else {
                    self.lockout = Some(LockoutWarning {
                        action,
                        impact,
                        acknowledged: false,
                    });
                }
                Ok(true)
            }
            Msg::ToggleLockoutAck(on) => {
                if let Some(warning) = &mut self.lockout {
                    warning.acknowledged = on;
                }
                Ok(true)
            }
            Msg::ConfirmLockout => {
                if self.lockout.as_ref().is_some_and(|w| w.acknowledged)
                    && let Some(warning) = self.lockout.take()
                {
                    self.execute_action(ctx, warning.action);
                }
                Ok(true)
            }
            Msg::DeleteResponse(id, response) => {
                let warnings = response?.delete_policy.warnings;
                let name = self.policy_name(id).unwrap_or_default();
                if let Some(policies) = &mut self.policies {
                    policies.retain(|p| p.id != id);
                }
                self.direct.retain(|_, (pid, _)| *pid != id);
                if self.viewed == Some(id) {
                    self.viewed = None;
                }
                if self.draft.as_ref().is_some_and(|d| d.id == Some(id)) {
                    self.draft = None;
                }
                self.finish_mutation(ctx, format!("Policy {name} deleted"), warnings);
                Ok(true)
            }
            Msg::AskCreateOu => {
                self.create_ou += 1;
                Ok(true)
            }
            Msg::AskDeleteOu => {
                self.delete_ou += 1;
                Ok(true)
            }
            Msg::OuCreated(ou) => {
                let ous = self.ous.get_or_insert_with(Vec::new);
                if !ou.trim().is_empty() && !ous.contains(&ou) {
                    ous.push(ou);
                }
                Ok(true)
            }
            Msg::OuDeleted(ou) => {
                if let Some(ous) = &mut self.ous {
                    ous.retain(|o| o != &ou);
                    if !self.selected.is_empty() && !ous.contains(&self.selected) {
                        self.selected = ROOT_OU_WIRE.to_owned();
                    }
                }
                // What the OU held went with it: its policy link, its block, and whatever its
                // members now resolve to.
                self.refetch_states_and_policies(ctx);
                self.effective.clear();
                self.fetch_effective(ctx, self.selected.clone());
                Ok(true)
            }
            Msg::OuError(error) => Err(anyhow!(error)),
        }
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for PolicyWorkbench {
    type Message = Msg;
    type Properties = Props;

    fn create(ctx: &Context<Self>) -> Self {
        let mut page = Self {
            common: CommonComponentParts::<Self>::create(),
            ous: None,
            policies: None,
            catalog: None,
            states_loaded: false,
            direct: HashMap::new(),
            blocked: HashSet::new(),
            effective: HashMap::new(),
            selected: ROOT_OU_WIRE.to_owned(),
            tab: Tab::Tree,
            dialog: Dialog::None,
            viewed: None,
            hide_defaults: false,
            draft: None,
            pending_update: None,
            pending_action: None,
            lockout: None,
            created_warnings: Vec::new(),
            saved: Vec::new(),
            client_address: None,
            create_ou: 0,
            delete_ou: 0,
            page: NodeRef::default(),
            rules_pane: NodeRef::default(),
            box_height: 0,
        };
        page.common.call_graphql::<ListOusQuery, _>(
            ctx,
            list_ous_query::Variables {},
            Msg::OusResponse,
            "Error trying to fetch OUs",
        );
        page.common.call_graphql::<GetPolicyList, _>(
            ctx,
            get_policy_list::Variables {},
            Msg::PoliciesResponse,
            "Error trying to fetch policies",
        );
        page.common.call_graphql::<GetPolicyItemCatalog, _>(
            ctx,
            get_policy_item_catalog::Variables {},
            Msg::CatalogResponse,
            "Error trying to fetch the policy catalog",
        );
        page.common.call_graphql::<GetOuPolicyStates, _>(
            ctx,
            get_ou_policy_states::Variables {},
            Msg::StatesResponse,
            "Error trying to fetch OU policy states",
        );
        page.fetch_effective(ctx, ROOT_OU_WIRE.to_owned());
        page
    }

    /// Hands the rules pane's height to the box at its left, as a style of the page: no message
    /// is sent from here, and the page's own markup never sets that style.
    fn rendered(&mut self, _: &Context<Self>, _: bool) {
        let measurable = self.tab == Tab::Tree
            && self.selected == ROOT_OU_WIRE
            && !self.hide_defaults
            && self.effective.contains_key(ROOT_OU_WIRE);
        if measurable {
            let height = self
                .rules_pane
                .cast::<Element>()
                .map(|pane| pane.client_height());
            if let Some(height) = height.filter(|h| *h >= 200) {
                self.box_height = height;
            }
        }
        if let (true, Some(page)) = (self.box_height > 0, self.page.cast::<Element>()) {
            // The box stands a hair under the tabs: that much shorter, its foot meets the pane's.
            let style = format!("--pt-box-height: {}px", self.box_height - 2);
            if page.get_attribute("style").as_deref() != Some(style.as_str()) {
                let _ = page.set_attribute("style", &style);
            }
        }
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        if !msg.keeps_saved_lines() {
            self.saved.clear();
        }
        // The address is asked late, and its answer must not clear an error already on show.
        let late = matches!(msg, Msg::ClientAddressResponse(..));
        let shown = if late { self.common.error.take() } else { None };
        let render = CommonComponentParts::<Self>::update(self, ctx, msg);
        if late {
            self.common.error = kept_error(shown, self.common.error.take());
        }
        render
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let loaded = self.ous.is_some()
            && self.policies.is_some()
            && self.catalog.is_some()
            && self.states_loaded;
        let summary = match loaded {
            true => {
                let policies = self.policies.as_deref().unwrap_or_default();
                let unused = policies.iter().filter(|p| self.linked_count(p.id) == 0);
                html! { <span class="text-muted">{summary_words(policies.len(), unused.count())}</span> }
            }
            false => html! {},
        };
        let error = match &self.common.error {
            Some(e) => {
                html! { <div class="alert alert-danger mt-3" role="alert">{"Error: "}{e.to_string()}</div> }
            }
            None => html! {},
        };
        if !loaded {
            return html! {
              <div>
                {page_title("Policies", summary)}
                {error}
                { if self.common.error.is_none() { html! { {"Loading..."} } } else { html! {} } }
              </div>
            };
        }
        let tab = |tab: Tab, label: &str| {
            tab_button(
                label,
                self.tab == tab,
                link.callback(move |_| Msg::SetTab(tab)),
            )
        };
        html! {
          <div ref={self.page.clone()}>
            {page_title("Policies", summary)}
            // In a box of their own: lines that come and go must not shift what follows them,
            // or the tab's pane and the OU dialogs would be made anew and lose what they hold.
            <div>
              { for self.saved.iter().map(|(class, text)| html! {
                <div class={*class} role="status">{text}</div>
              }) }
            </div>
            {toolbar(tab_row(html! {
              <>
                {tab(Tab::Tree, "Policy Tree")}
                {tab(Tab::Editor, "Policy Editor")}
              </>
            }), html! {})}
            { match self.tab {
                Tab::Tree => self.view_tree_tab(ctx),
                Tab::Editor => self.view_editor_tab(ctx),
            } }
            {error}
            { match self.dialog {
                Dialog::None => html! {},
                Dialog::Pick => self.view_pick_dialog(ctx),
                Dialog::Detach => self.view_detach_dialog(ctx),
                Dialog::Delete(id) => self.view_delete_dialog(ctx, id),
            } }
            { self.view_lockout_dialog(ctx) }
            // Last on the page, and there whichever tab shows: a dialog outlives the button
            // that opened it.
            <CreateOu
              ous={self.ous.clone().unwrap_or_default()}
              domain={ctx.props().domain.clone()}
              default_primary="people"
              open={self.create_ou}
              on_ou_created={link.callback(Msg::OuCreated)}
              on_error={link.callback(|e: Error| Msg::OuError(e.to_string()))} />
            <DeleteOu
              ou={filter_of(&self.selected)}
              ous={self.ous.clone().unwrap_or_default()}
              domain={ctx.props().domain.clone()}
              open={self.delete_ou}
              trailing={self.chips()}
              blocked={self.blocked.clone()}
              on_ou_deleted={link.callback(Msg::OuDeleted)}
              on_error={link.callback(|e: Error| Msg::OuError(e.to_string()))} />
          </div>
        }
    }
}

/// One rule as the Policy Editor's cards list it.
struct Rule<'a> {
    key: String,
    label: String,
    /// What the rule does, with its key: the text of its tooltip.
    tip: String,
    spec: Option<&'a CatalogRow>,
}

impl PolicyWorkbench {
    fn fetch_effective(&mut self, ctx: &Context<Self>, ou: String) {
        let callback_ou = ou.clone();
        self.common.call_graphql::<GetEffectivePolicyItems, _>(
            ctx,
            get_effective_policy_items::Variables { ou },
            move |response| Msg::EffectiveResponse(callback_ou.clone(), response),
            "Error trying to fetch effective policy items",
        );
    }

    fn refetch_states_and_policies(&mut self, ctx: &Context<Self>) {
        self.common.call_graphql::<GetOuPolicyStates, _>(
            ctx,
            get_ou_policy_states::Variables {},
            Msg::StatesResponse,
            "Error trying to fetch OU policy states",
        );
        self.common.call_graphql::<GetPolicyList, _>(
            ctx,
            get_policy_list::Variables {},
            Msg::PoliciesResponse,
            "Error trying to fetch policies",
        );
    }

    fn select_ou(&mut self, ctx: &Context<Self>, ou: String) {
        // An OU named by the server may differ in case from the one the tree lists.
        let listed = self
            .ous
            .iter()
            .flatten()
            .find(|o| o.eq_ignore_ascii_case(&ou));
        let ou = listed.cloned().unwrap_or(ou);
        if !self.effective.contains_key(&ou) {
            self.fetch_effective(ctx, ou.clone());
        }
        self.selected = ou;
    }

    /// The end of every change: its lines go up, and the rules are read again, since a change
    /// to one OU or one policy may move what others resolve to.
    fn finish_mutation(&mut self, ctx: &Context<Self>, message: String, warnings: Vec<String>) {
        self.saved = after_save(message, warnings);
        self.dialog = Dialog::None;
        self.effective.clear();
        self.fetch_effective(ctx, self.selected.clone());
    }

    fn policy(&self, id: i64) -> Option<&Policy> {
        self.policies.iter().flatten().find(|p| p.id == id)
    }

    fn policy_name(&self, id: i64) -> Option<String> {
        self.policy(id).map(|p| p.name.clone())
    }

    /// The OUs a policy is set on, in the tree's order of names.
    fn used_on(&self, id: i64) -> Vec<String> {
        let on = self.direct.iter().filter(|(_, (pid, _))| *pid == id);
        let mut ous: Vec<String> = on.map(|(ou, _)| ou.clone()).collect();
        ous.sort();
        ous
    }

    fn linked_count(&self, id: i64) -> usize {
        self.direct.values().filter(|(pid, _)| *pid == id).count()
    }

    fn catalog_rows(&self) -> &[CatalogRow] {
        self.catalog.as_deref().unwrap_or_default()
    }

    fn item_label(&self, key: &str) -> String {
        catalog_text(key)
            .map(|t| t.label.to_owned())
            .unwrap_or_else(|| key.to_owned())
    }

    /// The policy the Policy Editor shows when nothing is being edited.
    fn viewed_policy(&self) -> Option<&Policy> {
        let picked = self.viewed.and_then(|id| self.policy(id));
        picked.or_else(|| self.policies.iter().flatten().next())
    }

    /// Catalog-order (label, formatted value) lines for a policy's items,
    /// unknown keys appended raw.
    fn policy_item_lines(&self, policy: &Policy) -> Vec<(String, String)> {
        let catalog = self.catalog_rows();
        let mut lines = Vec::new();
        for spec in catalog {
            if let Some(item) = policy.items.iter().find(|i| i.key == spec.key) {
                lines.push((
                    self.item_label(&spec.key),
                    format_item_value(&item.key, &item.value),
                ));
            }
        }
        let mut unknown: Vec<_> = policy
            .items
            .iter()
            .filter(|i| !catalog.iter().any(|s| s.key == i.key))
            .collect();
        unknown.sort_by(|a, b| a.key.cmp(&b.key));
        for item in unknown {
            lines.push((item.key.clone(), item.value.clone()));
        }
        lines
    }

    fn start_editor(&mut self, policy_id: Option<i64>, attach_to: Option<String>, back: bool) {
        let policy = policy_id.and_then(|id| self.policy(id));
        let mut enabled = HashMap::new();
        let mut values = HashMap::new();
        let mut units = HashMap::new();
        for spec in self.catalog_rows() {
            let existing = policy.and_then(|p| p.items.iter().find(|i| i.key == spec.key));
            let value = existing.map_or(&spec.default_value, |i| &i.value);
            enabled.insert(spec.key.clone(), existing.is_some());
            // A length of time opens in its largest whole unit: 900 seconds as 15 minutes.
            let seconds = match (spec.value_kind, is_duration(&spec.key)) {
                (PolicyValueKind::Int, true) => value.parse::<i64>().ok(),
                _ => None,
            };
            match seconds {
                Some(seconds) => {
                    let unit = DurationUnit::of(seconds);
                    units.insert(spec.key.clone(), unit);
                    values.insert(spec.key.clone(), (seconds / unit.seconds()).to_string());
                }
                None => {
                    values.insert(spec.key.clone(), value.clone());
                }
            }
        }
        if let Some(policy) = policy {
            for item in &policy.items {
                enabled.entry(item.key.clone()).or_insert(true);
                values
                    .entry(item.key.clone())
                    .or_insert_with(|| item.value.clone());
            }
        }
        let mut draft = PolicyDraft {
            id: policy.map(|p| p.id),
            name: policy.map(|p| p.name.clone()).unwrap_or_default(),
            description: policy.map(|p| p.description.clone()).unwrap_or_default(),
            enabled,
            values,
            units,
            attach_to,
            back,
            opened_as: String::new(),
            error: None,
        };
        draft.opened_as = draft.signature();
        if let Some(id) = draft.id {
            self.viewed = Some(id);
        }
        self.draft = Some(draft);
        self.dialog = Dialog::None;
        self.tab = Tab::Editor;
    }

    fn draft_entries(&self) -> Vec<DraftEntry> {
        let Some(draft) = &self.draft else {
            return Vec::new();
        };
        let catalog = self.catalog_rows();
        let mut entries = Vec::new();
        for spec in catalog {
            entries.push(DraftEntry {
                key: spec.key.clone(),
                label: self.item_label(&spec.key),
                enabled: draft.enabled.get(&spec.key).copied().unwrap_or(false),
                value: draft.values.get(&spec.key).cloned().unwrap_or_default(),
                int_range: matches!(spec.value_kind, PolicyValueKind::Int).then(|| {
                    (
                        spec.int_min.unwrap_or(i64::MIN),
                        spec.int_max.unwrap_or(i64::MAX),
                    )
                }),
                unit: draft.units.get(&spec.key).copied(),
            });
        }
        let mut unknown: Vec<_> = draft
            .enabled
            .keys()
            .filter(|key| !catalog.iter().any(|s| &&s.key == key))
            .cloned()
            .collect();
        unknown.sort();
        for key in unknown {
            entries.push(DraftEntry {
                label: key.clone(),
                enabled: draft.enabled.get(&key).copied().unwrap_or(false),
                value: draft.values.get(&key).cloned().unwrap_or_default(),
                int_range: None,
                unit: None,
                key,
            });
        }
        entries
    }

    fn check_and_run(&mut self, ctx: &Context<Self>, action: PendingAction) {
        match action.change_input() {
            Some(change) => {
                self.pending_action = Some(action);
                self.common.call_graphql::<CheckPolicyChange, _>(
                    ctx,
                    check_policy_change::Variables { change },
                    Msg::ImpactChecked,
                    "Error trying to check policy impact",
                );
            }
            None => self.execute_action(ctx, action),
        }
    }

    fn execute_action(&mut self, ctx: &Context<Self>, action: PendingAction) {
        match action {
            PendingAction::Create(name, description, items, _) => {
                self.common.call_graphql::<CreatePolicy, _>(
                    ctx,
                    create_policy::Variables {
                        name,
                        description: Some(description),
                        items: Some(
                            items
                                .into_iter()
                                .map(|(key, value)| create_policy::PolicyItemInput { key, value })
                                .collect(),
                        ),
                    },
                    Msg::CreateResponse,
                    "Error trying to create policy",
                )
            }
            PendingAction::Update(u) => {
                let id = u.id;
                self.pending_update = Some(u.clone());
                self.common.call_graphql::<UpdatePolicy, _>(
                    ctx,
                    update_policy::Variables {
                        policy_id: id,
                        name: Some(u.name),
                        description: Some(u.description),
                        items: Some(
                            u.items
                                .into_iter()
                                .map(|(key, value)| update_policy::PolicyItemInput { key, value })
                                .collect(),
                        ),
                    },
                    move |r| Msg::UpdateResponse(id, r),
                    "Error trying to update policy",
                );
            }
            PendingAction::SetOu(ou, policy_id, name) => {
                let cb_ou = ou.clone();
                self.common.call_graphql::<SetOuPolicyQuery, _>(
                    ctx,
                    set_ou_policy_query::Variables { ou, policy_id },
                    move |r| Msg::SetResponse(cb_ou.clone(), policy_id, name.clone(), false, r),
                    "Error trying to set OU policy",
                );
            }
            PendingAction::ClearOu(ou) => {
                let cb_ou = ou.clone();
                self.common.call_graphql::<ClearOuPolicyQuery, _>(
                    ctx,
                    clear_ou_policy_query::Variables { ou },
                    move |r| Msg::ClearResponse(cb_ou.clone(), r),
                    "Error trying to clear OU policy",
                );
            }
            PendingAction::SetInheritance(ou, blocked) => {
                let cb_ou = ou.clone();
                self.common.call_graphql::<SetOuPolicyInheritanceQuery, _>(
                    ctx,
                    set_ou_policy_inheritance_query::Variables { ou, blocked },
                    move |r| Msg::BlockResponse(cb_ou.clone(), blocked, r),
                    "Error trying to set inheritance",
                );
            }
            PendingAction::DeletePolicy(id) => self.common.call_graphql::<DeletePolicyQuery, _>(
                ctx,
                delete_policy_query::Variables { policy_id: id },
                move |r| Msg::DeleteResponse(id, r),
                "Error trying to delete policy",
            ),
        }
    }

    fn submit_draft(&mut self, ctx: &Context<Self>) -> Result<bool> {
        let entries = self.draft_entries();
        let Some(draft) = &mut self.draft else {
            return Ok(false);
        };
        let items = match validate_draft_items(&draft.name, &entries) {
            Err(error) => {
                draft.error = Some(error);
                return Ok(true);
            }
            Ok(items) => items,
        };
        let (name, description) = (draft.name.trim().to_owned(), draft.description.clone());
        let action = match draft.id {
            Some(id) => PendingAction::Update(PendingUpdate {
                id,
                name,
                description,
                items,
            }),
            None => PendingAction::Create(name, description, items, draft.attach_to.clone()),
        };
        self.check_and_run(ctx, action);
        Ok(true)
    }

    /// The label at the right of each OU's row: the policy set there, or the one that reaches it.
    fn chips(&self) -> HashMap<String, Html> {
        let keys =
            std::iter::once(ROOT_OU_WIRE.to_owned()).chain(self.ous.iter().flatten().cloned());
        let chip = |key: String| {
            let html = match self.direct.get(&key) {
                Some((id, name)) => html! {
                  <span class="pol-chip" style={format!("border-color:{}", policy_color(*id))}
                    title={name.clone()}>{name}</span>
                },
                None => {
                    let (id, name, _) = governing_policy(&key, &self.direct, &self.blocked)?;
                    html! {
                      <span class="pol-chip pol-chip-inherited"
                        style={format!("border-color:{}", policy_color(id))}
                        title={format!("{name}, inherited")}>{format!("↓ {name}")}</span>
                    }
                }
            };
            Some((key, html))
        };
        keys.filter_map(chip).collect()
    }

    /// The box at the left of both tabs: a list, and what stands under it.
    fn view_box(id: &'static str, faded: bool, list: Html, foot: Html) -> Html {
        html! {
          <div id={id} data-bs-popper="none"
            class={classes!("dropdown-menu", "show", "py-2", "d-flex", "flex-column", "pt-box",
              faded.then_some("opacity-50"))}>
            <div class="pt-box-list">{list}</div>
            {foot}
          </div>
        }
    }

    fn view_tree_tab(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let list = html! {
          <OuTree
            ous={self.ous.clone().unwrap_or_default()}
            domain={ctx.props().domain.clone()}
            selected={Some(self.selected.clone())}
            on_pick={link.callback(Msg::SelectOu)}
            trailing={self.chips()}
            blocked={self.blocked.clone()} />
        };
        let foot = html! {
          <>
            <div class="border-top mt-2 pt-2 px-2 small text-muted d-flex flex-wrap align-items-center gap-2">
              <span class="pol-chip" style={format!("border-color:{DEFAULT_CHIP_COLOR}")}>{"set here"}</span>
              <span class="pol-chip pol-chip-inherited" style={format!("border-color:{DEFAULT_CHIP_COLOR}")}>
                {"↓ inherited"}
              </span>
              <span class="text-nowrap">
                <i class="bi-sign-stop-fill text-danger" aria-hidden="true"></i>{" blocked"}
              </span>
            </div>
            {ou_buttons(link.callback(|_| Msg::AskCreateOu), link.callback(|_| Msg::AskDeleteOu))}
          </>
        };
        html! {
          <div>
            <div class="d-flex flex-wrap align-items-start">
              {Self::view_box("pt-tree", false, list, foot)}
              <div id="pt-rules" class="pt-main pt-3 pb-0 ps-3 pe-0 d-flex flex-column gap-3"
                ref={self.rules_pane.clone()}>
                {self.view_ou_header(ctx)}
                {self.view_ou_policy(ctx)}
                {self.view_effective(ctx)}
              </div>
            </div>
            <p class="text-muted small mt-2 mb-0">
              {"One policy per OU. Rules flow down; the closest OU that sets a rule wins."}
            </p>
          </div>
        }
    }

    fn view_ou_header(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let domain = ctx.props().domain.as_deref();
        let blocked = self.blocked.contains(&self.selected);
        let parts = self.selected.split('\\').filter(|part| !part.is_empty());
        html! {
          <div class="d-flex align-items-center flex-wrap gap-3">
            <span class="fw-bold">
              {ou_display_name(ROOT_OU_WIRE, domain)}
              { for parts.map(|part| html! {
                <>
                  <i class="bi-chevron-right text-muted small mx-1" aria-hidden="true"></i>
                  {part}
                </>
              }) }
            </span>
            <span class="flex-grow-1"></span>
            { if self.selected != ROOT_OU_WIRE { html! {
              <div class="form-check form-switch mb-0 small">
                <input class="form-check-input wb-block-switch" type="checkbox" role="switch"
                  id="wb-block-switch" checked={blocked}
                  disabled={self.common.is_task_running()}
                  onchange={link.callback(|e: Event| Msg::ToggleBlock(input_checked(&e)))} />
                <label class="form-check-label" for="wb-block-switch">{"Block rules from above"}</label>
              </div>
            }} else { html! {} }}
          </div>
        }
    }

    /// The policy set on the selected OU with what can be done to it, or what the OU goes by
    /// without one.
    fn view_ou_policy(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let domain = ctx.props().domain.as_deref();
        let task = self.common.is_task_running();
        let own = self.direct.get(&self.selected);
        let Some(policy) = own.and_then(|(id, _)| self.policy(*id)) else {
            let note = match governing_policy(&self.selected, &self.direct, &self.blocked) {
                Some((_, name, origin)) => {
                    format!("Inherits {name} from {}", ou_display_name(&origin, domain))
                }
                None if self.blocked.contains(&self.selected) => {
                    "Blocked from above · defaults apply".to_owned()
                }
                None => "No policy · defaults apply".to_owned(),
            };
            return html! {
              <div class="wb-dashed-box d-flex align-items-center flex-wrap gap-3 px-3 py-2">
                <span class="text-muted small flex-grow-1">{note}</span>
                <button class="btn btn-primary btn-sm flex-shrink-0" type="button" disabled={task}
                  onclick={link.callback(|_| Msg::OpenDialog(Dialog::Pick))}>
                  <i class="bi-link-45deg me-1" aria-hidden="true"></i>{"Attach a policy"}
                </button>
              </div>
            };
        };
        let color = policy_color(policy.id);
        let policy_id = policy.id;
        let elsewhere = self.linked_count(policy.id).saturating_sub(1);
        let meta = match elsewhere {
            0 => counted(policy.items.len(), "rule", "rules"),
            n => format!(
                "{} · also on {}",
                counted(policy.items.len(), "rule", "rules"),
                counted(n, "other OU", "other OUs")
            ),
        };
        html! {
          <div id="wb-own-policy" class="d-flex align-items-center flex-wrap gap-2 px-3 py-2 rounded"
            style={format!("border:1.5px solid {color};background-color:{color}14")}>
            <span class="pol-dot" style={format!("background-color:{color}")}></span>
            <b>{&policy.name}</b>
            <span class="text-muted small">{meta}</span>
            <span class="flex-grow-1"></span>
            <button class="btn btn-outline-secondary btn-sm" type="button" disabled={task}
              onclick={link.callback(move |_| Msg::StartEditor {
                  policy_id: Some(policy_id), attach_to: None, back: true,
              })}>
              <i class="bi-pencil me-1" aria-hidden="true"></i>{"Edit"}
            </button>
            <button class="btn btn-outline-secondary btn-sm" type="button" disabled={task}
              onclick={link.callback(|_| Msg::OpenDialog(Dialog::Pick))}>
              <i class="bi-arrow-left-right me-1" aria-hidden="true"></i>{"Change"}
            </button>
            <button class="btn btn-outline-danger btn-sm" type="button" disabled={task}
              onclick={link.callback(|_| Msg::OpenDialog(Dialog::Detach))}>
              <i class="bi-x-circle me-1" aria-hidden="true"></i>{"Detach"}
            </button>
          </div>
        }
    }

    /// Every rule with the value the selected OU resolves it to and where that comes from,
    /// straight from the server: the page never works out closest-wins itself.
    fn view_effective(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let domain = ctx.props().domain.as_deref();
        let row = |item: &EffectiveItem| {
            let source = match (&item.source_policy_id, &item.source_policy_name) {
                (Some(id), Some(name)) => Some((*id, name)),
                _ => None,
            };
            let from = match source {
                Some((id, name)) => {
                    let ou = item.source_ou.clone().unwrap_or_default();
                    let place = match ou.eq_ignore_ascii_case(&self.selected) {
                        true => html! { <span class="text-muted small ms-1">{"this OU"}</span> },
                        false => {
                            let words = ou_display_name(&ou, domain);
                            let tip = format!("Go to {words}");
                            html! {
                              <button type="button" title={tip}
                                class={classes!(
                                    "btn", "btn-link", "btn-sm", "text-reset", "p-0", "ms-1",
                                    "align-bottom", "d-inline-block", "text-truncate",
                                )}
                                style="max-width: 180px"
                                onclick={link.callback(move |_| Msg::JumpToOu(ou.clone()))}>
                                {words}
                              </button>
                            }
                        }
                    };
                    html! {
                      <>
                        <span class="pol-chip" style={format!("border-color:{}", policy_color(id))}
                          title={name.clone()}>{name}</span>
                        {place}
                      </>
                    }
                }
                None => html! { <span class="small">{"default"}</span> },
            };
            html! {
              <tr class={classes!(source.is_none().then_some("text-muted"))}>
                <td title={item.key.clone()}>{self.item_label(&item.key)}</td>
                <td class="pt-value">{format_item_value(&item.key, &item.value)}</td>
                <td class="text-nowrap">{from}</td>
              </tr>
            }
        };
        let body = match self.effective.get(&self.selected) {
            None => {
                html! { <tr><td colspan="3" class="text-muted">{"Loading effective items..."}</td></tr> }
            }
            Some(items) => {
                let sourced = |item: &&EffectiveItem| item.source_policy_id.is_some();
                let shown: Vec<&EffectiveItem> = match self.hide_defaults {
                    true => items.iter().filter(sourced).collect(),
                    false => items.iter().collect(),
                };
                match shown.is_empty() {
                    true => {
                        html! { <tr><td colspan="3" class="text-muted">{"Only defaults apply here."}</td></tr> }
                    }
                    false => html! { <>{ for shown.into_iter().map(row) }</> },
                }
            }
        };
        let catalog = self.catalog_rows();
        let unenforced: Vec<String> = catalog
            .iter()
            .filter(|row| !row.enforced)
            .map(|row| self.item_label(&row.key))
            .collect();
        let set = catalog
            .iter()
            .filter_map(|row| Some((row.key.as_str(), row.server_wide.as_deref()?)));
        let server_wide = server_wide_lines(set);
        html! {
          <div>
            <div class="d-flex align-items-center mb-2">
              <h6 class="text-muted mb-0 me-auto text-decoration-underline">{"Effective rules"}</h6>
              <div class="form-check form-switch mb-0 small">
                <input class="form-check-input" type="checkbox" role="switch" id="pt-hide-defaults"
                  checked={self.hide_defaults}
                  onchange={link.callback(|_| Msg::ToggleDefaults)} />
                <label class="form-check-label" for="pt-hide-defaults">{"Hide defaults"}</label>
              </div>
            </div>
            <div class="table-responsive">
              <table class="table table-sm table-hover align-middle mb-0">
                <thead><tr><th>{"Rule"}</th><th>{"Value"}</th><th>{"From"}</th></tr></thead>
                <tbody>{body}</tbody>
              </table>
            </div>
            { if server_wide.is_empty() && unenforced.is_empty() { html! {} } else { html! {
              <div class="d-flex flex-column gap-1 mt-2">
                { for server_wide.into_iter().map(|line| html! {
                  <span class="small text-muted">{line}</span>
                }) }
                { if unenforced.is_empty() { html! {} } else { html! {
                  <span class="small text-muted">
                    {format!(
                        "Not enforced yet in {}: {}. These values are saved and resolve per OU until the enforcement pass.",
                        env!("CARGO_PKG_VERSION"),
                        unenforced.join(", ")
                    )}
                  </span>
                }}}
              </div>
            }}}
          </div>
        }
    }

    fn view_editor_tab(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let editing = self.draft.is_some();
        let viewed = match editing {
            true => None,
            false => self.viewed_policy(),
        };
        let policies = self.policies.as_deref().unwrap_or_default();
        let row = |policy: &Policy| {
            let on = viewed.is_some_and(|v| v.id == policy.id);
            let id = policy.id;
            let used = match self.linked_count(id) {
                0 => html! { <span class="badge bg-warning text-dark">{"unused"}</span> },
                n => html! { <span class="text-muted small">{counted(n, "OU", "OUs")}</span> },
            };
            html! {
              <div class={classes!("ou-row", on.then_some("ou-on"))}>
                <span class="d-flex align-items-center" style="min-width: 0">
                  <span class="ou-twist">
                    <span class="pol-dot" style={format!("background-color:{}", policy_color(id))}></span>
                  </span>
                  <button type="button" disabled={editing} title={policy.name.clone()}
                    class={classes!("ou-pick", "stretched-link", "text-truncate", on.then_some("fw-semibold"))}
                    onclick={link.callback(move |_| Msg::ViewPolicy(id))}>
                    {&policy.name}
                  </button>
                </span>
                {used}
              </div>
            }
        };
        let list = html! {
          <>
            { for policies.iter().map(row) }
            { if policies.is_empty() {
                html! { <div class="text-muted small px-3">{"No policies yet."}</div> }
            } else { html! {} }}
          </>
        };
        let foot = html! {
          <div class="border-top mt-2 pt-2 px-2 d-flex gap-2">
            <button type="button" class="btn btn-sm btn-primary"
              disabled={editing || self.common.is_task_running()}
              onclick={link.callback(|_| Msg::StartEditor { policy_id: None, attach_to: None, back: false })}>
              <i class="bi-plus-circle me-1" aria-hidden="true"></i>{"New policy"}
            </button>
          </div>
        };
        html! {
          <div class="d-flex flex-wrap align-items-start">
            {Self::view_box("pe-list", editing, list, foot)}
            <div id="pe-main" class="pt-main pt-3 pb-0 ps-3 pe-0 d-flex flex-column gap-3">
              { match (&self.draft, viewed) {
                  (Some(draft), _) => self.view_draft(ctx, draft),
                  (None, Some(policy)) => self.view_policy(ctx, policy),
                  (None, None) => html! {
                    <span class="text-muted">{"No policies yet. New policy makes the first one."}</span>
                  },
              } }
            </div>
          </div>
        }
    }

    /// The rules of the catalog, then those a policy or the draft holds that the catalog does
    /// not name, each in the card of its group.
    fn rules<'a>(
        &'a self,
        extra: impl Iterator<Item = &'a String>,
    ) -> Vec<(RuleGroup, Vec<Rule<'a>>)> {
        let catalog = self.catalog_rows();
        let mut unknown: Vec<&String> = extra
            .filter(|key| !catalog.iter().any(|spec| &&spec.key == key))
            .collect();
        unknown.sort();
        unknown.dedup();
        let known = catalog.iter().map(|spec| (&spec.key, Some(spec)));
        let all: Vec<Rule> = known
            .chain(unknown.into_iter().map(|key| (key, None)))
            .map(|(key, spec)| {
                let text = catalog_text(key);
                let help = match (&text, spec) {
                    (Some(text), _) => text.help.to_owned(),
                    (None, Some(spec)) => spec.description.clone(),
                    (None, None) => "A rule this page has no words for".to_owned(),
                };
                Rule {
                    key: key.clone(),
                    label: self.item_label(key),
                    tip: format!("{help} ({key})"),
                    spec,
                }
            })
            .collect();
        let mut groups: Vec<(RuleGroup, Vec<Rule>)> = RuleGroup::ALL
            .iter()
            .map(|group| (*group, Vec::new()))
            .collect();
        for rule in all {
            let group = rule_group(&rule.key);
            if let Some((_, rules)) = groups.iter_mut().find(|(g, _)| *g == group) {
                rules.push(rule);
            }
        }
        groups.retain(|(_, rules)| !rules.is_empty());
        groups
    }

    fn view_cards<'a>(
        groups: Vec<(RuleGroup, Vec<Rule<'a>>)>,
        row: impl Fn(&Rule<'a>) -> Html,
    ) -> Html {
        html! {
          <div class="pe-cards">
            { for groups.iter().map(|(group, rules)| html! {
              <div class="card"><div class="card-body p-3">
                <h6 class="text-muted mb-2 text-decoration-underline">{group.title()}</h6>
                { for rules.iter().map(&row) }
              </div></div>
            }) }
          </div>
        }
    }

    fn view_policy(&self, ctx: &Context<Self>, policy: &Policy) -> Html {
        let link = ctx.link();
        let domain = ctx.props().domain.as_deref();
        let task = self.common.is_task_running();
        let id = policy.id;
        let used_on = self.used_on(id);
        let row = |rule: &Rule| {
            let item = policy.items.iter().find(|i| i.key == rule.key);
            let value = match item {
                Some(item) => html! {
                  <span class="text-end pt-value">{format_item_value(&item.key, &item.value)}</span>
                },
                None => html! { <span class="text-muted">{"—"}</span> },
            };
            html! {
              <div class="d-flex justify-content-between gap-3 small py-1 border-top">
                <span class="text-muted" title={rule.tip.clone()}>{&rule.label}</span>
                {value}
              </div>
            }
        };
        html! {
          <>
            <div class="d-flex align-items-center flex-wrap gap-2">
              <span class="pol-dot" style={format!("background-color:{}", policy_color(id))}></span>
              <span class="pe-name">{&policy.name}</span>
              <span class="text-muted small">{&policy.description}</span>
              <span class="flex-grow-1"></span>
              <button class="btn btn-outline-secondary btn-sm" type="button" disabled={task}
                onclick={link.callback(move |_| Msg::StartEditor {
                    policy_id: Some(id), attach_to: None, back: false,
                })}>
                <i class="bi-pencil me-1" aria-hidden="true"></i>{"Edit"}
              </button>
              <button class="btn btn-outline-danger btn-sm" type="button" disabled={task}
                onclick={link.callback(move |_| Msg::OpenDialog(Dialog::Delete(id)))}>
                <i class="bi-trash me-1" aria-hidden="true"></i>{"Delete"}
              </button>
            </div>
            <div class="d-flex align-items-center flex-wrap gap-2 small">
              <span class="text-muted">{"Used on"}</span>
              { for used_on.iter().map(|ou| {
                  let key = ou.clone();
                  html! {
                    <button type="button" class="btn btn-sm btn-outline-secondary py-0"
                      title="Show in the Policy Tree"
                      onclick={link.callback(move |_| Msg::JumpToOu(key.clone()))}>
                      {ou_display_name(ou, domain)}
                    </button>
                  }
              }) }
              { if used_on.is_empty() {
                  html! { <span class="badge bg-warning text-dark">{"no OU yet"}</span> }
              } else { html! {} }}
            </div>
            {Self::view_cards(self.rules(policy.items.iter().map(|i| &i.key)), row)}
          </>
        }
    }

    fn view_draft(&self, ctx: &Context<Self>, draft: &PolicyDraft) -> Html {
        let link = ctx.link();
        let domain = ctx.props().domain.as_deref();
        let task = self.common.is_task_running();
        let changed = draft.changed();
        let used = draft.id.map_or(0, |id| self.linked_count(id));
        let note = match (&draft.attach_to, used) {
            (Some(ou), _) => Some((
                "bi-link-45deg",
                format!("Will be attached to {}", ou_display_name(ou, domain)),
            )),
            (None, n) if n > 1 => Some((
                "bi-exclamation-triangle-fill text-warning",
                format!("Used on {n} OUs: changes apply to all"),
            )),
            _ => None,
        };
        let entries = self.draft_entries();
        let row = |rule: &Rule| match entries.iter().find(|e| e.key == rule.key) {
            Some(entry) => self.view_rule_row(ctx, rule, entry),
            None => html! {},
        };
        html! {
          <>
            <div class="d-flex align-items-center flex-wrap gap-2">
              <h6 class="text-muted mb-0 text-decoration-underline">
                { if draft.id.is_some() { "Edit policy" } else { "New policy" } }
              </h6>
              { if changed {
                  html! { <span class="badge bg-warning text-dark">{"Unsaved"}</span> }
              } else { html! {} }}
              { match note {
                  Some((icon, words)) => html! {
                    <span class="small ms-auto">
                      <i class={classes!(icon, "me-1")} aria-hidden="true"></i>{words}
                    </span>
                  },
                  None => html! {},
              } }
            </div>
            <div class="d-flex flex-wrap gap-3">
              <label class="form-label small mb-0" style="flex: 1 1 180px">
                {"Name"}
                <input class="form-control form-control-sm" value={draft.name.clone()}
                  placeholder="e.g. Front Desk" disabled={task}
                  oninput={link.callback(|e: InputEvent| Msg::DraftNameChanged(input_value(&e)))} />
              </label>
              <label class="form-label small mb-0" style="flex: 2 1 220px">
                {"Description"}
                <input class="form-control form-control-sm" value={draft.description.clone()}
                  placeholder="Optional" disabled={task}
                  oninput={link.callback(|e: InputEvent| Msg::DraftDescriptionChanged(input_value(&e)))} />
              </label>
            </div>
            {Self::view_cards(self.rules(draft.enabled.keys()), row)}
            { match &draft.error {
                Some(error) => html! { <span class="text-danger small" role="alert">{error}</span> },
                None => html! {},
            } }
            <div class="d-flex align-items-center gap-2">
              <button class="btn btn-primary" type="button" disabled={task || !changed}
                onclick={link.callback(|_| Msg::SubmitDraft)}>
                <i class="bi-check-circle me-2" aria-hidden="true"></i>{"Save"}
              </button>
              <button class="btn btn-outline-secondary" type="button" disabled={task}
                onclick={link.callback(|_| Msg::CancelEdit)}>
                {"Cancel"}
              </button>
            </div>
          </>
        }
    }

    /// One rule of the draft: a tick that makes the policy set it, and its control once ticked.
    fn view_rule_row(&self, ctx: &Context<Self>, rule: &Rule, entry: &DraftEntry) -> Html {
        let link = ctx.link();
        let task = self.common.is_task_running();
        let spec = rule.spec;
        let key = entry.key.clone();
        let sets = {
            let key = entry.key.clone();
            link.callback(move |e: InputEvent| Msg::DraftValueChanged(key.clone(), input_value(&e)))
        };
        let label = entry.label.clone();
        let control = match (entry.enabled, spec.map(|s| s.value_kind)) {
            (false, _) => {
                let default = spec.map(|s| format_item_value(&s.key, &s.default_value));
                html! { <span class="text-muted">{format!("default: {}", default.unwrap_or_default())}</span> }
            }
            (true, Some(PolicyValueKind::Enum)) => {
                let allowed = spec
                    .and_then(|s| s.allowed_values.clone())
                    .unwrap_or_default();
                let key = entry.key.clone();
                html! {
                  <select class="form-select form-select-sm w-auto" aria-label={label} disabled={task}
                    onchange={link.callback(move |e: Event| {
                        Msg::DraftValueChanged(key.clone(), select_value(&e))
                    })}>
                    { for allowed.iter().map(|token| html! {
                      <option value={token.clone()} selected={token == &entry.value}>
                        {option_label(&entry.key, token).unwrap_or(token)}
                      </option>
                    }) }
                  </select>
                }
            }
            (true, Some(PolicyValueKind::Int)) => match entry.unit {
                Some(unit) => {
                    let key = entry.key.clone();
                    html! {
                      <span class="d-flex gap-1">
                        <input type="number" min="0" class="form-control form-control-sm pe-number"
                          aria-label={label.clone()} value={entry.value.clone()} disabled={task}
                          oninput={sets} />
                        <select class="form-select form-select-sm pe-unit" disabled={task}
                          aria-label={format!("{label}, unit")}
                          onchange={link.callback(move |e: Event| {
                              Msg::DraftUnitChanged(key.clone(), select_value(&e))
                          })}>
                          { for DurationUnit::ALL.into_iter().map(|u| html! {
                            <option value={u.token()} selected={u == unit}>{u.words()}</option>
                          }) }
                        </select>
                      </span>
                    }
                }
                None => {
                    let min = spec.and_then(|s| s.int_min).map(|n| n.to_string());
                    let max = spec.and_then(|s| s.int_max).map(|n| n.to_string());
                    let input = html! {
                      <input type="number" class="form-control form-control-sm pe-number"
                        aria-label={label} min={min.unwrap_or_default()} max={max.unwrap_or_default()}
                        value={entry.value.clone()} disabled={task} oninput={sets} />
                    };
                    match value_suffix(&entry.key) {
                        Some(suffix) => html! {
                          <span class="input-group input-group-sm flex-nowrap w-auto">
                            {input}
                            <span class="input-group-text">{suffix}</span>
                          </span>
                        },
                        None => input,
                    }
                }
            },
            (true, _) if entry.key == "login-hours" => {
                self.view_login_hours(ctx, &entry.value, &label, task, sets)
            }
            (true, _) => {
                let placeholder = catalog_text(&entry.key).map_or("", |text| text.placeholder);
                html! {
                  <input type="text" class="form-control form-control-sm font-monospace pe-text"
                    aria-label={label} placeholder={placeholder} value={entry.value.clone()}
                    disabled={task} oninput={sets} />
                }
            }
        };
        // Said only beside a rule the policy sets: where its value is judged from.
        let note = match (entry.enabled, entry.key.as_str()) {
            (true, "login-hours") => zone_note(ctx.props().login_hours_timezone.as_deref()),
            (true, "allowed-networks") => self
                .client_address
                .as_ref()
                .map(|address| seen_as_note(address.as_deref())),
            _ => None,
        };
        let checkbox_id = format!("wb-rule-{}", entry.key);
        html! {
          <>
            <div class="d-flex justify-content-between align-items-center flex-wrap gap-2 small py-1 border-top wb-rule">
              <div class="form-check mb-0">
                <input class="form-check-input" type="checkbox" id={checkbox_id.clone()}
                  checked={entry.enabled} disabled={task}
                  onchange={link.callback(move |_| Msg::DraftRuleToggled(key.clone()))} />
                <label class="form-check-label" for={checkbox_id}>{&entry.label}</label>
                <InfoTip text={rule.tip.clone()} />
              </div>
              {control}
            </div>
            { match note {
                Some(note) => html! {
                  <div class="text-muted text-end pb-1 pe-note" id={format!("wb-note-{}", entry.key)}>{note}</div>
                },
                None => html! {},
            } }
          </>
        }
    }

    fn view_login_hours(
        &self,
        ctx: &Context<Self>,
        value: &str,
        label: &str,
        task: bool,
        sets: Callback<InputEvent>,
    ) -> Html {
        let Some(windows) = parse_login_windows(value) else {
            let placeholder = catalog_text("login-hours").map_or("", |text| text.placeholder);
            return html! {
              <input type="text" class="form-control form-control-sm font-monospace pe-text"
                aria-label={label.to_owned()} placeholder={placeholder} value={value.to_owned()}
                disabled={task} oninput={sets} />
            };
        };
        fn emit_windows(next: Vec<LoginWindow>) -> Msg {
            Msg::DraftValueChanged("login-hours".to_owned(), format_login_windows(&next))
        }
        let link = ctx.link();
        let on_add = {
            let windows = windows.clone();
            link.callback(move |_: MouseEvent| {
                let mut next = windows.clone();
                next.push(LoginWindow::default());
                emit_windows(next)
            })
        };
        html! {
          <div class="d-flex flex-column align-items-end gap-2 lh-windows">
            { if windows.is_empty() {
                html! {
                  <div class="d-flex align-items-center gap-2">
                    <span class="text-muted">{"Always"}</span>
                    <button type="button" class="btn btn-sm btn-outline-secondary lh-add"
                      disabled={task} title="Add time window" onclick={on_add}>
                      <i class="bi-plus-lg me-1" aria-hidden="true"></i>{"Add"}
                    </button>
                  </div>
                }
              } else {
                html! {
                  <>
                    { for windows.iter().enumerate().map(|(idx, win)| {
                        let change_day = |is_from: bool| {
                            let windows = windows.clone();
                            link.callback(move |e: Event| {
                                let mut next = windows.clone();
                                if let Ok(day) = select_value(&e).parse::<usize>()
                                    && day < LOGIN_DAYS.len()
                                {
                                    if is_from {
                                        next[idx].from_day = day;
                                    } else {
                                        next[idx].to_day = day;
                                    }
                                }
                                emit_windows(next)
                            })
                        };
                        let change_time = |is_start: bool| {
                            let windows = windows.clone();
                            link.callback(move |e: Event| {
                                let mut next = windows.clone();
                                let picked = select_value(&e);
                                if is_start {
                                    next[idx].start = picked;
                                } else {
                                    next[idx].end = picked;
                                }
                                emit_windows(next)
                            })
                        };
                        let on_remove = {
                            let windows = windows.clone();
                            link.callback(move |_: MouseEvent| {
                                let mut next = windows.clone();
                                next.remove(idx);
                                emit_windows(next)
                            })
                        };
                        let starts = login_time_options(false, &win.start);
                        let ends = login_time_options(true, &win.end);
                        html! {
                          <div class="d-flex flex-column align-items-end gap-1 lh-window">
                            <div class="d-flex align-items-center gap-1 lh-days">
                              <select class="form-select form-select-sm w-auto lh-from"
                                aria-label={format!("{label}, from day")} disabled={task}
                                onchange={change_day(true)}>
                                { for LOGIN_DAYS.iter().enumerate().map(|(d, name)| html! {
                                  <option value={d.to_string()} selected={d == win.from_day}>{*name}</option>
                                }) }
                              </select>
                              <span class="text-muted">{"–"}</span>
                              <select class="form-select form-select-sm w-auto lh-to"
                                aria-label={format!("{label}, to day")} disabled={task}
                                onchange={change_day(false)}>
                                { for LOGIN_DAYS.iter().enumerate().map(|(d, name)| html! {
                                  <option value={d.to_string()} selected={d == win.to_day}>{*name}</option>
                                }) }
                              </select>
                            </div>
                            <div class="d-flex align-items-center gap-1 lh-times">
                              <select class="form-select form-select-sm w-auto lh-start"
                                aria-label={format!("{label}, start time")} disabled={task}
                                onchange={change_time(true)}>
                                { for starts.iter().map(|t| html! {
                                  <option value={t.clone()} selected={t == &win.start}>{t}</option>
                                }) }
                              </select>
                              <span class="text-muted">{"–"}</span>
                              <select class="form-select form-select-sm w-auto lh-end"
                                aria-label={format!("{label}, end time")} disabled={task}
                                onchange={change_time(false)}>
                                { for ends.iter().map(|t| html! {
                                  <option value={t.clone()} selected={t == &win.end}>{t}</option>
                                }) }
                              </select>
                              <button type="button" class="btn btn-sm btn-outline-secondary lh-remove"
                                disabled={task} aria-label="Remove window"
                                title="Remove window (empty means always)" onclick={on_remove}>
                                <i class="bi-x-lg" aria-hidden="true"></i>
                              </button>
                            </div>
                          </div>
                        }
                    }) }
                    <button type="button" class="btn btn-sm btn-outline-secondary lh-add"
                      disabled={task} title="Add another time window" onclick={on_add}>
                      <i class="bi-plus-lg me-1" aria-hidden="true"></i>{"Add"}
                    </button>
                  </>
                }
              }
            }
          </div>
        }
    }

    fn view_open(
        &self,
        ctx: &Context<Self>,
        id: &'static str,
        title: String,
        body: Html,
        footer: Html,
    ) -> Html {
        html! {
          <ModalDialog
            id={id}
            open={true}
            title={title}
            on_close={ctx.link().callback(|_| Msg::CloseDialog)}
            footer={Some(footer)}>
            {body}
          </ModalDialog>
        }
    }

    fn view_pick_dialog(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let domain = ctx.props().domain.as_deref();
        let task = self.common.is_task_running();
        let current = self.direct.get(&self.selected).map(|(id, _)| *id);
        let policies = self.policies.as_deref().unwrap_or_default();
        let attach_to = self.selected.clone();
        let item = |policy: &Policy| {
            let id = policy.id;
            let lines = self.policy_item_lines(policy).into_iter();
            let summary = lines
                .map(|(label, value)| format!("{label}: {value}"))
                .collect::<Vec<_>>()
                .join(" · ");
            html! {
              <div class="list-group-item d-flex align-items-center gap-3">
                <span class="pol-dot" style={format!("background-color:{}", policy_color(id))}></span>
                <div class="flex-grow-1" style="min-width: 0">
                  <div class="fw-bold">{&policy.name}</div>
                  <div class="small text-muted text-truncate" title={summary.clone()}>{&summary}</div>
                </div>
                { if current == Some(id) {
                    html! { <span class="badge bg-secondary">{"current"}</span> }
                } else { html! {
                  <button type="button" class="btn btn-outline-primary btn-sm flex-shrink-0"
                    disabled={task} onclick={link.callback(move |_| Msg::UsePolicy(id))}>
                    {"Use"}
                  </button>
                }}}
              </div>
            }
        };
        let body = html! {
          <div class="list-group list-group-flush">
            { for policies.iter().map(item) }
            { if policies.is_empty() {
                html! { <div class="list-group-item text-muted">{"No policies yet."}</div> }
            } else { html! {} }}
          </div>
        };
        let footer = html! {
          <div class="d-flex justify-content-between w-100">
            <button type="button" class="btn btn-outline-secondary" disabled={task}
              onclick={link.callback(move |_| Msg::StartEditor {
                  policy_id: None, attach_to: Some(attach_to.clone()), back: true,
              })}>
              <i class="bi-plus-circle me-2" aria-hidden="true"></i>{"New policy"}
            </button>
            <button type="button" class="btn btn-secondary"
              onclick={link.callback(|_| Msg::CloseDialog)}>
              <i class="bi-x-circle me-2" aria-hidden="true"></i>
              {"Cancel"}
            </button>
          </div>
        };
        let title = format!("Policy for {}", ou_display_name(&self.selected, domain));
        self.view_open(ctx, "pickPolicyModal", title, body, footer)
    }

    fn view_confirm(
        &self,
        ctx: &Context<Self>,
        id: &'static str,
        (title, words, action): (String, String, &str),
        confirm: Callback<()>,
    ) -> Html {
        let body = html! { <p class="mb-0">{words}</p> };
        html! {
          <ModalDialog
            id={id}
            open={true}
            title={title}
            on_close={ctx.link().callback(|_| Msg::CloseDialog)}
            confirm_label={action.to_owned()}
            confirm_class="btn btn-danger"
            confirm_disabled={self.common.is_task_running()}
            on_confirm={confirm}>
            {body}
          </ModalDialog>
        }
    }

    fn view_detach_dialog(&self, ctx: &Context<Self>) -> Html {
        let domain = ctx.props().domain.as_deref();
        let Some((_, name)) = self.direct.get(&self.selected) else {
            return html! {};
        };
        // What the OU goes by once its own policy is off it.
        let mut without = self.direct.clone();
        without.remove(&self.selected);
        let fallback = match governing_policy(&self.selected, &without, &self.blocked) {
            Some((_, name, origin)) => format!("{name} from {}", ou_display_name(&origin, domain)),
            None => "the defaults".to_owned(),
        };
        let display = ou_display_name(&self.selected, domain);
        let words = (
            format!("Detach {name}?"),
            format!("{display} falls back to {fallback}."),
            "Detach",
        );
        let confirm = ctx.link().callback(|_| Msg::ConfirmDetach);
        self.view_confirm(ctx, "detachPolicyModal", words, confirm)
    }

    fn view_delete_dialog(&self, ctx: &Context<Self>, id: i64) -> Html {
        let domain = ctx.props().domain.as_deref();
        let Some(policy) = self.policy(id) else {
            return html! {};
        };
        let used_on = self.used_on(id);
        let used_on: Vec<String> = used_on
            .iter()
            .map(|ou| ou_display_name(ou, domain))
            .collect();
        let words = (
            format!("Delete {}?", policy.name),
            delete_words(&used_on),
            "Delete",
        );
        let confirm = ctx.link().callback(move |_| Msg::ConfirmDeletePolicy(id));
        self.view_confirm(ctx, "deletePolicyModal", words, confirm)
    }

    fn view_lockout_dialog(&self, ctx: &Context<Self>) -> Html {
        let Some(warning) = &self.lockout else {
            return html! {};
        };
        let (link, imp) = (ctx.link(), &warning.impact);
        let body = html! {
          <>
              { for imp.last_admin_blocked.then(|| html! {
                <div class="alert alert-danger py-2 small mb-2">
                  {"All admins in lldap_admin would lose access under this change."}
                </div>
              }) }
              { for (!imp.caller_blocked.is_empty()).then(|| html! {
                <ul class="small mb-2">
                  { for imp.caller_blocked.iter().map(|r| html! { <li>{r}</li> }) }
                </ul>
              }) }
              { for imp.recovery_command.as_ref().map(|cmd| html! {
                <p class="small text-muted mb-3">{"Recovery on the host: "}<code>{cmd}</code></p>
              }) }
              <div class="form-check">
                <input class="form-check-input" type="checkbox" id="lockout-ack"
                  checked={warning.acknowledged}
                  onchange={link.callback(|e: Event| Msg::ToggleLockoutAck(input_checked(&e)))} />
                <label class="form-check-label small" for="lockout-ack">
                  {"I understand this change may lock me out and want to save anyway"}
                </label>
              </div>
          </>
        };
        let acknowledged = warning.acknowledged;
        html! {
          <ModalDialog
            id="lockoutWarningModal"
            open={true}
            title="Warning: potential lock-out"
            on_close={link.callback(|_| Msg::CloseDialog)}
            confirm_label="Save anyway"
            confirm_class="btn btn-danger"
            confirm_disabled={!acknowledged || self.common.is_task_running()}
            on_confirm={link.callback(|_| Msg::ConfirmLockout)}>
            {body}
          </ModalDialog>
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_each_key_the_server_sets_gets_its_line() {
        let set = [
            ("enable-mfa", "always"),
            ("mfa-proof-window-seconds", "300"),
            ("mfa-proof-address", "true"),
            ("login-hours", "unknown here"),
        ];
        assert_eq!(
            (server_wide_lines([]), server_wide_lines(set)),
            (
                Vec::<String>::new(),
                vec![
                    "The server sets enable_mfa = always for every user: it overrides the OUs' \
                     enable-mfa."
                        .to_owned(),
                    "The server sets mfa_proof_window = 300 seconds for every user: it overrides \
                     the OUs' mfa-proof-window-seconds."
                        .to_owned(),
                    "The server sets mfa_proof_same_address = true for every user: it overrides \
                     the OUs' mfa-proof-address."
                        .to_owned(),
                ]
            )
        );
    }

    #[test]
    fn test_each_policy_write_hands_its_warnings_to_the_page() {
        let warned = "allowed-networks: the list that now applies to you does not contain the address the server sees you as (172.17.0.1). The way back, on the host: lldap policy-unlink --config-file <config> 'people'";
        let warnings = vec![warned.to_owned()];
        let update: update_policy::ResponseData = serde_json::from_value(serde_json::json!(
            {"updatePolicy": {"ok": true, "warnings": [warned]}}
        ))
        .unwrap();
        assert_eq!(update.update_policy.warnings, warnings);
        let create: create_policy::ResponseData = serde_json::from_value(serde_json::json!(
            {"createPolicy": {"id": 1, "name": "p", "description": "", "items": [],
                "linkedOus": [], "warnings": [warned]}}
        ))
        .unwrap();
        assert_eq!(create.create_policy.warnings, warnings);
        let set: set_ou_policy_query::ResponseData = serde_json::from_value(serde_json::json!(
            {"setOuPolicy": {"ok": true, "warnings": [warned]}}
        ))
        .unwrap();
        assert_eq!(set.set_ou_policy.warnings, warnings);
        let clear: clear_ou_policy_query::ResponseData = serde_json::from_value(serde_json::json!(
            {"clearOuPolicy": {"ok": true, "warnings": [warned]}}
        ))
        .unwrap();
        assert_eq!(clear.clear_ou_policy.warnings, warnings);
        let block: set_ou_policy_inheritance_query::ResponseData = serde_json::from_value(
            serde_json::json!({"setOuPolicyInheritance": {"ok": true, "warnings": []}}),
        )
        .unwrap();
        assert!(block.set_ou_policy_inheritance.warnings.is_empty());
        let delete: delete_policy_query::ResponseData = serde_json::from_value(serde_json::json!(
            {"deletePolicy": {"ok": true, "warnings": [warned]}}
        ))
        .unwrap();
        assert_eq!(delete.delete_policy.warnings, warnings);
        assert_eq!(
            after_save("Policy saved".to_owned(), update.update_policy.warnings),
            vec![
                ("alert alert-success mt-3", "Policy saved".to_owned()),
                (
                    "alert alert-warning mt-3 wb-save-warning",
                    warned.to_owned()
                ),
            ]
        );
    }

    #[test]
    fn test_the_title_counts_the_policies_and_the_unused_ones() {
        assert_eq!(summary_words(0, 0), "0 policies");
        assert_eq!(summary_words(1, 0), "1 policy");
        assert_eq!(summary_words(4, 1), "4 policies · 1 unused");
        assert_eq!(counted(1, "other OU", "other OUs"), "1 other OU");
    }

    #[test]
    fn test_the_delete_dialog_names_the_ous_that_lose_the_policy() {
        let ous = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        assert_eq!(delete_words(&[]), "It is not used on any OU.");
        assert_eq!(
            delete_words(&ous(&["people"])),
            "Used on people. It falls back to inherited rules."
        );
        assert_eq!(
            delete_words(&ous(&["EXAMPLE.COM", "people\\labs"])),
            "Used on EXAMPLE.COM, people\\labs. They fall back to inherited rules."
        );
    }

    #[test]
    fn test_a_saves_lines_stay_until_the_admin_moves_on() {
        // The read that follows every save, and what is typed in the editor, leave them up.
        assert!(Msg::EffectiveResponse(String::new(), Err(anyhow!("late"))).keeps_saved_lines());
        assert!(Msg::ToggleDefaults.keeps_saved_lines());
        assert!(Msg::DraftNameChanged("n".to_owned()).keeps_saved_lines());
        assert!(Msg::OpenDialog(Dialog::Pick).keeps_saved_lines());
        // Moving on, or starting another change, takes them down.
        assert!(!Msg::SelectOu("people".to_owned()).keeps_saved_lines());
        assert!(!Msg::SetTab(Tab::Editor).keeps_saved_lines());
        assert!(!Msg::SubmitDraft.keeps_saved_lines());
        assert!(!Msg::ConfirmDetach.keeps_saved_lines());
    }

    #[test]
    fn test_the_address_answer_reads_with_a_value_and_with_null() {
        for (answer, expected) in [
            (
                serde_json::json!({"clientAddress": "172.17.0.1"}),
                "The server sees you as 172.17.0.1",
            ),
            (
                serde_json::json!({"clientAddress": null}),
                "The server sees you as unknown",
            ),
        ] {
            let data: get_client_address::ResponseData = serde_json::from_value(answer).unwrap();
            assert_eq!(seen_as_note(data.client_address.as_deref()), expected);
        }
    }
}
