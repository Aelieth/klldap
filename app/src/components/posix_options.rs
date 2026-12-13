use crate::components::info_tip::InfoTip;
use crate::infra::common_component::{CommonComponent, CommonComponentParts};
use crate::infra::form_utils::{input_checked, input_value};
use crate::infra::queries::{GetPosixConfig, get_posix_config};
use anyhow::Result;
use graphql_client::GraphQLQuery;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/set_posix_config.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct SetPosixConfig;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/reassign_gid_numbers.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct ReassignGidNumbers;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/reassign_user_uid_numbers.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct ReassignUserUidNumbers;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/reassign_user_gid_numbers.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct ReassignUserGidNumbers;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/reassign_user_homedirectories.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct ReassignUserHomeDirectories;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/reassign_user_loginshells.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct ReassignUserLoginShells;

#[derive(Properties, PartialEq)]
pub struct PosixOptionsProps {
    pub on_status_update: Callback<String>,
}

pub struct PosixOptions {
    common: CommonComponentParts<Self>,
    user_uidnumber_assign: bool,
    user_uidnumber_start: String,
    user_uidnumber_max: String,
    user_gidnumber_assign: bool,
    user_gidnumber_start: String,
    user_loginshell_assign: bool,
    user_loginshell_default: String,
    user_homedirectory_assign: bool,
    user_homedirectory_prefix: String,
    group_gidnumber_assign: bool,
    group_gidnumber_start: String,
    group_gidnumber_max: String,

    // saved states for button logic and pending-save behavior
    saved_user_uidnumber_assign: bool,
    saved_user_gidnumber_assign: bool,
    saved_user_loginshell_assign: bool,
    saved_user_homedirectory_assign: bool,
    saved_group_gidnumber_assign: bool,

    config_changed: bool,
    loading: bool,
    // Confirmation modal
    pending_reassign: Option<ReassignAction>,
    // local status badge
    status: String,
    status_class: String,
}

const EXISTING_TIP: &str = "Reassign and Remove change every existing entry at once. Save the \
    config first; they ask before they run.";

impl PosixOptions {
    /// An edit not saved yet: the badge says so until the next thing happens.
    fn mark_changed(&mut self) {
        self.config_changed = true;
        self.status = "Unsaved changes".to_string();
        self.status_class = "bg-warning text-dark".to_string();
    }
}

const ON_DISK: &str = "Files on disk keep the old numbers, so they no longer match their owners.";

#[derive(Clone, PartialEq)]
enum ReassignAction {
    UserUidNumbers,
    UserGidNumbers,
    UserLoginShells,
    UserHomeDirectories,
    GroupGidNumbers,
}

pub enum Msg {
    LoadConfig,
    ConfigResponse(Result<get_posix_config::ResponseData>),
    UpdateUserUidAssign(bool),
    UpdateUserUidStart(String),
    UpdateUserUidMax(String),
    UpdateUserGidAssign(bool),
    UpdateUserGidStart(String),
    UpdateUserLoginShellAssign(bool),
    UpdateUserLoginShellDefault(String),
    UpdateUserHomeAssign(bool),
    UpdateUserHomePrefix(String),
    UpdateGroupGidAssign(bool),
    UpdateGroupGidStart(String),
    UpdateGroupGidMax(String),
    SaveConfig,
    SaveResponse(Result<set_posix_config::ResponseData>),
    ReassignUserUidNumbers,
    ReassignUserGidNumbers,
    ReassignUserLoginShells,
    ReassignUserHomeDirectories,
    ReassignGroupGidNumbers,
    ConfirmReassign,
    CancelReassign,
    ReassignResponse(Result<()>),
}

impl CommonComponent<PosixOptions> for PosixOptions {
    fn handle_msg(&mut self, ctx: &Context<Self>, msg: Self::Message) -> Result<bool> {
        match msg {
            Msg::LoadConfig => {
                let vars = get_posix_config::Variables {};
                self.common.call_graphql::<GetPosixConfig, _>(
                    ctx,
                    vars,
                    Msg::ConfigResponse,
                    "Failed to load POSIX config",
                );
                self.loading = true;
                self.status = "Loading POSIX config...".to_string();
                self.status_class = "bg-info".to_string();
                Ok(false)
            }
            Msg::ConfigResponse(Ok(data)) => {
                let cfg = data.posix_settings;

                self.user_uidnumber_assign = cfg.user_uidnumber_assign;
                self.saved_user_uidnumber_assign = cfg.user_uidnumber_assign;
                self.user_uidnumber_start = if cfg.user_uidnumber_assign {
                    cfg.user_uidnumber_start.to_string()
                } else {
                    "".to_string()
                };
                self.user_uidnumber_max = if cfg.user_uidnumber_assign {
                    cfg.user_uidnumber_max.to_string()
                } else {
                    "".to_string()
                };

                self.user_gidnumber_assign = cfg.user_gidnumber_assign;
                self.saved_user_gidnumber_assign = cfg.user_gidnumber_assign;
                self.user_gidnumber_start = if cfg.user_gidnumber_assign {
                    cfg.user_gidnumber_start.to_string()
                } else {
                    "".to_string()
                };

                self.user_loginshell_assign = cfg.user_loginshell_assign;
                self.saved_user_loginshell_assign = cfg.user_loginshell_assign;
                self.user_loginshell_default = if cfg.user_loginshell_assign {
                    cfg.user_loginshell_default
                } else {
                    "".to_string()
                };

                self.user_homedirectory_assign = cfg.user_homedirectory_assign;
                self.saved_user_homedirectory_assign = cfg.user_homedirectory_assign;
                self.user_homedirectory_prefix = if cfg.user_homedirectory_assign {
                    cfg.user_homedirectory_prefix
                } else {
                    "".to_string()
                };

                self.group_gidnumber_assign = cfg.group_gidnumber_assign;
                self.saved_group_gidnumber_assign = cfg.group_gidnumber_assign;
                self.group_gidnumber_start = if cfg.group_gidnumber_assign {
                    cfg.group_gidnumber_start.to_string()
                } else {
                    "".to_string()
                };
                self.group_gidnumber_max = if cfg.group_gidnumber_assign {
                    cfg.group_gidnumber_max.to_string()
                } else {
                    "".to_string()
                };

                self.loading = false;
                self.config_changed = false;
                self.status = "POSIX config loaded".to_string();
                self.status_class = "bg-success".to_string();
                ctx.props().on_status_update.emit(self.status.clone());
                Ok(true)
            }
            Msg::ConfigResponse(Err(e)) => {
                self.loading = false;
                self.status = format!("POSIX config failure: {}", e);
                self.status_class = "bg-danger".to_string();
                ctx.props().on_status_update.emit(self.status.clone());
                Ok(true)
            }

            // Update handlers
            Msg::UpdateUserUidAssign(v) => {
                self.user_uidnumber_assign = v;
                if !v {
                    self.user_uidnumber_start = "".to_string();
                    self.user_uidnumber_max = "".to_string();
                }
                self.mark_changed();
                Ok(true)
            }
            Msg::UpdateUserUidStart(s) => {
                self.user_uidnumber_start = s;
                self.mark_changed();
                Ok(true)
            }
            Msg::UpdateUserUidMax(s) => {
                self.user_uidnumber_max = s;
                self.mark_changed();
                Ok(true)
            }
            Msg::UpdateUserGidAssign(v) => {
                self.user_gidnumber_assign = v;
                if !v {
                    self.user_gidnumber_start = "".to_string();
                }
                self.mark_changed();
                Ok(true)
            }
            Msg::UpdateUserGidStart(s) => {
                self.user_gidnumber_start = s;
                self.mark_changed();
                Ok(true)
            }
            Msg::UpdateUserLoginShellAssign(v) => {
                self.user_loginshell_assign = v;
                if !v {
                    self.user_loginshell_default = "".to_string();
                }
                self.mark_changed();
                Ok(true)
            }
            Msg::UpdateUserLoginShellDefault(s) => {
                self.user_loginshell_default = s;
                self.mark_changed();
                Ok(true)
            }
            Msg::UpdateUserHomeAssign(v) => {
                self.user_homedirectory_assign = v;
                if !v {
                    self.user_homedirectory_prefix = "".to_string();
                }
                self.mark_changed();
                Ok(true)
            }
            Msg::UpdateUserHomePrefix(s) => {
                self.user_homedirectory_prefix = s;
                self.mark_changed();
                Ok(true)
            }
            Msg::UpdateGroupGidAssign(v) => {
                self.group_gidnumber_assign = v;
                if !v {
                    self.group_gidnumber_start = "".to_string();
                    self.group_gidnumber_max = "".to_string();
                }
                self.mark_changed();
                Ok(true)
            }
            Msg::UpdateGroupGidStart(s) => {
                self.group_gidnumber_start = s;
                self.mark_changed();
                Ok(true)
            }
            Msg::UpdateGroupGidMax(s) => {
                self.group_gidnumber_max = s;
                self.mark_changed();
                Ok(true)
            }

            Msg::SaveConfig => {
                let input = set_posix_config::PosixSettingsInput {
                    user_uidnumber_assign: self.user_uidnumber_assign,
                    user_uidnumber_start: self.user_uidnumber_start.parse().unwrap_or(3000),
                    user_uidnumber_max: self.user_uidnumber_max.parse().unwrap_or(60000),
                    user_gidnumber_assign: self.user_gidnumber_assign,
                    user_gidnumber_start: self.user_gidnumber_start.parse().unwrap_or(3000),
                    user_loginshell_assign: self.user_loginshell_assign,
                    user_loginshell_default: self.user_loginshell_default.clone(),
                    user_homedirectory_assign: self.user_homedirectory_assign,
                    user_homedirectory_prefix: self.user_homedirectory_prefix.clone(),
                    group_gidnumber_assign: self.group_gidnumber_assign,
                    group_gidnumber_start: self.group_gidnumber_start.parse().unwrap_or(3000),
                    group_gidnumber_max: self.group_gidnumber_max.parse().unwrap_or(60000),
                };
                let vars = set_posix_config::Variables { input };
                self.common.call_graphql::<SetPosixConfig, _>(
                    ctx,
                    vars,
                    Msg::SaveResponse,
                    "Save POSIX config failure",
                );
                self.status = "Saving...".to_string();
                self.status_class = "bg-info".to_string();
                Ok(false)
            }
            Msg::SaveResponse(Ok(data)) => {
                // sync saved states to current after successful save
                self.saved_user_uidnumber_assign = self.user_uidnumber_assign;
                self.saved_user_gidnumber_assign = self.user_gidnumber_assign;
                self.saved_user_loginshell_assign = self.user_loginshell_assign;
                self.saved_user_homedirectory_assign = self.user_homedirectory_assign;
                self.saved_group_gidnumber_assign = self.group_gidnumber_assign;

                self.config_changed = false;
                let warnings = data.set_posix_settings.warnings;
                (self.status, self.status_class) = match warnings.is_empty() {
                    true => ("POSIX config saved".to_string(), "bg-success".to_string()),
                    false => (
                        format!("POSIX config saved. {}", warnings.join(". ")),
                        "bg-warning".to_string(),
                    ),
                };
                ctx.props().on_status_update.emit(self.status.clone());
                Ok(true)
            }
            Msg::SaveResponse(Err(e)) => {
                self.status = format!("Failed: {}", e);
                self.status_class = "bg-danger".to_string();
                ctx.props().on_status_update.emit(self.status.clone());
                Ok(true)
            }

            // Reassign buttons open the confirmation modal
            Msg::ReassignUserUidNumbers => {
                self.pending_reassign = Some(ReassignAction::UserUidNumbers);
                Ok(true)
            }
            Msg::ReassignUserGidNumbers => {
                self.pending_reassign = Some(ReassignAction::UserGidNumbers);
                Ok(true)
            }
            Msg::ReassignUserLoginShells => {
                self.pending_reassign = Some(ReassignAction::UserLoginShells);
                Ok(true)
            }
            Msg::ReassignUserHomeDirectories => {
                self.pending_reassign = Some(ReassignAction::UserHomeDirectories);
                Ok(true)
            }
            Msg::ReassignGroupGidNumbers => {
                self.pending_reassign = Some(ReassignAction::GroupGidNumbers);
                Ok(true)
            }

            Msg::ConfirmReassign => {
                if let Some(action) = self.pending_reassign.take() {
                    match action {
                        ReassignAction::UserUidNumbers => {
                            let vars = reassign_user_uid_numbers::Variables {};
                            self.common.call_graphql::<ReassignUserUidNumbers, _>(
                                ctx,
                                vars,
                                |r| Msg::ReassignResponse(r.map(|_| ())),
                                "Reassign user uidNumbers failure",
                            );
                        }
                        ReassignAction::UserGidNumbers => {
                            let vars = reassign_user_gid_numbers::Variables {};
                            self.common.call_graphql::<ReassignUserGidNumbers, _>(
                                ctx,
                                vars,
                                |r| Msg::ReassignResponse(r.map(|_| ())),
                                "Reassign user gidNumbers failure",
                            );
                        }
                        ReassignAction::UserLoginShells => {
                            let vars = reassign_user_login_shells::Variables {};
                            self.common.call_graphql::<ReassignUserLoginShells, _>(
                                ctx,
                                vars,
                                |r| Msg::ReassignResponse(r.map(|_| ())),
                                "Reassign user loginShells failure",
                            );
                        }
                        ReassignAction::UserHomeDirectories => {
                            let vars = reassign_user_home_directories::Variables {};
                            self.common.call_graphql::<ReassignUserHomeDirectories, _>(
                                ctx,
                                vars,
                                |r| Msg::ReassignResponse(r.map(|_| ())),
                                "Reassign user homeDirectories failure",
                            );
                        }
                        ReassignAction::GroupGidNumbers => {
                            let vars = reassign_gid_numbers::Variables {};
                            self.common.call_graphql::<ReassignGidNumbers, _>(
                                ctx,
                                vars,
                                |r| Msg::ReassignResponse(r.map(|_| ())),
                                "Reassign group gidNumbers failure",
                            );
                        }
                    }
                    self.status = "Reassigning...".to_string();
                    self.status_class = "bg-info".to_string();
                }
                Ok(false)
            }
            Msg::CancelReassign => {
                self.pending_reassign = None;
                Ok(true)
            }

            Msg::ReassignResponse(Ok(_)) => {
                self.status = "Reassign completed".to_string();
                self.status_class = "bg-success".to_string();
                ctx.props().on_status_update.emit(self.status.clone());
                Ok(true)
            }
            Msg::ReassignResponse(Err(e)) => {
                self.status = format!("Reassign failed: {}", e);
                self.status_class = "bg-danger".to_string();
                ctx.props().on_status_update.emit(self.status.clone());
                Ok(true)
            }
        }
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for PosixOptions {
    type Message = Msg;
    type Properties = PosixOptionsProps;

    fn create(ctx: &Context<Self>) -> Self {
        ctx.link().send_message(Msg::LoadConfig);
        Self {
            common: CommonComponentParts::<Self>::create(),
            user_uidnumber_assign: false,
            user_uidnumber_start: "3000".to_string(),
            user_uidnumber_max: "60000".to_string(),
            user_gidnumber_assign: false,
            user_gidnumber_start: "3000".to_string(),
            user_loginshell_assign: false,
            user_loginshell_default: "/bin/bash".to_string(),
            user_homedirectory_assign: false,
            user_homedirectory_prefix: "/home".to_string(),
            group_gidnumber_assign: false,
            group_gidnumber_start: "3000".to_string(),
            group_gidnumber_max: "60000".to_string(),

            saved_user_uidnumber_assign: false,
            saved_user_gidnumber_assign: false,
            saved_user_loginshell_assign: false,
            saved_user_homedirectory_assign: false,
            saved_group_gidnumber_assign: false,

            config_changed: false,
            loading: true,
            pending_reassign: None,
            status: "Loading POSIX config...".to_string(),
            status_class: "bg-info".to_string(),
        }
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        self.handle_msg(ctx, msg).unwrap_or(false)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();

        // Callbacks
        let on_user_uid_assign = link.callback(|e: Event| {
            let checked = input_checked(&e);
            Msg::UpdateUserUidAssign(checked)
        });
        let on_user_uid_start =
            link.callback(|e: InputEvent| Msg::UpdateUserUidStart(input_value(&e)));
        let on_user_uid_max = link.callback(|e: InputEvent| Msg::UpdateUserUidMax(input_value(&e)));
        let on_user_gid_assign = link.callback(|e: Event| {
            let checked = input_checked(&e);
            Msg::UpdateUserGidAssign(checked)
        });
        let on_user_gid_start =
            link.callback(|e: InputEvent| Msg::UpdateUserGidStart(input_value(&e)));
        let on_user_loginshell_assign = link.callback(|e: Event| {
            let checked = input_checked(&e);
            Msg::UpdateUserLoginShellAssign(checked)
        });
        let on_user_loginshell_default =
            link.callback(|e: InputEvent| Msg::UpdateUserLoginShellDefault(input_value(&e)));
        let on_user_home_assign = link.callback(|e: Event| {
            let checked = input_checked(&e);
            Msg::UpdateUserHomeAssign(checked)
        });
        let on_user_home_prefix =
            link.callback(|e: InputEvent| Msg::UpdateUserHomePrefix(input_value(&e)));
        let on_group_gid_assign = link.callback(|e: Event| {
            let checked = input_checked(&e);
            Msg::UpdateGroupGidAssign(checked)
        });
        let on_group_gid_start =
            link.callback(|e: InputEvent| Msg::UpdateGroupGidStart(input_value(&e)));
        let on_group_gid_max =
            link.callback(|e: InputEvent| Msg::UpdateGroupGidMax(input_value(&e)));

        let on_reassign_user_uid = link.callback(|_| Msg::ReassignUserUidNumbers);
        let on_reassign_user_gid = link.callback(|_| Msg::ReassignUserGidNumbers);
        let on_reassign_user_loginshell = link.callback(|_| Msg::ReassignUserLoginShells);
        let on_reassign_user_home = link.callback(|_| Msg::ReassignUserHomeDirectories);
        let on_reassign_group_gid = link.callback(|_| Msg::ReassignGroupGidNumbers);

        let on_save = link.callback(|_| Msg::SaveConfig);

        let save_disabled = self.loading || !self.config_changed;
        let loading = self.loading;

        // One row of the table: the switch, the attribute and who gets it, the value for new
        // entries, and the button that changes every existing entry once the switch is saved.
        let row = |id: &'static str,
                   attribute: &'static str,
                   applies_to: &'static str,
                   tip: &'static str,
                   (assign, saved): (bool, bool),
                   on_assign: Callback<Event>,
                   inputs: Html,
                   on_reassign: Callback<MouseEvent>| {
            html! {
              <tr>
                <td>
                  <div class="form-check form-switch mb-0">
                    <input type="checkbox" class="form-check-input" id={id} checked={assign}
                      onchange={on_assign} disabled={loading} />
                  </div>
                </td>
                <td>
                  <label for={id}><strong>{attribute}</strong></label>
                  <InfoTip text={tip} />
                </td>
                <td>{applies_to}</td>
                <td>
                  <div class="d-flex align-items-center gap-2" style="width: 230px">{inputs}</div>
                </td>
                <td class="text-end">
                  <button type="button" onclick={on_reassign} class="btn btn-warning btn-sm"
                    style="width: 84px" disabled={loading || assign != saved}>
                    { if assign { "Reassign" } else { "Remove" } }
                  </button>
                </td>
              </tr>
            }
        };
        let number = |value: &str, on_input: Callback<InputEvent>, assign: bool| {
            html! {
              <input type="number" class="form-control form-control-sm" style="flex: 1; min-width: 0"
                value={value.to_owned()} oninput={on_input} min="3000" max="60000"
                disabled={loading || !assign} />
            }
        };
        let text = |value: &str, on_input: Callback<InputEvent>, assign: bool| {
            html! {
              <input type="text" class="form-control form-control-sm" style="flex: 1; min-width: 0"
                value={value.to_owned()} oninput={on_input} disabled={loading || !assign} />
            }
        };
        let to = html! { <span class="text-muted small">{ "to" }</span> };

        html! {
            <div>
                        <div class="table-responsive">
                          <table class="table table-hover align-middle">
                            <thead>
                              <tr>
                                <th class="fw-bold fs-8" style="width: 80px">{ "Assign" }</th>
                                <th class="fw-bold fs-8">{ "Attribute" }</th>
                                <th class="fw-bold fs-8">{ "Applies to" }</th>
                                <th class="fw-bold fs-8">{ "Value for new entries" }</th>
                                <th class="fw-bold fs-8 text-end">
                                  { "Existing entries" }
                                  <InfoTip text={EXISTING_TIP} />
                                </th>
                              </tr>
                            </thead>
                            <tbody>
                              { row(
                                  "posix-user-uid", "uidNumber", "Users",
                                  "New users get the next free number in this range.",
                                  (self.user_uidnumber_assign, self.saved_user_uidnumber_assign),
                                  on_user_uid_assign,
                                  html! { <>
                                    { number(&self.user_uidnumber_start, on_user_uid_start, self.user_uidnumber_assign) }
                                    { to.clone() }
                                    { number(&self.user_uidnumber_max, on_user_uid_max, self.user_uidnumber_assign) }
                                  </> },
                                  on_reassign_user_uid,
                              ) }
                              { row(
                                  "posix-user-gid", "gidNumber", "Users",
                                  "New users get this number as their primary group.",
                                  (self.user_gidnumber_assign, self.saved_user_gidnumber_assign),
                                  on_user_gid_assign,
                                  number(&self.user_gidnumber_start, on_user_gid_start, self.user_gidnumber_assign),
                                  on_reassign_user_gid,
                              ) }
                              { row(
                                  "posix-user-shell", "loginShell", "Users",
                                  "New users get this shell.",
                                  (self.user_loginshell_assign, self.saved_user_loginshell_assign),
                                  on_user_loginshell_assign,
                                  text(&self.user_loginshell_default, on_user_loginshell_default, self.user_loginshell_assign),
                                  on_reassign_user_loginshell,
                              ) }
                              { row(
                                  "posix-user-home", "homeDirectory", "Users",
                                  "New users get a home directory under this prefix.",
                                  (self.user_homedirectory_assign, self.saved_user_homedirectory_assign),
                                  on_user_home_assign,
                                  text(&self.user_homedirectory_prefix, on_user_home_prefix, self.user_homedirectory_assign),
                                  on_reassign_user_home,
                              ) }
                              { row(
                                  "posix-group-gid", "gidNumber", "Groups",
                                  "New groups get the next free number in this range.",
                                  (self.group_gidnumber_assign, self.saved_group_gidnumber_assign),
                                  on_group_gid_assign,
                                  html! { <>
                                    { number(&self.group_gidnumber_start, on_group_gid_start, self.group_gidnumber_assign) }
                                    { to }
                                    { number(&self.group_gidnumber_max, on_group_gid_max, self.group_gidnumber_assign) }
                                  </> },
                                  on_reassign_group_gid,
                              ) }
                            </tbody>
                          </table>
                        </div>
                        <div class="row justify-content-start align-items-center mt-3">
                          <div class="col-auto">
                            <button type="button" onclick={on_save} class="btn btn-success" disabled={save_disabled}>
                              <i class="bi-check-circle me-2" aria-hidden="true"></i>
                              { "Save POSIX Config" }
                            </button>
                          </div>
                          <div class="col-auto">
                            <span class={format!("badge text-wrap text-start {}", self.status_class)}>{ &self.status }</span>
                          </div>
                        </div>

                        // Confirmation modal
                        { if let Some(action) = &self.pending_reassign {
                            let message = match action {
                                ReassignAction::UserUidNumbers => format!("This will reassign all user uidNumbers using the configured range. {ON_DISK}"),
                                ReassignAction::UserGidNumbers => format!("This will reassign all user gidNumbers using the configured value. {ON_DISK}"),
                                ReassignAction::UserLoginShells => "This will reassign the loginShell to every user.".to_string(),
                                ReassignAction::UserHomeDirectories => "This will reassign the homeDirectory to every user.".to_string(),
                                ReassignAction::GroupGidNumbers => format!("This will reassign the gidNumber of every group, KLLDAP's own included, using the configured range. {ON_DISK}"),
                            };
                            html! {
                                <div class="modal fade show" style="display: block; background: rgba(0,0,0,0.5);" tabindex="-1">
                                    <div class="modal-dialog">
                                        <div class="modal-content">
                                            <div class="modal-header">
                                                <h5 class="modal-title">{ "Confirm Reassign" }</h5>
                                                <button type="button" class="btn-close" onclick={link.callback(|_| Msg::CancelReassign)}></button>
                                            </div>
                                            <div class="modal-body">
                                                <p>{ message }</p>
                                                <p class="text-danger fw-bold">{ "This action affects the entire database and cannot be undone." }</p>
                                            </div>
                                            <div class="modal-footer">
                                                <button type="button" class="btn btn-secondary" onclick={link.callback(|_| Msg::CancelReassign)}>{ "Cancel" }</button>
                                                <button type="button" class="btn btn-warning" onclick={link.callback(|_| Msg::ConfirmReassign)}>{ "Confirm Reassign" }</button>
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            }
                        } else { html! {} }}
            </div>
        }
    }
}
