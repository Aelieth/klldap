use crate::components::fragments::attribute_order::attribute_priority;
use crate::infra::opaque::{
    begin_registration, finish_registration, new_user_password_at_the_floor,
    new_user_password_refusal, registration_started, signed_in_key,
};
use crate::infra::queries::{
    GetPosixConfig, GetUserAttributesSchema, ListOusQuery, get_posix_config,
    get_user_attributes_schema, list_ous_query,
};
use crate::{
    components::{
        delete_user::{DeleteUserQuery, delete_user_query},
        form::{
            attribute_input::{ListAttributeInput, SingleAttributeInput},
            field::Field,
            submit::Submit,
        },
        kerberos_switch::{KerberosSwitch, sync_locked},
        ou_dropdown::OuPicker,
        ou_tree::disabled_ous_for_users,
        policy_workbench::{GetEffectivePolicyItems, get_effective_policy_items},
        router::AppRoute,
    },
    infra::{
        api::HostService,
        common_component::{CommonComponent, CommonComponentParts},
        encrypt::{KeyNotBound, SealTo, check_kerberos_envelope},
        form_utils::{EmailIsRequired, GraphQlAttributeSchema, IsAdmin, read_all_form_attributes},
    },
};
use anyhow::{Result, anyhow, bail};
use graphql_client::GraphQLQuery;
use lldap_auth::{PASSWORD_MIN_LENGTH, opaque, registration, zeroize::Zeroizing};
use validator::ValidationError;
use validator_derive::Validate;
use yew::Context as YewContext;
use yew::prelude::*;
use yew_form_derive::Model;
use yew_router::{prelude::History, scope_ext::RouterScopeExt};

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/create_user.graphql",
    response_derives = "Debug,Clone",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct CreateUser;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_kerberos_info.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct GetKerberosInfo;

use create_user::AttributeValueInput as GraphQLAttributeValue;

pub type Attribute = get_user_attributes_schema::GetUserAttributesSchemaSchemaUserSchemaAttributes;
type EffectiveItem = get_effective_policy_items::GetEffectivePolicyItemsEffectivePolicyItems;

impl From<&Attribute> for GraphQlAttributeSchema {
    fn from(attr: &Attribute) -> Self {
        Self {
            name: attr.name.clone(),
            is_list: attr.is_list,
            is_readonly: attr.is_readonly,
            is_editable: attr.is_editable,
        }
    }
}

pub struct CreateUserForm {
    common: CommonComponentParts<Self>,
    form: yew_form::Form<CreateUserModel>,
    attributes_schema: Option<Vec<Attribute>>,
    form_ref: NodeRef,
    user_id: Option<String>,
    opaque_data: Option<opaque::client::registration::ClientRegistration>,
    kerberossync_enabled: bool,
    kerberos_enabled: Option<bool>,
    sync_locked: bool,
    selected_ou: String,
    ou_minimum: OuMinimum,
    ous: Vec<String>,
    // POSIX auto-assign flags
    posix_config_loaded: bool,
    user_uidnumber_assign: bool,
    user_gidnumber_assign: bool,
    user_loginshell_assign: bool,
    user_homedirectory_assign: bool,
}

/// The chosen OU's password minimum, as the page last read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OuMinimum {
    Reading,
    Known(usize),
    Unreadable,
}

#[derive(Model, Validate, PartialEq, Eq, Clone, Default)]
pub struct CreateUserModel {
    #[validate(custom(function = "validate_username"))]
    username: String,
    #[validate(custom(function = "new_user_password_at_the_floor"))]
    password: String,
    #[validate(must_match(other = "password", message = "Passwords must match"))]
    confirm_password: String,
}

pub enum Msg {
    Update,
    ListAttributesResponse(Result<get_user_attributes_schema::ResponseData>),
    ListOusResponse(Result<list_ous_query::ResponseData>),
    PosixConfigResponse(Result<get_posix_config::ResponseData>),
    KerberosInfoResponse(Result<get_kerberos_info::ResponseData>),
    SubmitForm,
    CreateUserResponse(Result<create_user::ResponseData>),
    SuccessfulCreation,
    RegistrationStartResponse(Result<Box<registration::ServerRegistrationStart>>),
    RegistrationFinishResponse(Result<()>),
    /// The new user's id, why its password stopped, and the delete's answer.
    CreateUndone(String, String, Result<delete_user_query::ResponseData>),
    ToggleKerberosSync(bool),
    OuChanged(String),
    EffectivePolicyResponse(String, Result<get_effective_policy_items::ResponseData>),
}

impl CommonComponent<CreateUserForm> for CreateUserForm {
    fn handle_msg(
        &mut self,
        ctx: &YewContext<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        use anyhow::Context;
        match msg {
            Msg::Update => Ok(true),
            Msg::ListAttributesResponse(schema) => {
                self.attributes_schema = Some(schema?.schema.user_schema.attributes);
                self.common.call_graphql::<GetPosixConfig, _>(
                    ctx,
                    get_posix_config::Variables {},
                    Msg::PosixConfigResponse,
                    "Error trying to fetch POSIX config",
                );
                Ok(true)
            }
            Msg::ListOusResponse(ous) => {
                self.ous = ous?.list_ous;
                Ok(true)
            }
            Msg::PosixConfigResponse(Ok(data)) => {
                let cfg = data.posix_settings;
                self.user_uidnumber_assign = cfg.user_uidnumber_assign;
                self.user_gidnumber_assign = cfg.user_gidnumber_assign;
                self.user_loginshell_assign = cfg.user_loginshell_assign;
                self.user_homedirectory_assign = cfg.user_homedirectory_assign;
                self.posix_config_loaded = true;
                Ok(true)
            }
            Msg::PosixConfigResponse(Err(_)) => {
                // Default to no auto-assign on error
                self.posix_config_loaded = true;
                Ok(true)
            }
            Msg::KerberosInfoResponse(info) => {
                let info = info.map(|data| data.kerberos_info);
                self.sync_locked = info.as_ref().is_ok_and(|info| sync_locked(&info.state));
                let enabled = info.map(|info| info.enabled);
                self.kerberos_enabled = Some(enabled.unwrap_or(true));
                Ok(true)
            }
            Msg::ToggleKerberosSync(enabled) => {
                self.kerberossync_enabled = enabled;
                Ok(true)
            }
            Msg::OuChanged(ou) => {
                self.selected_ou = ou;
                self.read_ou_minimum(ctx);
                Ok(true)
            }
            Msg::EffectivePolicyResponse(ou, response) => {
                // An answer for an OU no longer chosen is dropped.
                if ou == self.selected_ou {
                    let items = response.ok().map(|data| data.effective_policy_items);
                    self.ou_minimum = match items.as_deref().and_then(ou_password_minimum) {
                        Some(min) => OuMinimum::Known(min),
                        None => OuMinimum::Unreadable,
                    };
                }
                Ok(true)
            }
            Msg::SubmitForm => {
                if !self.form.validate() {
                    bail!("Check the form for errors");
                }
                let OuMinimum::Known(min) = self.ou_minimum else {
                    bail!(OU_RULES_UNREADABLE);
                };
                self.user_id = None;
                self.opaque_data = None;

                let model = self.form.model();
                if let Some(refused) = new_user_password_refusal(&model.password, min) {
                    bail!("{refused}");
                }
                let sync = sent_sync(
                    self.kerberos_enabled,
                    self.sync_locked,
                    self.kerberossync_enabled,
                );
                if sync == Some(true) {
                    check_kerberos_envelope(&model.password)?;
                    // Before createUser: a page that holds no bound key could not set the password.
                    if signed_in_key().is_none() {
                        return Err(KeyNotBound.into());
                    }
                }

                let all_values = read_all_form_attributes(
                    self.attributes_schema.iter().flatten(),
                    &self.form_ref,
                    IsAdmin(true),
                    EmailIsRequired(true),
                )?;

                let mut attributes = vec![];
                let mut email = None;
                let mut display_name = None;
                let mut first_name = None;
                let mut last_name = None;
                let mut avatar = None;

                for attr in all_values {
                    match attr.name.as_str() {
                        "mail" => {
                            if let Some(v) = attr.values.first() {
                                email = Some(v.clone());
                            }
                        }
                        "displayname" => {
                            if let Some(v) = attr.values.first() {
                                display_name = Some(v.clone());
                            }
                        }
                        "firstname" => {
                            if let Some(v) = attr.values.first() {
                                first_name = Some(v.clone());
                            }
                        }
                        "lastname" => {
                            if let Some(v) = attr.values.first() {
                                last_name = Some(v.clone());
                            }
                        }
                        "avatar" => {
                            if let Some(v) = attr.values.first() {
                                avatar = Some(v.clone());
                            }
                        }
                        _ => attributes.push(GraphQLAttributeValue {
                            name: attr.name,
                            value: attr.values,
                        }),
                    }
                }
                let attributes = create_attributes(attributes, &self.selected_ou, sync);

                let user = create_user::CreateUserInput {
                    id: model.username,
                    display_name,
                    first_name,
                    last_name,
                    avatar,
                    email,
                    attributes: Some(attributes),
                };
                let variables = create_user::Variables { user };
                self.common.call_graphql::<CreateUser, _>(
                    ctx,
                    variables,
                    Msg::CreateUserResponse,
                    "Error trying to create user",
                );
                Ok(true)
            }
            Msg::CreateUserResponse(res) => {
                let user_id = res?.create_user.id;
                self.user_id = Some(user_id.clone());
                let password = Zeroizing::new(self.form.model().password);
                let (state, req) = match begin_registration(&user_id, &password) {
                    Ok(started) => started,
                    Err(e) => return Ok(self.undo_create(ctx, user_id, e.to_string())),
                };
                self.opaque_data = Some(state);
                self.common.call_backend(
                    ctx,
                    HostService::register_start(req),
                    Msg::RegistrationStartResponse,
                );
                Ok(false)
            }
            Msg::RegistrationStartResponse(res) => {
                let user_id = self.user_id.clone().context("Missing registration data")?;
                let res = match registration_started(res) {
                    Ok(res) => res,
                    Err(e) => return Ok(self.undo_create(ctx, user_id, e.to_string())),
                };
                let state = self
                    .opaque_data
                    .take()
                    .context("Missing registration data")?;
                let (password, bound) =
                    (Zeroizing::new(self.form.model().password), signed_in_key());
                // A minimum raised since the page read it, said as the page says it.
                let min = res.password_min_length.map_or(0, |min| min as usize);
                if let Some(cause) = new_user_password_refusal(&password, min) {
                    return Ok(self.undo_create(ctx, user_id, cause));
                }
                let seal_to = SealTo::Bound(bound.as_deref());
                let req = match finish_registration(state, &user_id, &password, *res, seal_to) {
                    Ok(req) => req,
                    Err(e) => return Ok(self.undo_create(ctx, user_id, format!("{e:#}"))),
                };
                self.common.call_backend(
                    ctx,
                    HostService::register_finish(req),
                    Msg::RegistrationFinishResponse,
                );
                Ok(false)
            }
            Msg::RegistrationFinishResponse(response) => {
                let user_id = self
                    .user_id
                    .as_deref()
                    .context("Missing registration data")?;
                response.map_err(|_| password_may_be_unset(user_id))?;
                self.handle_msg(ctx, Msg::SuccessfulCreation)
            }
            Msg::CreateUndone(user_id, cause, response) => Err(match response {
                Ok(_) => not_created(&user_id, &cause),
                Err(_) => created_without_password(&user_id),
            }),
            Msg::SuccessfulCreation => {
                ctx.link().history().unwrap().push(AppRoute::ListUsers);
                Ok(true)
            }
        }
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

#[derive(Properties, PartialEq, Clone, Default)]
pub struct CreateUserProps {
    #[prop_or_default]
    pub domain: Option<String>,
}

impl Component for CreateUserForm {
    type Message = Msg;
    type Properties = CreateUserProps;

    fn create(_: &YewContext<Self>) -> Self {
        CreateUserForm {
            common: CommonComponentParts::<Self>::create(),
            form: yew_form::Form::<CreateUserModel>::new(CreateUserModel::default()),
            attributes_schema: None,
            form_ref: NodeRef::default(),
            user_id: None,
            opaque_data: None,
            kerberossync_enabled: true,
            kerberos_enabled: None,
            sync_locked: false,
            selected_ou: "people".to_string(),
            ou_minimum: OuMinimum::Reading,
            ous: vec!["people".to_string()],
            posix_config_loaded: false,
            user_uidnumber_assign: false,
            user_gidnumber_assign: false,
            user_loginshell_assign: false,
            user_homedirectory_assign: false,
        }
    }

    fn update(&mut self, ctx: &YewContext<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &YewContext<Self>) -> Html {
        let link = ctx.link();
        let Some(attrs) = self
            .attributes_schema
            .as_ref()
            .filter(|_| self.posix_config_loaded && self.kerberos_enabled.is_some())
        else {
            return html! { <div>{"Loading schema and POSIX config..."}</div> };
        };

        let should_show = |a: &Attribute| !a.is_readonly && a.name != "kerberossync";

        let mut visible_attrs: Vec<&Attribute> = attrs.iter().filter(|a| should_show(a)).collect();
        visible_attrs.sort_by_key(|a| attribute_priority(&a.name));
        let waiting = !matches!(self.ou_minimum, OuMinimum::Known(_));

        html! {
            <div class="row justify-content-center">
            <form class="form py-3" ref={self.form_ref.clone()}>
            <div class="row mb-3">
            <h5 class="fw-bold">{"Create a user"}</h5>
            </div>
            <Field<CreateUserModel>
            form={&self.form}
            required=true
            label="User name"
            field_name="username"
            oninput={link.callback(|_| Msg::Update)} />

            { visible_attrs.iter()
                .map(|&a| get_custom_attribute_input(
                    a,
                    self.user_uidnumber_assign,
                    self.user_gidnumber_assign,
                    self.user_loginshell_assign,
                    self.user_homedirectory_assign
                ))
                .collect::<Vec<Html>>() }

                { if self.kerberos_enabled == Some(true) {
                    html! {
                        <KerberosSwitch
                        enabled={self.kerberossync_enabled && !self.sync_locked}
                        on_toggle={link.callback(Msg::ToggleKerberosSync)}
                        show_banner={false}
                        locked={self.sync_locked}
                        />
                    }
                } else { html! {} }}

                <div class="mb-3 row">
                <label class="form-label col-4 col-form-label">{"Organizational Unit :"}
                <button data-bs-placement="right" title="user_ou" type="button" class="btn btn-sm btn-link" aria-label="User OU Info">
                <i aria-label="Info" class="bi bi-info-circle"></i>
                </button>
                </label>
                <div class="col-8">
                <OuPicker
                ous={self.ous.clone()}
                domain={ctx.props().domain.clone()}
                current={self.selected_ou.clone()}
                off={disabled_ous_for_users()}
                full_width=true
                on_pick={link.callback(Msg::OuChanged)} />
                </div>
                </div>

                <Field<CreateUserModel>
                form={&self.form}
                label="Password"
                field_name="password"
                input_type="password"
                autocomplete="new-password"
                oninput={link.callback(|_| Msg::Update)} />
                <Field<CreateUserModel>
                form={&self.form}
                label="Confirm password"
                field_name="confirm_password"
                input_type="password"
                autocomplete="new-password"
                oninput={link.callback(|_| Msg::Update)} />

                <Submit
                disabled={self.common.is_task_running() || waiting}
                onclick={link.callback(|e: MouseEvent| {e.prevent_default(); Msg::SubmitForm})} />
                </form>

                { if let Some(e) = &self.common.error {
                    html! { <div class="alert alert-danger mt-3">{e.to_string()}</div> }
                } else if self.ou_minimum == OuMinimum::Unreadable {
                    html! { <div class="alert alert-danger mt-3">{OU_RULES_UNREADABLE}</div> }
                } else { html! {} }}
                </div>
        }
    }

    fn rendered(&mut self, ctx: &YewContext<Self>, first_render: bool) {
        if first_render {
            self.common.call_graphql::<GetUserAttributesSchema, _>(
                ctx,
                get_user_attributes_schema::Variables {},
                Msg::ListAttributesResponse,
                "Error trying to fetch user schema",
            );

            self.common.call_graphql::<ListOusQuery, _>(
                ctx,
                list_ous_query::Variables {},
                Msg::ListOusResponse,
                "Error trying to fetch OUs",
            );

            self.common.call_graphql::<GetKerberosInfo, _>(
                ctx,
                get_kerberos_info::Variables {},
                Msg::KerberosInfoResponse,
                "Error trying to fetch the Kerberos configuration",
            );
            self.read_ou_minimum(ctx);
        }
    }
}

impl CreateUserForm {
    fn read_ou_minimum(&mut self, ctx: &YewContext<Self>) {
        self.ou_minimum = OuMinimum::Reading;
        let ou = self.selected_ou.clone();
        self.common.call_graphql::<GetEffectivePolicyItems, _>(
            ctx,
            get_effective_policy_items::Variables { ou: ou.clone() },
            move |response| Msg::EffectivePolicyResponse(ou.clone(), response),
            "Could not read this OU's password rules",
        );
    }

    /// The password stopped before its finish was sent: the user just made is deleted again.
    fn undo_create(&mut self, ctx: &YewContext<Self>, user_id: String, cause: String) -> bool {
        self.user_id = None;
        let variables = delete_user_query::Variables {
            user: user_id.clone(),
            confirm: None,
        };
        self.common.call_graphql::<DeleteUserQuery, _>(
            ctx,
            variables,
            move |response| Msg::CreateUndone(user_id.clone(), cause.clone(), response),
            "Could not delete the new user",
        );
        true
    }
}

const MAX_USERNAME_LEN: usize = 128;
const OU_RULES_UNREADABLE: &str = "Could not read this OU's password rules.";

/// The OU's `password-min-length`, or None when the answer carries no number.
fn ou_password_minimum(items: &[EffectiveItem]) -> Option<usize> {
    let item = items
        .iter()
        .find(|item| item.key == "password-min-length")?;
    parse_min_length(&item.value)
}

/// A copy of the server's `PasswordMinLength::parse`: trimmed, held to 8..=128, None if not
/// a whole number.
fn parse_min_length(value: &str) -> Option<usize> {
    let (floor, cap) = (PASSWORD_MIN_LENGTH as i64, 128);
    let value = value.trim();
    let (beyond, digits) = match value.strip_prefix('-') {
        Some(digits) => (floor, digits),
        None => (cap, value.strip_prefix('+').unwrap_or(value)),
    };
    let whole = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    let min = value.parse::<i64>().ok().or(whole.then_some(beyond))?;
    Some(min.clamp(floor, cap) as usize)
}

fn validate_username(username: &str) -> Result<(), ValidationError> {
    let msg = if username.is_empty() {
        "Username is required"
    } else if !username.is_ascii() {
        "Username must use ASCII characters only"
    } else if username.len() > MAX_USERNAME_LEN {
        "Username must be at most 128 characters"
    } else if username.contains('/')
        || username.contains('@')
        || username.chars().any(|c| !c.is_ascii_graphic())
    {
        "Username must not contain '/', '@', spaces or control characters"
    } else if matches!(
        username.to_ascii_lowercase().as_str(),
        "krbtgt" | "kadmin" | "kiprop" | "wellknown"
    ) {
        "This username is reserved; choose another."
    } else {
        return Ok(());
    };
    let mut error = ValidationError::new("username");
    error.message = Some(msg.into());
    Err(error)
}

fn not_created(user_id: &str, cause: &str) -> anyhow::Error {
    anyhow!("User {user_id} was not created: {cause}")
}

fn created_without_password(user_id: &str) -> anyhow::Error {
    anyhow!("User {user_id} was created without a password. Set one on the user's page.")
}

fn password_may_be_unset(user_id: &str) -> anyhow::Error {
    anyhow!(
        "User {user_id} was created, but its password may not be set. Set one on the user's page."
    )
}

/// A locked switch shows Off, and a user is created without sync.
fn sent_sync(kerberos_enabled: Option<bool>, locked: bool, switch: bool) -> Option<bool> {
    (kerberos_enabled != Some(false)).then_some(switch && !locked)
}

fn create_attributes(
    form: Vec<GraphQLAttributeValue>,
    ou: &str,
    sync: Option<bool>,
) -> Vec<GraphQLAttributeValue> {
    let mut attributes: Vec<_> = form
        .into_iter()
        .filter(|attr| !attr.value.is_empty() && attr.name != "kerberossync")
        .collect();
    attributes.push(GraphQLAttributeValue {
        name: "ou".to_string(),
        value: vec![ou.to_owned()],
    });
    attributes.extend(sync.map(|on| GraphQLAttributeValue {
        name: "kerberossync".to_string(),
        value: vec![if on { "1" } else { "0" }.to_string()],
    }));
    attributes
}

fn get_custom_attribute_input(
    attribute_schema: &Attribute,
    user_uidnumber_assign: bool,
    user_gidnumber_assign: bool,
    user_loginshell_assign: bool,
    user_homedirectory_assign: bool,
) -> Html {
    let mail_is_required = attribute_schema.name.as_str() == "mail";

    let name_lower = attribute_schema.name.to_lowercase();
    let auto_assign = match name_lower.as_str() {
        "uidnumber" | "uid_number" => Some(user_uidnumber_assign),
        "gidnumber" | "gid_number" => Some(user_gidnumber_assign),
        "loginshell" | "login_shell" => Some(user_loginshell_assign),
        "homedirectory" | "home_directory" => Some(user_homedirectory_assign),
        _ => None,
    };

    if attribute_schema.is_list {
        html! {
            <ListAttributeInput
            name={attribute_schema.name.clone()}
            attribute_type={attribute_schema.attribute_type}
            required={mail_is_required}
            />
        }
    } else {
        html! {
            <SingleAttributeInput
            name={attribute_schema.name.clone()}
            attribute_type={attribute_schema.attribute_type}
            required={mail_is_required}
            auto_assign={auto_assign}
            />
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::opaque::finish_refusal;

    #[test]
    fn test_username_rule() {
        assert!(validate_username("alice").is_ok());
        for bad in ["", "müller", "a/b", "a b", "KRBTGT"] {
            assert!(validate_username(bad).is_err());
        }
    }

    #[test]
    fn test_the_page_says_why_a_user_was_not_created() {
        let refused_start = |failure: &str| {
            let refused = registration_started::<()>(Err(anyhow!("{failure}")));
            refused.unwrap_err().to_string()
        };
        let rows = [
            (
                refused_start(
                    "Could not start registration: [400 Bad Request]: Bad request: `the password \
                     policy could not be read; try again`",
                ),
                "the password policy could not be read; try again",
            ),
            (
                refused_start("Could not start registration: [500 Internal Server Error]: down"),
                "The password could not be set. Try again.",
            ),
            (
                finish_refusal("Eleven-11ch\0", Some(12)).unwrap(),
                "the password must not contain a NUL character (U+0000)",
            ),
        ];
        for (cause, shown) in rows {
            assert_eq!(
                not_created("bob", &cause).to_string(),
                format!("User bob was not created: {shown}"),
                "{cause}"
            );
        }
        assert_eq!(
            created_without_password("bob").to_string(),
            "User bob was created without a password. Set one on the user's page."
        );
    }

    #[test]
    fn test_a_refused_finish_says_the_user_was_created_and_its_password_may_not_be_set() {
        assert_eq!(
            password_may_be_unset("bob").to_string(),
            "User bob was created, but its password may not be set. Set one on the user's page."
        );
    }

    #[test]
    fn test_the_request_carries_kerberossync_only_where_kerberos_runs() {
        let form = || {
            let attribute = |name: &str, value: &[&str]| GraphQLAttributeValue {
                name: name.to_owned(),
                value: value.iter().map(|v| (*v).to_owned()).collect(),
            };
            vec![
                attribute("uidnumber", &["1001"]),
                attribute("kerberossync", &["1"]),
                attribute("empty", &[]),
            ]
        };
        let rows = [
            (Some(true), false, true, Some("1")),
            (Some(true), false, false, Some("0")),
            (Some(false), false, true, None),
            (Some(false), false, false, None),
            (None, false, true, Some("1")),
            (Some(true), true, true, Some("0")),
        ];
        for (kerberos, locked, switch, sent) in rows {
            let sync = sent_sync(kerberos, locked, switch);
            let attributes = create_attributes(form(), "people", sync);
            let got: Vec<_> = attributes
                .iter()
                .map(|a| (a.name.as_str(), a.value.join(",")))
                .collect();
            let mut want = vec![
                ("uidnumber", "1001".to_owned()),
                ("ou", "people".to_owned()),
            ];
            want.extend(sent.map(|value| ("kerberossync", value.to_owned())));
            assert_eq!(
                got, want,
                "Kerberos {kerberos:?}, locked {locked}, switch {switch}"
            );
        }
    }

    #[test]
    fn test_the_ou_minimum_is_read_as_the_server_reads_it() {
        // The rows of the server's test_the_minimum_is_read_trimmed_and_held_between_8_and_128.
        let rows: [(&str, Option<usize>); 15] = [
            ("12", Some(12)),
            ("7", Some(8)),
            ("129", Some(128)),
            ("x", None),
            (" 20 ", Some(20)),
            ("8", Some(8)),
            ("128", Some(128)),
            ("", None),
            ("-1", Some(8)),
            ("12.5", None),
            ("12x", None),
            ("99999999999999999999", Some(128)),
            ("-99999999999999999999", Some(8)),
            ("99999999999999999999x", None),
            ("-", None),
        ];
        assert_eq!(
            rows.map(|(value, _)| (value, parse_min_length(value))),
            rows
        );
        assert_eq!(ou_password_minimum(&[]), None, "no item: the page refuses");
    }
}
