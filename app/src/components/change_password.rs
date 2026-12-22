use crate::infra::encrypt::SealTo;
use crate::infra::opaque::{
    FinishFor, LoginState, begin_login, begin_registration, finish_login, finish_registration,
    new_password_at_the_floor, registration_started, signed_in_key,
};
use crate::{
    components::{
        form::{field::Field, submit::Submit},
        register_mfa::forget_session,
        router::AppRoute,
    },
    infra::{
        api::{HostService, LoginOutcome},
        common_component::{CommonComponent, CommonComponentParts},
    },
};
use anyhow::{Result, anyhow, bail};
use lldap_auth::{login, opaque, registration, zeroize::Zeroizing};
use validator_derive::Validate;
use yew::prelude::*;
use yew_form::Form;
use yew_form_derive::Model;
use yew_router::{prelude::History, scope_ext::RouterScopeExt};

#[derive(PartialEq, Eq, Default)]
enum OpaqueData {
    #[default]
    None,
    Login(Box<LoginState>, Zeroizing<String>),
    Registration(Box<opaque::client::registration::ClientRegistration>),
}

impl OpaqueData {
    fn take(&mut self) -> Self {
        std::mem::take(self)
    }
}

#[derive(Model, Validate, PartialEq, Eq, Clone, Default)]
pub struct FormModel {
    old_password: String,
    #[validate(custom(function = "new_password_at_the_floor"))]
    password: String,
    #[validate(must_match(other = "password", message = "Passwords must match"))]
    confirm_password: String,
}

pub struct ChangePasswordForm {
    common: CommonComponentParts<Self>,
    form: Form<FormModel>,
    opaque_data: OpaqueData,
    checked_key: Option<String>,
    ended: bool,
}

/// The two callbacks are given on the user's own page: the change ends their sessions (#1541).
#[derive(Clone, PartialEq, Properties)]
pub struct Props {
    pub username: String,
    pub is_admin: bool,
    #[prop_or_default]
    pub on_session_ended: Option<Callback<()>>,
    #[prop_or_default]
    pub on_logged_out: Option<Callback<()>>,
}

const SESSION_ENDED: &str = "Your password was changed, and every session of yours has ended. \
                             Sign in again with your new password.";

pub enum Msg {
    FormUpdate,
    Submit,
    LoginStartResponse(Result<Box<login::ServerLoginStart>>),
    LoginFinishResponse(Result<LoginOutcome>),
    RegistrationStartResponse(Result<Box<registration::ServerRegistrationStart>>),
    RegistrationFinishResponse(Result<()>),
    SubmitNewPassword,
    OwnChangeLoggedOut(Result<()>),
    SignInAgain,
}

impl CommonComponent<ChangePasswordForm> for ChangePasswordForm {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        use anyhow::Context;
        match msg {
            Msg::FormUpdate => Ok(true),
            Msg::Submit => {
                if self.common.is_task_running() || self.opaque_data != OpaqueData::None {
                    return Ok(false);
                }
                if !self.form.validate() {
                    bail!("Check the form for errors");
                }
                if ctx.props().is_admin {
                    self.handle_msg(ctx, Msg::SubmitNewPassword)
                } else {
                    let old_password = Zeroizing::new(self.form.model().old_password);
                    if old_password.is_empty() {
                        bail!("Current password is required for non-admin users");
                    }
                    let (state, request) = begin_login(&ctx.props().username, &old_password)?;
                    self.opaque_data = OpaqueData::Login(Box::new(state), old_password);
                    self.common.call_backend(
                        ctx,
                        HostService::login_start(request),
                        Msg::LoginStartResponse,
                    );
                    Ok(true)
                }
            }
            Msg::LoginStartResponse(res) => {
                let held = self.opaque_data.take();
                let res = res.context("The current password could not be checked. Try again.")?;
                let OpaqueData::Login(state, password) = held else {
                    bail!("Something went wrong. Reload the page and try again.");
                };
                let (request, checked_key) =
                    finish_login(*state, &password, *res, FinishFor::PasswordCheck)
                        .context("The current password could not be checked. Try again.")?;
                self.checked_key = checked_key;
                self.common.call_backend(
                    ctx,
                    HostService::login_finish(request),
                    Msg::LoginFinishResponse,
                );
                Ok(false)
            }
            Msg::LoginFinishResponse(res) => {
                // Verified, or verified with a code asked for: no session is made either way.
                let _ = res.context("The current password is wrong.")?;
                self.handle_msg(ctx, Msg::SubmitNewPassword)
            }
            Msg::SubmitNewPassword => {
                let new_password = Zeroizing::new(self.form.model().password);
                let (state, req) = begin_registration(&ctx.props().username, &new_password)?;
                self.opaque_data = OpaqueData::Registration(Box::new(state));
                self.common.call_backend(
                    ctx,
                    HostService::register_start(req),
                    Msg::RegistrationStartResponse,
                );
                Ok(true)
            }
            Msg::RegistrationStartResponse(res) => {
                let held = self.opaque_data.take();
                let res = registration_started(res)?;
                let registration = match held {
                    OpaqueData::Registration(r) => *r,
                    _ => bail!("Something went wrong. Reload the page and try again."),
                };
                // An admin's page has no check of its own: the key its sign-in bound, if any.
                let bound = match ctx.props().is_admin {
                    true => signed_in_key(),
                    false => self.checked_key.take(),
                };
                let new_password = Zeroizing::new(self.form.model().password);
                let req = finish_registration(
                    registration,
                    &ctx.props().username,
                    &new_password,
                    *res,
                    SealTo::Bound(bound.as_deref()),
                )?;
                self.common.call_backend(
                    ctx,
                    HostService::register_finish(req),
                    Msg::RegistrationFinishResponse,
                );
                Ok(false)
            }
            Msg::RegistrationFinishResponse(response) => {
                response.map_err(|e| anyhow!("Failed to set new password: {e:#}"))?;
                if ctx.props().on_session_ended.is_some() {
                    let logout = HostService::logout();
                    self.common
                        .call_backend(ctx, logout, Msg::OwnChangeLoggedOut);
                } else {
                    self.navigate_to_user_details(ctx);
                }
                Ok(true)
            }
            Msg::OwnChangeLoggedOut(res) => {
                res?;
                forget_session()?;
                self.ended = true;
                if let Some(ended) = &ctx.props().on_session_ended {
                    ended.emit(());
                }
                Ok(true)
            }
            Msg::SignInAgain => {
                if let Some(logged_out) = &ctx.props().on_logged_out {
                    logged_out.emit(());
                }
                Ok(false)
            }
        }
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl ChangePasswordForm {
    fn navigate_to_user_details(&self, ctx: &Context<Self>) {
        ctx.link().history().unwrap().push(AppRoute::UserDetails {
            user_id: ctx.props().username.clone(),
        });
    }
}

impl Component for ChangePasswordForm {
    type Message = Msg;
    type Properties = Props;

    fn create(_: &Context<Self>) -> Self {
        ChangePasswordForm {
            common: CommonComponentParts::<Self>::create(),
            form: Form::<FormModel>::new(FormModel::default()),
            opaque_data: OpaqueData::None,
            checked_key: None,
            ended: false,
        }
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let is_admin = ctx.props().is_admin;
        if self.ended {
            return html! {
              <>
                <div class="alert alert-success mt-4">
                  <p class="mb-0">{SESSION_ENDED}</p>
                </div>
                <button
                  type="button"
                  class="btn btn-primary"
                  onclick={link.callback(|_| Msg::SignInAgain)}>
                  <i class="bi-box-arrow-in-right me-2"></i>
                  {"Sign in"}
                </button>
              </>
            };
        }
        html! {
            <>
            <div class="mb-2 mt-2">
            <h5 class="fw-bold">{"Change Password"}</h5>
            </div>

            { if let Some(e) = &self.common.error {
                html! { <div class="alert alert-danger">{e.to_string()}</div> }
            } else { html! {} }}

            <form class="form">
            { if !is_admin {
                html! {
                    <Field<FormModel>
                    form={&self.form}
                    required=true
                    label="Current Password"
                    field_name="old_password"
                    input_type="password"
                    autocomplete="current-password"
                    oninput={link.callback(|_| Msg::FormUpdate)} />
                }
            } else { html! {} }}

            <Field<FormModel>
            form={&self.form}
            required=true
            label="New Password"
            field_name="password"
            input_type="password"
            autocomplete="new-password"
            oninput={link.callback(|_| Msg::FormUpdate)} />

            <Field<FormModel>
            form={&self.form}
            required=true
            label="Confirm New Password"
            field_name="confirm_password"
            input_type="password"
            autocomplete="new-password"
            oninput={link.callback(|_| Msg::FormUpdate)} />

            <Submit
            disabled={self.common.is_task_running()}
            onclick={link.callback(|e: MouseEvent| { e.prevent_default(); Msg::Submit })}
            text="Change Password">
            </Submit>
            </form>
            </>
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lldap_auth::PASSWORD_MIN_LENGTH;
    use validator::Validate;

    #[test]
    fn test_a_short_current_password_is_not_refused_on_the_page() {
        let new_password = "x".repeat(PASSWORD_MIN_LENGTH);
        let model = FormModel {
            old_password: "x".repeat(PASSWORD_MIN_LENGTH - 1),
            password: new_password.clone(),
            confirm_password: new_password,
        };
        assert!(model.validate().is_ok());
    }
}
