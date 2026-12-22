use crate::{
    components::{
        form::submit::Submit,
        register_mfa::{OwnMfa, has_combined_shape, own_mfa},
        router::{AppRoute, Link},
        user_details::blocks_own_reset,
    },
    infra::{
        api::{HostService, LoginOutcome},
        common_component::{CommonComponent, CommonComponentParts},
        opaque::{FinishFor, LoginState, begin_login, finish_login},
    },
};
use anyhow::{Result, anyhow, bail};
use gloo_console::error;
use graphql_client::GraphQLQuery;
use lldap_auth::login;
use lldap_auth::zeroize::Zeroizing;
use lldap_mfa::split_totp_suffix;
use validator_derive::Validate;
use yew::prelude::*;
use yew_form::Form;
use yew_form_derive::Model;
use yew_router::{prelude::History, scope_ext::RouterScopeExt};

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/reset_own_mfa.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct ResetOwnMfa;

#[derive(Model, Validate, PartialEq, Eq, Clone, Default)]
pub struct FormModel {
    #[validate(custom(
        function = "has_combined_shape",
        message = "Enter your password, a ':' and the current 6-digit code"
    ))]
    combined: String,
}

pub struct ResetOwnMfaForm {
    common: CommonComponentParts<Self>,
    form: Form<FormModel>,
    opaque_data: Option<(Box<LoginState>, Zeroizing<String>, String)>,
    pending_code: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Properties)]
pub struct Props {
    pub username: String,
}

pub enum Msg {
    FormUpdate,
    Submit,
    AuthenticationStartResponse(Result<Box<login::ServerLoginStart>>),
    LoginFinishResponse(Result<LoginOutcome>),
    ResetResponse(Result<reset_own_mfa::ResponseData>),
    ModeLoaded(Result<own_mfa::ResponseData>),
}

impl CommonComponent<ResetOwnMfaForm> for ResetOwnMfaForm {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        use anyhow::Context;
        match msg {
            Msg::FormUpdate => Ok(true),
            Msg::Submit => {
                if self.opaque_data.is_some() || self.common.is_task_running() {
                    return Ok(false);
                }
                if !self.form.validate() {
                    bail!("Check the form for errors");
                }
                let combined = Zeroizing::new(self.form.field_value("combined"));
                let Some((password, code)) = split_totp_suffix(&combined) else {
                    bail!("Check the form for errors");
                };
                let (state, request) = begin_login(&ctx.props().username, password)?;
                // Keep the submitted code: the field stays editable while the login is in flight.
                let password = Zeroizing::new(password.to_owned());
                self.opaque_data = Some((Box::new(state), password, code.to_owned()));
                self.common.call_backend(
                    ctx,
                    HostService::login_start(request),
                    Msg::AuthenticationStartResponse,
                );
                Ok(true)
            }
            Msg::AuthenticationStartResponse(res) => {
                let held = self.opaque_data.take();
                let res = res.map_err(|_| anyhow!("Could not check your password. Try again."))?;
                let Some((state, password, code)) = held else {
                    bail!("Something went wrong. Reload the page and try again.");
                };
                let (request, _) = finish_login(*state, &password, *res, FinishFor::ResetProof)
                    .map_err(|e| {
                        error!(&format!("Invalid password: {:#}", e));
                        anyhow!("Invalid password")
                    })?;
                self.pending_code = Some(code);
                self.common.call_backend(
                    ctx,
                    HostService::login_finish(request),
                    Msg::LoginFinishResponse,
                );
                Ok(true)
            }
            Msg::LoginFinishResponse(res) => {
                // The password verified: its proof and the code go to resetOwnMfa.
                let pending_code = self.pending_code.take();
                let outcome = res.context("Password verification failed")?;
                let Some(password_proof) = outcome.reset_proof() else {
                    bail!("The server did not return a password proof");
                };
                let Some(code) = pending_code else {
                    bail!("Something went wrong. Reload the page and try again.");
                };
                self.common.call_graphql::<ResetOwnMfa, _>(
                    ctx,
                    reset_own_mfa::Variables {
                        code,
                        password_proof,
                    },
                    Msg::ResetResponse,
                    "Error resetting two-factor authentication",
                );
                Ok(true)
            }
            Msg::ResetResponse(res) => {
                res?;
                ctx.link().history().unwrap().push(AppRoute::UserDetails {
                    user_id: ctx.props().username.clone(),
                });
                Ok(true)
            }
            Msg::ModeLoaded(res) => {
                if blocks_own_reset(true, res?.user.mfa_mode.as_deref()) {
                    ctx.link().history().unwrap().push(AppRoute::UserDetails {
                        user_id: ctx.props().username.clone(),
                    });
                }
                Ok(false)
            }
        }
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for ResetOwnMfaForm {
    type Message = Msg;
    type Properties = Props;

    fn create(ctx: &Context<Self>) -> Self {
        let mut form = ResetOwnMfaForm {
            common: CommonComponentParts::<Self>::create(),
            form: Form::<FormModel>::new(FormModel::default()),
            opaque_data: None,
            pending_code: None,
        };
        form.common.call_graphql::<OwnMfa, _>(
            ctx,
            own_mfa::Variables {
                id: ctx.props().username.clone(),
            },
            Msg::ModeLoaded,
            "Error reading two-factor status",
        );
        form
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        type Field = yew_form::Field<FormModel>;
        let link = ctx.link();
        html! {
          <>
            <div class="mb-2 mt-2">
              <h5 class="fw-bold text-center">
                {"Reset two-factor authentication"}
              </h5>
            </div>
            {
              if let Some(e) = &self.common.error {
                html! {
                  <div class="alert alert-danger mt-3 mb-3">
                    {e.to_string() }
                  </div>
                }
              } else { html! {} }
            }
            <div class="mx-auto" style="max-width: 410px">
              <p>
                {"You will sign in with your password alone until you enroll again."}
              </p>
              <p>
                {"Confirm with your password, ':' and the current code: "}
                <code>{"yourpassword:123456"}</code>
              </p>
              <form class="form">
                <label for="combined" class="form-label">
                  {"Password and code"}
                  <span class="text-danger">{"*"}</span>
                  {":"}
                </label>
                <div class="input-group">
                  <div class="input-group-prepend">
                    <span class="input-group-text">
                      <i class="bi-lock-fill"/>
                    </span>
                  </div>
                  <Field
                    class="form-control"
                    class_invalid="is-invalid has-error"
                    class_valid="has-success"
                    form={&self.form}
                    field_name="combined"
                    input_type="password"
                    autocomplete="off"
                    oninput={link.callback(|_| Msg::FormUpdate)} />
                  <div class="invalid-feedback">
                    {self.form.field_message("combined")}
                  </div>
                </div>
                <Submit
                  text="Reset two-factor"
                  disabled={self.common.is_task_running()}
                  onclick={link.callback(|e: MouseEvent| {e.prevent_default(); Msg::Submit})}>
                  <Link
                    classes="btn btn-secondary ms-2 col-auto col-form-label"
                    to={AppRoute::UserDetails{user_id: ctx.props().username.clone()}}>
                    <i class="bi-arrow-return-left me-2"></i>
                    {"Back"}
                  </Link>
                </Submit>
              </form>
            </div>
          </>
        }
    }
}
