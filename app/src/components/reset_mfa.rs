use crate::components::modal_dialog::ModalDialog;
use crate::infra::{
    common_component::{CommonComponent, CommonComponentParts},
    modal::ModalHandle,
};
use anyhow::{Error, Result};
use graphql_client::GraphQLQuery;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/reset_user_mfa.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct ResetUserMfa;

pub struct ResetMfa {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
}

#[derive(yew::Properties, Clone, PartialEq, Debug)]
pub struct ResetMfaProps {
    pub username: String,
    pub disabled: bool,
    pub on_mfa_reset: Callback<()>,
    pub on_error: Callback<Error>,
}

pub enum Msg {
    ClickedResetMfa,
    ConfirmResetMfa,
    DismissModal,
    ResetMfaResponse(Result<reset_user_mfa::ResponseData>),
}

impl CommonComponent<ResetMfa> for ResetMfa {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::ClickedResetMfa => {
                self.modal.show();
            }
            Msg::ConfirmResetMfa => {
                self.modal.hide();
                self.common.call_graphql::<ResetUserMfa, _>(
                    ctx,
                    reset_user_mfa::Variables {
                        user: ctx.props().username.clone(),
                    },
                    Msg::ResetMfaResponse,
                    "Error trying to reset the user's two-factor authentication",
                );
            }
            Msg::DismissModal => {
                self.modal.hide();
            }
            Msg::ResetMfaResponse(response) => {
                response?;
                ctx.props().on_mfa_reset.emit(());
            }
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for ResetMfa {
    type Message = Msg;
    type Properties = ResetMfaProps;

    fn create(_: &Context<Self>) -> Self {
        Self {
            common: CommonComponentParts::<Self>::create(),
            modal: ModalHandle::new(),
        }
    }

    fn rendered(&mut self, _: &Context<Self>, first_render: bool) {
        self.modal.init_on_first_render(first_render);
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update_and_report_error(
            self,
            ctx,
            msg,
            ctx.props().on_error.clone(),
        )
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = &ctx.link();
        html! {
          <>
          // Without a factor there is no button, but the dialog stays, to finish closing.
          { if ctx.props().disabled { html! {} } else { html! {
            <button
              type="button"
              class="btn btn-sm btn-outline-danger"
              aria-label="Reset two-factor"
              title="Reset two-factor"
              disabled={self.common.is_task_running()}
              onclick={link.callback(|_| Msg::ClickedResetMfa)}>
              {"Reset"}
            </button>
          } } }
          {self.show_modal(ctx)}
          </>
        }
    }
}

impl ResetMfa {
    fn show_modal(&self, ctx: &Context<Self>) -> Html {
        let link = &ctx.link();
        html! {
          <ModalDialog
            id={format!("resetMfaModal{}", ctx.props().username)}
            label_id="resetMfaModalLabel"
            node_ref={self.modal.node_ref()}
            title="Reset two-factor authentication?"
            on_close={link.callback(|_| Msg::DismissModal)}
            confirm_label="Yes, I'm sure"
            confirm_disabled={self.common.is_task_running()}
            on_confirm={link.callback(|_| Msg::ConfirmResetMfa)}>
            <span>
              {"User "}
              <b>{&ctx.props().username}</b>
              {" will sign in with their password alone until they enroll again."}
            </span>
          </ModalDialog>
        }
    }
}
