use crate::components::status_modal::StatusModal;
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
    query_path = "queries/delete_ou.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct DeleteOuQuery;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/delete_outcome.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct DeleteOutcomeQuery;

/// A delete's outcome as lines to show, one for each kind that is not empty.
pub fn outcome_lines<const N: usize>(parts: [(&str, &[String]); N]) -> Vec<String> {
    let said = parts.into_iter().filter(|(_, lines)| !lines.is_empty());
    said.map(|(what, lines)| format!("{what}: {}", lines.join(", ")))
        .collect()
}

fn look_lines(data: delete_outcome_query::ResponseData) -> Vec<String> {
    let o = data.delete_outcome;
    outcome_lines([
        ("Moved", &o.moved),
        ("Removed", &o.removed),
        ("Retired", &o.retired),
        ("Policies", &o.policies),
        ("Warnings", &o.warnings),
    ])
}

pub fn lines_html(lines: &[String]) -> Html {
    html! { <ul class="mt-2 mb-0">{ for lines.iter().map(|line| html! { <li>{line}</li> }) }</ul> }
}

pub struct DeleteOu {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
    status_message: Option<(String, bool)>,
    looked: Vec<String>,
    has_members: bool,
}

#[derive(yew::Properties, Clone, PartialEq, Debug)]
pub struct DeleteOuProps {
    pub ou: String,
    pub reassign_to: String, // "people" or "groups"
    pub on_ou_deleted: Callback<String>,
    pub on_error: Callback<Error>,
}

pub enum Msg {
    ClickedDeleteOu,
    ConfirmDeleteOu,
    DismissModal,
    DeleteOuResponse(Result<delete_ou_query::ResponseData>),
    OutcomeResponse(Result<delete_outcome_query::ResponseData>),
    ShowStatus(String, bool),
    DismissStatus,
}

impl CommonComponent<DeleteOu> for DeleteOu {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::ClickedDeleteOu => {
                if ctx.props().ou == "people"
                    || ctx.props().ou == "groups"
                    || ctx.props().ou == "All"
                {
                    ctx.link().send_message(Msg::ShowStatus(
                        "Cannot delete built-in OU 'people', 'groups', or the domain root"
                            .to_string(),
                        false,
                    ));
                    return Ok(true);
                }
                self.common.error = None;
                self.status_message = None;
                self.looked.clear();
                self.has_members = false;
                self.common.call_graphql::<DeleteOutcomeQuery, _>(
                    ctx,
                    delete_outcome_query::Variables {
                        user_id: None,
                        group_id: None,
                        ou: Some(ctx.props().ou.clone()),
                        members: Some(delete_outcome_query::OuMembers::MOVE),
                    },
                    Msg::OutcomeResponse,
                    "Error trying to read what the delete would do",
                );
                self.modal.show();
                Ok(true)
            }
            Msg::OutcomeResponse(response) => {
                let data = response?;
                self.has_members = !data.delete_outcome.moved.is_empty();
                self.looked = look_lines(data);
                Ok(true)
            }
            Msg::ConfirmDeleteOu => {
                self.common.call_graphql::<DeleteOuQuery, _>(
                    ctx,
                    delete_ou_query::Variables {
                        name: ctx.props().ou.clone(),
                        members: Some(match self.has_members {
                            true => delete_ou_query::OuMembers::MOVE,
                            false => delete_ou_query::OuMembers::REFUSE,
                        }),
                    },
                    Msg::DeleteOuResponse,
                    "Error trying to delete OU",
                );
                Ok(true)
            }
            Msg::DismissModal => {
                self.modal.hide();
                Ok(true)
            }
            Msg::DeleteOuResponse(response) => {
                match response {
                    Ok(data) => {
                        let o = data.delete_ou;
                        let lines = outcome_lines([
                            ("Moved", &o.moved),
                            ("Removed", &o.removed),
                            ("Retired", &o.retired),
                            ("Policies", &o.policies),
                            ("Warnings", &o.warnings),
                        ]);
                        let msg = format!("Deleted OU {}. {}", ctx.props().ou, lines.join(". "));
                        ctx.props().on_ou_deleted.emit(ctx.props().ou.clone());
                        ctx.link().send_message(Msg::ShowStatus(msg, true));
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        ctx.props().on_error.emit(e);
                        ctx.link().send_message(Msg::ShowStatus(msg, false));
                    }
                }
                self.modal.hide();
                Ok(true)
            }
            Msg::ShowStatus(message, is_success) => {
                self.status_message = Some((message, is_success));
                Ok(true)
            }
            Msg::DismissStatus => {
                self.status_message = None;
                Ok(true)
            }
        }
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for DeleteOu {
    type Message = Msg;
    type Properties = DeleteOuProps;

    fn create(_: &Context<Self>) -> Self {
        Self {
            common: CommonComponentParts::<Self>::create(),
            modal: ModalHandle::new(),
            status_message: None,
            looked: Vec::new(),
            has_members: false,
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

        let status_html = if let Some((msg, is_success)) = &self.status_message {
            let on_dismiss = link.callback(|_| Msg::DismissStatus);
            html! { <StatusModal message={msg.clone()} is_success={*is_success} on_dismiss={on_dismiss} /> }
        } else {
            html! {}
        };

        html! {
          <>
          <button
            class="btn btn-danger"
            disabled={self.common.is_task_running()
                || ctx.props().ou == "people"
                || ctx.props().ou == "groups"
                || ctx.props().ou == "All"}
            onclick={link.callback(|_| Msg::ClickedDeleteOu)}>
            <i class="bi-x-circle-fill me-2" aria-label="Delete OU" />
            {"Delete OU"}
          </button>
          {self.show_modal(ctx)}
          {status_html}
          </>
        }
    }
}

impl DeleteOu {
    fn show_modal(&self, ctx: &Context<Self>) -> Html {
        let link = &ctx.link();
        let reassign_text = if ctx.props().reassign_to == "people" {
            "people"
        } else {
            "groups"
        };

        html! {
          <div
            class="modal fade"
            id={format!("deleteOuModal{}", ctx.props().ou)}
            tabindex="-1"
            aria-labelledby="deleteOuModalLabel"
            aria-hidden="true"
            ref={self.modal.node_ref()}>
            <div class="modal-dialog">
              <div class="modal-content">
                <div class="modal-header">
                  <h5 class="modal-title" id="deleteOuModalLabel">{"Delete Organizational Unit?"}</h5>
                  <button
                    type="button"
                    class="btn-close"
                    aria-label="Close"
                    onclick={link.callback(|_| Msg::DismissModal)} />
                </div>
                <div class="modal-body">
                  <span>
                    {"Are you sure you want to delete Organizational Unit "}
                    <b>{&ctx.props().ou}</b>{"?"}<br />
                    { match self.has_members {
                        true => format!("Its members will be moved to '{reassign_text}' first. This cannot be undone."),
                        false => "It holds no users or groups. This cannot be undone.".to_owned(),
                    } }
                  </span>
                  {lines_html(&self.looked)}
                </div>
                <div class="modal-footer">
                  <button
                    type="button"
                    class="btn btn-secondary"
                    onclick={link.callback(|_| Msg::DismissModal)}>
                    <i class="bi-x-circle me-2"></i>
                    {"Cancel"}
                  </button>
                  <button
                    type="button"
                    onclick={link.callback(|_| Msg::ConfirmDeleteOu)}
                    class="btn btn-danger"
                    disabled={self.common.is_task_running()}>
                    <i class="bi-check-circle me-2"></i>
                    {if self.has_members { "Move them and delete" } else { "Yes, I'm sure" }}
                  </button>
                </div>
              </div>
            </div>
          </div>
        }
    }
}
