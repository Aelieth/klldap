use crate::components::{
    ou_tree::{OuTree, key_of},
    status_modal::StatusModal,
};
use crate::infra::{
    common_component::{CommonComponent, CommonComponentParts},
    modal::ModalHandle,
};
use anyhow::{Error, Result};
use graphql_client::GraphQLQuery;
use std::collections::{HashMap, HashSet};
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

/// The OUs no delete may name: the realm and the two built-in ones.
pub const FIXED_OUS: [&str; 3] = ["", "people", "groups"];

/// What the dialog says under the tree: before an OU is picked, then with or without members.
pub fn delete_note(picked: bool, has_members: bool, reassign_to: &str) -> String {
    match (picked, has_members) {
        (false, _) => "Pick the organizational unit to delete.".to_owned(),
        (true, true) => {
            format!("Its members will be moved to {reassign_to} first. This cannot be undone.")
        }
        (true, false) => "It holds no users or groups. This cannot be undone.".to_owned(),
    }
}

pub struct DeleteOu {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
    status_message: Option<(String, bool)>,
    /// The OU picked in the dialog's tree.
    picked: Option<String>,
    /// The OU whose outcome `looked` and `has_members` describe.
    looked_for: Option<String>,
    looked: Vec<String>,
    has_members: bool,
    opened: u32,
}

#[derive(yew::Properties, Clone, PartialEq)]
pub struct DeleteOuProps {
    /// The OU the page shows, as its filter names it: picked when the dialog opens, if it can go.
    pub ou: String,
    pub ous: Vec<String>,
    #[prop_or_default]
    pub domain: Option<String>,
    /// Where the members go, as the dialog says it: "'people'", "'groups'" or both.
    pub reassign_to: String,
    pub on_ou_deleted: Callback<String>,
    pub on_error: Callback<Error>,
    /// The dialog has no button of its own: it opens each time this number changes.
    #[prop_or_default]
    pub open: u32,
    #[prop_or_default]
    pub trailing: HashMap<String, Html>,
    #[prop_or_default]
    pub blocked: HashSet<String>,
}

pub enum Msg {
    ClickedDeleteOu,
    Pick(String),
    ConfirmDeleteOu,
    DismissModal,
    DeleteOuResponse(String, Result<delete_ou_query::ResponseData>),
    OutcomeResponse(String, Result<delete_outcome_query::ResponseData>),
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
                self.common.error = None;
                self.status_message = None;
                self.picked = None;
                self.forget_outcome();
                let shown = key_of(&ctx.props().ou);
                if !FIXED_OUS.contains(&shown.as_str()) {
                    self.pick(ctx, shown);
                }
                self.modal.show();
                Ok(true)
            }
            Msg::Pick(ou) => {
                if !FIXED_OUS.contains(&ou.as_str()) && self.picked.as_ref() != Some(&ou) {
                    self.pick(ctx, ou);
                }
                Ok(true)
            }
            Msg::OutcomeResponse(ou, response) => {
                // An answer for an OU that is no longer the picked one says nothing here.
                if self.picked.as_ref() != Some(&ou) {
                    return Ok(false);
                }
                let data = response?;
                self.has_members = !data.delete_outcome.moved.is_empty();
                self.looked = look_lines(data);
                self.looked_for = Some(ou);
                Ok(true)
            }
            Msg::ConfirmDeleteOu => {
                let Some(ou) = self.picked.clone().filter(|_| self.outcome_known()) else {
                    return Ok(false);
                };
                let callback_ou = ou.clone();
                self.common.call_graphql::<DeleteOuQuery, _>(
                    ctx,
                    delete_ou_query::Variables {
                        name: ou,
                        members: Some(match self.has_members {
                            true => delete_ou_query::OuMembers::MOVE,
                            false => delete_ou_query::OuMembers::REFUSE,
                        }),
                    },
                    move |response| Msg::DeleteOuResponse(callback_ou.clone(), response),
                    "Error trying to delete OU",
                );
                Ok(true)
            }
            Msg::DismissModal => {
                self.modal.hide();
                Ok(true)
            }
            Msg::DeleteOuResponse(ou, response) => {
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
                        let msg = format!("Deleted OU {ou}. {}", lines.join(". "));
                        ctx.props().on_ou_deleted.emit(ou);
                        ctx.link().send_message(Msg::ShowStatus(msg, true));
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        ctx.props().on_error.emit(e);
                        ctx.link().send_message(Msg::ShowStatus(msg, false));
                    }
                }
                self.picked = None;
                self.forget_outcome();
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

    fn create(ctx: &Context<Self>) -> Self {
        Self {
            common: CommonComponentParts::<Self>::create(),
            modal: ModalHandle::new(),
            status_message: None,
            picked: None,
            looked_for: None,
            looked: Vec::new(),
            has_members: false,
            opened: ctx.props().open,
        }
    }

    fn changed(&mut self, ctx: &Context<Self>) -> bool {
        if ctx.props().open != self.opened {
            self.opened = ctx.props().open;
            ctx.link().send_message(Msg::ClickedDeleteOu);
        }
        true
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
          {self.show_modal(ctx)}
          {status_html}
          </>
        }
    }
}

impl DeleteOu {
    fn forget_outcome(&mut self) {
        self.looked_for = None;
        self.looked.clear();
        self.has_members = false;
    }

    /// The server has said what deleting the picked OU would do.
    fn outcome_known(&self) -> bool {
        self.picked.is_some() && self.picked == self.looked_for
    }

    /// Picks `ou` and asks what its delete would do.
    fn pick(&mut self, ctx: &Context<Self>, ou: String) {
        self.forget_outcome();
        self.picked = Some(ou.clone());
        let callback_ou = ou.clone();
        self.common.call_graphql::<DeleteOutcomeQuery, _>(
            ctx,
            delete_outcome_query::Variables {
                user_id: None,
                group_id: None,
                ou: Some(ou),
                members: Some(delete_outcome_query::OuMembers::MOVE),
            },
            move |response| Msg::OutcomeResponse(callback_ou.clone(), response),
            "Error trying to read what the delete would do",
        );
    }

    fn show_modal(&self, ctx: &Context<Self>) -> Html {
        let link = &ctx.link();
        let props = ctx.props();
        let known = self.outcome_known();
        let note = match (&self.picked, known) {
            (Some(_), false) => "Reading what the delete would do...".to_owned(),
            (picked, _) => delete_note(picked.is_some(), self.has_members, &props.reassign_to),
        };

        html! {
          <div
            class="modal fade"
            id="deleteOuModal"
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
                  <div class="form-label">{"Organizational unit to delete"}</div>
                  <div class="border rounded py-1 mb-3 ou-box">
                    <OuTree
                      ous={props.ous.clone()}
                      domain={props.domain.clone()}
                      selected={self.picked.clone()}
                      on_pick={link.callback(Msg::Pick)}
                      off={FIXED_OUS.map(str::to_owned).to_vec()}
                      trailing={props.trailing.clone()}
                      blocked={props.blocked.clone()} />
                  </div>
                  <span>
                    { match &self.picked {
                        Some(ou) => html! {
                          <>
                          {"Are you sure you want to delete Organizational Unit "}
                          <b>{ou}</b>{"?"}<br />
                          </>
                        },
                        None => html! {},
                    } }
                    {note}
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
                    disabled={self.common.is_task_running() || !known}>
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_the_dialog_asks_for_an_ou_before_it_says_what_a_delete_does() {
        assert_eq!(
            delete_note(false, false, "'people'"),
            "Pick the organizational unit to delete."
        );
        assert_eq!(
            delete_note(true, true, "'people'"),
            "Its members will be moved to 'people' first. This cannot be undone."
        );
        assert_eq!(
            delete_note(true, false, "'groups'"),
            "It holds no users or groups. This cannot be undone."
        );
        assert!(FIXED_OUS.contains(&""));
    }
}
