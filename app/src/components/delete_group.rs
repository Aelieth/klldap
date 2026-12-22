use crate::components::{
    delete_ou::outcome_lines, modal_dialog::ModalDialog, status_modal::StatusModal,
};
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
    query_path = "queries/delete_group.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct DeleteGroupQuery;

pub struct DeleteGroup {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
    done: Vec<String>,
}

#[derive(yew::Properties, Clone, PartialEq, Debug)]
pub struct DeleteGroupProps {
    pub selected_groups: Vec<i64>,
    pub on_group_deleted: Callback<i64>,
    pub on_error: Callback<Error>,
}

pub enum Msg {
    ClickedDeleteGroup,
    ConfirmDeleteGroup,
    DismissModal,
    DeleteGroupResponse(Result<delete_group_query::ResponseData>, i64),
    DismissOutcome,
}

impl CommonComponent<DeleteGroup> for DeleteGroup {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::ClickedDeleteGroup => {
                if ctx.props().selected_groups.is_empty() {
                    return Ok(true);
                }
                self.modal.show();
                Ok(true)
            }
            Msg::ConfirmDeleteGroup => {
                for group_id in ctx.props().selected_groups.clone() {
                    self.common.call_graphql::<DeleteGroupQuery, _>(
                        ctx,
                        delete_group_query::Variables { group_id },
                        move |response| Msg::DeleteGroupResponse(response, group_id),
                        "Error trying to delete group",
                    );
                }
                self.modal.hide();
                Ok(true)
            }
            Msg::DismissModal => {
                self.modal.hide();
                Ok(true)
            }
            Msg::DeleteGroupResponse(response, group_id) => {
                match response {
                    Ok(data) => {
                        let o = data.delete_group;
                        let lines = outcome_lines([
                            ("Removed", &o.removed),
                            ("Retired", &o.retired),
                            ("Warnings", &o.warnings),
                        ]);
                        self.done.push(lines.join(". "));
                        ctx.props().on_group_deleted.emit(group_id);
                    }
                    Err(e) => {
                        ctx.props().on_error.emit(e);
                    }
                }
                Ok(true)
            }
            Msg::DismissOutcome => {
                self.done.clear();
                Ok(true)
            }
        }
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for DeleteGroup {
    type Message = Msg;
    type Properties = DeleteGroupProps;

    fn create(_: &Context<Self>) -> Self {
        Self {
            common: CommonComponentParts::<Self>::create(),
            modal: ModalHandle::new(),
            done: Vec::new(),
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
        let count = ctx.props().selected_groups.len();

        let button_text = if count <= 1 {
            "Delete Group".to_string()
        } else {
            format!("Delete {} Groups", count)
        };

        html! {
          <>
          <button
            class="btn btn-danger"
            disabled={self.common.is_task_running() || count == 0}
            onclick={link.callback(|_| Msg::ClickedDeleteGroup)}>
            <i class="bi-x-circle-fill me-2" aria-label="Delete selected groups" />
            {button_text}
          </button>
          {self.show_modal(ctx)}
          { if self.done.is_empty() { html! {} } else { html! {
            <StatusModal
              message={self.done.join("; ")}
              is_success={true}
              on_dismiss={link.callback(|_| Msg::DismissOutcome)} />
          } } }
          </>
        }
    }
}

impl DeleteGroup {
    fn show_modal(&self, ctx: &Context<Self>) -> Html {
        let link = &ctx.link();
        let count = ctx.props().selected_groups.len();
        let noun = if count == 1 { "group" } else { "groups" };

        html! {
          <ModalDialog
            id="deleteGroupsModal"
            node_ref={self.modal.node_ref()}
            title={format!("Delete {count} {noun}?")}
            on_close={link.callback(|_| Msg::DismissModal)}
            confirm_label="Yes, delete them"
            confirm_disabled={self.common.is_task_running()}
            on_confirm={link.callback(|_| Msg::ConfirmDeleteGroup)}>
            <span>
              {"Are you sure you want to permanently delete "}
              <b>{count}</b>{format!(" selected {noun}? This action cannot be undone.")}
            </span>
          </ModalDialog>
        }
    }
}
