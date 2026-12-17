use crate::{
    components::{
        membership_batch::MembershipBatch, memberships::Member, modal_dialog::ModalDialog,
    },
    infra::{
        common_component::{CommonComponent, CommonComponentParts},
        modal::ModalHandle,
        queries::{RemoveUserFromGroup, remove_user_from_group},
    },
};
use anyhow::Result;
use std::marker::PhantomData;
use yew::prelude::*;

/// The button under a table of memberships that ends the ticked ones, once confirmed.
pub struct RemoveMemberships<R: Member> {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
    batch: MembershipBatch,
    row: PhantomData<R>,
}

#[derive(Properties, PartialEq)]
pub struct Props<R: Member> {
    pub holder: R::Holder,
    pub holder_name: String,
    /// The rows ticked.
    pub rows: Vec<R>,
    pub on_done: Callback<Result<(), String>>,
}

pub enum Msg {
    Ask,
    Dismiss,
    Confirm,
    Removed(String, Result<remove_user_from_group::ResponseData>),
}

impl<R: Member> CommonComponent<RemoveMemberships<R>> for RemoveMemberships<R> {
    fn handle_msg(&mut self, ctx: &Context<Self>, msg: Msg) -> Result<bool> {
        let props = ctx.props();
        match msg {
            Msg::Ask => self.modal.show(),
            Msg::Dismiss => self.modal.hide(),
            Msg::Confirm => {
                self.batch.start(props.rows.len());
                for row in &props.rows {
                    let name = row.name().to_owned();
                    let (user, group) = row.pair(&props.holder);
                    self.common.call_graphql::<RemoveUserFromGroup, _>(
                        ctx,
                        remove_user_from_group::Variables { user, group },
                        move |answer| Msg::Removed(name.clone(), answer),
                        "Error removing the user from the group",
                    );
                }
                self.modal.hide();
            }
            Msg::Removed(name, answer) => {
                if let Some(outcome) = self.batch.answer(&name, answer.map(|_| ())) {
                    props.on_done.emit(outcome.map_err(|e| e.to_string()));
                }
            }
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl<R: Member> Component for RemoveMemberships<R> {
    type Message = Msg;
    type Properties = Props<R>;

    fn create(_: &Context<Self>) -> Self {
        Self {
            common: CommonComponentParts::<Self>::create(),
            modal: ModalHandle::new(),
            batch: MembershipBatch::default(),
            row: PhantomData,
        }
    }

    fn rendered(&mut self, _: &Context<Self>, first_render: bool) {
        self.modal.init_on_first_render(first_render);
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Msg) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let props = ctx.props();
        let names: Vec<String> = props.rows.iter().map(|r| r.name().to_owned()).collect();
        let busy = self.common.is_task_running();
        html! {
          <>
            <button type="button" class="btn btn-danger" id="remove-memberships"
              disabled={busy || names.is_empty()}
              onclick={link.callback(|_| Msg::Ask)}>
              <i class="bi-x-circle-fill me-2" aria-hidden="true"></i>{R::remove_label(names.len())}
            </button>
            <ModalDialog
              id="removeMembershipsModal"
              node_ref={self.modal.node_ref()}
              title={R::remove_title(&names, &props.holder_name)}
              on_close={link.callback(|_| Msg::Dismiss)}
              confirm_label="Remove"
              confirm_disabled={busy}
              on_confirm={link.callback(|_| Msg::Confirm)}>
              <p>{R::remove_warning(names.len(), &props.holder_name)}</p>
              <ul class="mb-0 ou-box">{for names.iter().map(|name| html! { <li>{name}</li> })}</ul>
            </ModalDialog>
          </>
        }
    }
}
