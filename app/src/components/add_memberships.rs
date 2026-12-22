use crate::{
    components::{
        membership_batch::MembershipBatch,
        memberships::Member,
        modal_dialog::ModalDialog,
        row_list::{Change, Place, RowList},
    },
    infra::{
        common_component::{CommonComponent, CommonComponentParts},
        modal::ModalHandle,
        queries::{AddUserToGroup, add_user_to_group},
    },
};
use anyhow::Result;
use yew::prelude::*;

/// The button that adds, and its dialog: the rows that the holder does not have yet, as their own
/// page lists them, to search, filter, sort and tick as many as wanted.
pub struct AddMemberships<R: Member> {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
    list: RowList<R>,
    batch: MembershipBatch,
}

#[derive(Properties, PartialEq)]
pub struct Props<R: Member> {
    pub holder: R::Holder,
    pub holder_name: String,
    /// What can be added; none while it loads.
    pub rows: Option<Vec<R>>,
    pub ous: Vec<String>,
    #[prop_or_default]
    pub domain: Option<String>,
    pub on_done: Callback<Result<(), String>>,
}

pub enum Msg<R: Member> {
    Open,
    Dismiss,
    List(Change<R>),
    Confirm,
    Added(String, Result<add_user_to_group::ResponseData>),
}

impl<R: Member> CommonComponent<AddMemberships<R>> for AddMemberships<R> {
    fn handle_msg(&mut self, ctx: &Context<Self>, msg: Msg<R>) -> Result<bool> {
        let rows = ctx.props().rows.as_deref().unwrap_or_default();
        match msg {
            Msg::Open => {
                self.list = RowList::new(Place::Dialog);
                self.modal.show();
            }
            Msg::Dismiss => self.modal.hide(),
            Msg::List(change) => return Ok(self.list.change(change, rows)),
            Msg::Confirm => {
                let picked = self.list.picked(rows);
                self.batch.start(picked.len());
                for row in picked {
                    let name = row.name().to_owned();
                    let (user, group) = row.pair(&ctx.props().holder);
                    self.common.call_graphql::<AddUserToGroup, _>(
                        ctx,
                        add_user_to_group::Variables { user, group },
                        move |answer| Msg::Added(name.clone(), answer),
                        "Error adding the user to the group",
                    );
                }
                self.modal.hide();
            }
            Msg::Added(name, answer) => {
                if let Some(outcome) = self.batch.answer(&name, answer.map(|_| ())) {
                    let on_done = &ctx.props().on_done;
                    on_done.emit(outcome.map_err(|e| e.to_string()));
                }
            }
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl<R: Member> Component for AddMemberships<R> {
    type Message = Msg<R>;
    type Properties = Props<R>;

    fn create(_: &Context<Self>) -> Self {
        Self {
            common: CommonComponentParts::<Self>::create(),
            modal: ModalHandle::new(),
            list: RowList::new(Place::Dialog),
            batch: MembershipBatch::default(),
        }
    }

    fn rendered(&mut self, _: &Context<Self>, first_render: bool) {
        self.modal.init_on_first_render(first_render);
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Msg<R>) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let props = ctx.props();
        let on_change = link.callback(Msg::List);
        let rows = props.rows.as_deref();
        let offered = rows.unwrap_or_default();
        let picked = self.list.picked(offered);
        let busy = self.common.is_task_running();
        html! {
          <>
            <button type="button" class="btn btn-primary text-nowrap" id="add-memberships" disabled={busy}
              onclick={link.callback(|_| Msg::Open)}>
              <i class="bi-plus-circle me-2" aria-hidden="true"></i>{R::ADD}
            </button>
            <ModalDialog
              id="addMembershipsModal"
              node_ref={self.modal.node_ref()}
              dialog_class="modal-dialog modal-lg"
              title={R::add_title(&props.holder_name)}
              on_close={link.callback(|_| Msg::Dismiss)}
              confirm_label={R::add_label(picked.len())}
              confirm_class="btn btn-primary"
              confirm_disabled={busy || picked.is_empty()}
              on_confirm={link.callback(|_| Msg::Confirm)}>
              <div class="row g-2 mb-3 pick-tools">
                <div class="col-12 col-md-auto">
                  {self.list.ou_filter(&props.ous, &props.domain, offered, &on_change)}
                </div>
                {self.list.search(R::PICK, Place::Dialog, &on_change)}
              </div>
              {self.list.table(rows, R::PICK, Place::Dialog, R::ALL_HELD, &on_change)}
              {view_picked(&picked, &on_change)}
            </ModalDialog>
          </>
        }
    }
}

/// What is ticked so far, whatever the search shows now; a click takes one out again.
fn view_picked<R: Member>(picked: &[&R], on_change: &Callback<Change<R>>) -> Html {
    if picked.is_empty() {
        return html! { <div class="picked text-muted">{R::HINT}</div> };
    }
    html! {
      <div class="picked d-flex flex-wrap align-items-center gap-2">
        <span class="text-muted">{format!("{} selected:", picked.len())}</span>
        { for picked.iter().map(|row| {
            let id = row.id();
            html! {
              <button type="button" class="btn btn-sm btn-outline-secondary"
                aria-label={format!("Take out {}", row.name())}
                onclick={on_change.reform(move |_: MouseEvent| Change::Tick(id.clone()))}>
                {row.name()}<i class="bi-x ms-1" aria-hidden="true"></i>
              </button>
            }
        }) }
      </div>
    }
}
