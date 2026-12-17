use crate::components::{
    create_user::{GetKerberosInfo, get_kerberos_info},
    kerberos_switch::{SYNC_LOCKED, prepare_kerberos_update, sync_locked},
    modal_dialog::ModalDialog,
    status_strip::{Tone, state_line, strip_cell},
    user_details_form::{UpdateUser, update_user},
};
use crate::infra::{
    common_component::{CommonComponent, CommonComponentParts},
    modal::ModalHandle,
};
use anyhow::{Error, Result};
use yew::prelude::*;

/// The Kerberos cell of a user's status strip: whether sync is on, and the button that changes it.
pub struct KerberosSyncCell {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
    enabled: Option<bool>,
    locked: bool,
}

#[derive(Properties, Clone, PartialEq)]
pub struct Props {
    pub username: String,
    pub synced: bool,
    pub principal: Option<String>,
    pub on_changed: Callback<()>,
    pub on_error: Callback<Error>,
}

pub enum Msg {
    KerberosInfo(Result<get_kerberos_info::ResponseData>),
    Ask,
    Dismiss,
    Confirm,
    Updated(Result<update_user::ResponseData>),
}

/// With Kerberos disabled, the cell shows only for a user whose sync is on, to turn it off.
pub fn shows_sync(kerberos_enabled: Option<bool>, synced: bool) -> bool {
    kerberos_enabled != Some(false) || synced
}

/// What the dialog says the change does, before it is made.
pub fn sync_words(user: &str, turn_on: bool, kerberos_disabled: bool) -> String {
    match (turn_on, kerberos_disabled) {
        (true, _) => format!(
            "{user}'s password must then be changed, by an admin or by {user}, to finish the sync."
        ),
        (false, false) => format!("The Kerberos principal of {user} is deleted immediately."),
        (false, true) => {
            "Kerberos is disabled: the next start with Kerberos removes the principal.".to_owned()
        }
    }
}

impl CommonComponent<KerberosSyncCell> for KerberosSyncCell {
    fn handle_msg(&mut self, ctx: &Context<Self>, msg: Msg) -> Result<bool> {
        match msg {
            Msg::KerberosInfo(info) => {
                let info = info.map(|data| data.kerberos_info);
                self.locked = info.as_ref().is_ok_and(|info| sync_locked(&info.state));
                self.enabled = Some(info.map(|info| info.enabled).unwrap_or(true));
            }
            Msg::Ask => self.modal.show(),
            Msg::Dismiss => self.modal.hide(),
            Msg::Confirm => {
                self.modal.hide();
                let synced = ctx.props().synced;
                let (insert, remove) = prepare_kerberos_update(!synced, synced);
                let insert = insert
                    .into_iter()
                    .map(|attribute| update_user::AttributeValueInput {
                        name: attribute.name,
                        value: attribute.values,
                    })
                    .collect();
                self.common.call_graphql::<UpdateUser, _>(
                    ctx,
                    update_user::Variables {
                        user: update_user::UpdateUserInput {
                            id: ctx.props().username.clone(),
                            email: None,
                            display_name: None,
                            first_name: None,
                            last_name: None,
                            avatar: None,
                            remove_attributes: Some(remove).filter(|names| !names.is_empty()),
                            insert_attributes: Some(insert),
                        },
                    },
                    Msg::Updated,
                    "Error trying to change Kerberos sync",
                );
            }
            Msg::Updated(response) => {
                response?;
                ctx.props().on_changed.emit(());
            }
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for KerberosSyncCell {
    type Message = Msg;
    type Properties = Props;

    fn create(ctx: &Context<Self>) -> Self {
        let mut cell = Self {
            common: CommonComponentParts::<Self>::create(),
            modal: ModalHandle::new(),
            enabled: None,
            locked: false,
        };
        cell.common.call_graphql::<GetKerberosInfo, _>(
            ctx,
            get_kerberos_info::Variables {},
            Msg::KerberosInfo,
            "Error trying to fetch the Kerberos configuration",
        );
        cell
    }

    fn rendered(&mut self, _: &Context<Self>, _: bool) {
        self.modal.init_once();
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
        let link = ctx.link();
        let props = ctx.props();
        let (synced, user) = (props.synced, &props.username);
        if !shows_sync(self.enabled, synced) {
            return html! {};
        }
        // The server names the principal once a password change has made it.
        let state = match (synced, props.principal.as_deref()) {
            (true, Some(principal)) => state_line(Tone::Good, "Synced", html! { {principal} }),
            (true, None) => state_line(
                Tone::Attention,
                "Waiting",
                html! { {"for a password change"} },
            ),
            (false, _) => state_line(Tone::Off, "Not synced", html! {}),
        };
        let (label, title, class) = match synced {
            true => ("Turn off", "Turn off Kerberos sync", "btn btn-danger"),
            false => ("Turn on", "Turn on Kerberos sync", "btn btn-primary"),
        };
        let busy = self.common.is_task_running();
        let action = html! {
          <button type="button" class="btn btn-sm btn-outline-secondary" id="kerberos-sync"
            aria-label={title}
            title={if self.locked { SYNC_LOCKED } else { title }}
            disabled={self.locked || busy}
            onclick={link.callback(|_| Msg::Ask)}>
            {label}
          </button>
        };
        html! {
          <>
            {strip_cell("Kerberos", state, action)}
            <ModalDialog
              id="kerberosSyncModal"
              node_ref={self.modal.node_ref()}
              title={format!("{title} for {user}?")}
              on_close={link.callback(|_| Msg::Dismiss)}
              confirm_label={label}
              confirm_class={class}
              confirm_disabled={busy}
              on_confirm={link.callback(|_| Msg::Confirm)}>
              <span>{sync_words(user, !synced, self.enabled == Some(false))}</span>
            </ModalDialog>
          </>
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_with_kerberos_disabled_the_cell_shows_only_to_turn_sync_off() {
        let rows = [
            (Some(true), false, true),
            (Some(true), true, true),
            (None, false, true),
            (Some(false), true, true),
            (Some(false), false, false),
        ];
        for (kerberos, synced, shown) in rows {
            assert_eq!(
                shows_sync(kerberos, synced),
                shown,
                "Kerberos {kerberos:?}, sync {synced}"
            );
        }
    }

    #[test]
    fn test_the_dialog_says_what_the_change_does() {
        assert!(sync_words("bob", true, false).contains("password must then be changed"));
        assert!(sync_words("bob", false, false).contains("deleted immediately"));
        assert!(sync_words("bob", false, true).contains("next start"));
    }
}
