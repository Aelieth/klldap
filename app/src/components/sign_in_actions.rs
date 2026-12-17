use crate::components::{
    modal_dialog::ModalDialog,
    status_strip::{Tone, state_line, strip_cell},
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
    query_path = "queries/unlock_user.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct UnlockUser;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/reenable_user.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct ReenableUser;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_sign_in_state.graphql",
    response_derives = "Debug, Clone, PartialEq, Eq",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct GetSignInState;

pub type SignInState = get_sign_in_state::GetSignInStateUserSignInState;

pub const REENABLE_CONFIRM: &str = "Re-enable sign-in for this user (resets the inactivity count)";
pub const UNLOCK_TITLE: &str = "Unlock sign-in for this user (clears the failed-login count)";

pub fn unlocked_line(user: &str) -> String {
    format!("Unlocked {user}")
}

pub fn reenabled_line(user: &str) -> String {
    format!("Re-enabled {user}")
}

/// The states that keep a user out, each as the detail that stands under its word.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignInView {
    pub known: bool,
    pub locked: Option<String>,
    pub refused: Option<String>,
    pub inactive: Option<String>,
    pub unlock: bool,
    pub reenable: bool,
}

pub fn sign_in_view(read: Option<Option<&SignInState>>) -> SignInView {
    let Some(read) = read else {
        return SignInView::default();
    };
    let Some(state) = read else {
        return SignInView {
            unlock: true,
            reenable: true,
            ..SignInView::default()
        };
    };
    let locked = state.locked.then(|| match state.locked_until {
        Some(until) => format!("until {}", until.format("%Y-%m-%d %H:%M UTC")),
        None => "until an admin unlocks".to_owned(),
    });
    let sources = state.refused_sources;
    let noun = if sources == 1 { "address" } else { "addresses" };
    let refused = (sources > 0).then(|| format!("from {sources} {noun}"));
    let inactive = state.inactive.then(|| match state.inactive_since {
        Some(since) => format!("since {}", since.format("%Y-%m-%d")),
        None => String::new(),
    });
    SignInView {
        known: true,
        locked,
        unlock: state.locked || refused.is_some(),
        refused,
        inactive,
        reenable: state.inactive,
    }
}

pub struct SignInActions {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
    read: Option<Option<SignInState>>,
}

#[derive(yew::Properties, Clone, PartialEq, Debug)]
pub struct SignInActionsProps {
    pub username: String,
    pub on_start: Callback<()>,
    pub on_done: Callback<String>,
    pub on_error: Callback<Error>,
}

pub enum Msg {
    StateResponse(Result<get_sign_in_state::ResponseData>),
    ClickedUnlock,
    UnlockResponse(Result<unlock_user::ResponseData>),
    ClickedReenable,
    ConfirmReenable,
    DismissModal,
    ReenableResponse(Result<reenable_user::ResponseData>),
}

impl CommonComponent<SignInActions> for SignInActions {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        let user = ctx.props().username.clone();
        match msg {
            Msg::StateResponse(response) => {
                self.read = Some(response.ok().and_then(|data| data.user.sign_in_state));
            }
            Msg::ClickedUnlock => {
                ctx.props().on_start.emit(());
                self.common.call_graphql::<UnlockUser, _>(
                    ctx,
                    unlock_user::Variables { user },
                    Msg::UnlockResponse,
                    "Error trying to unlock the user",
                );
            }
            Msg::UnlockResponse(response) => {
                response?;
                ctx.props().on_done.emit(unlocked_line(&user));
                self.fetch_state(ctx);
            }
            Msg::ClickedReenable => {
                ctx.props().on_start.emit(());
                self.modal.show();
            }
            Msg::DismissModal => {
                self.modal.hide();
            }
            Msg::ConfirmReenable => {
                self.modal.hide();
                self.common.call_graphql::<ReenableUser, _>(
                    ctx,
                    reenable_user::Variables { user },
                    Msg::ReenableResponse,
                    "Error trying to re-enable the user",
                );
            }
            Msg::ReenableResponse(response) => {
                response?;
                ctx.props().on_done.emit(reenabled_line(&user));
                self.fetch_state(ctx);
            }
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for SignInActions {
    type Message = Msg;
    type Properties = SignInActionsProps;

    fn create(ctx: &Context<Self>) -> Self {
        let mut component = Self {
            common: CommonComponentParts::<Self>::create(),
            modal: ModalHandle::new(),
            read: None,
        };
        component.fetch_state(ctx);
        component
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
        let task = self.common.is_task_running();
        let view = sign_in_view(self.read.as_ref().map(Option::as_ref));
        let line = |word: &'static str, detail: &Option<String>| {
            let detail = detail.clone();
            detail.map(|detail| state_line(Tone::Attention, word, html! { {detail} }))
        };
        let held: Vec<Html> = [
            line("Locked", &view.locked),
            line("Refused", &view.refused),
            line("Inactive", &view.inactive),
        ]
        .into_iter()
        .flatten()
        .collect();
        let state = match (held.is_empty(), view.known, self.read.is_some()) {
            (false, _, _) => html! { {for held} },
            (true, true, _) => state_line(Tone::Good, "Not locked", html! {}),
            (true, false, true) => state_line(Tone::Off, "Unknown", html! {}),
            (true, false, false) => html! {},
        };
        let button =
            |id: &'static str, label: &'static str, title: &'static str, msg: fn() -> Msg| {
                html! {
                  <button
                    type="button"
                    class="btn btn-sm btn-primary"
                    id={id}
                    title={title}
                    disabled={task}
                    onclick={link.callback(move |_| msg())}>
                    {label}
                  </button>
                }
            };
        let actions = html! {
          <>
            { if view.unlock {
              button("unlock-user", "Unlock", UNLOCK_TITLE, || Msg::ClickedUnlock)
            } else { html! {} } }
            { if view.reenable {
              button("reenable-user", "Re-enable", REENABLE_CONFIRM, || Msg::ClickedReenable)
            } else { html! {} } }
          </>
        };
        html! {
          <>
          {strip_cell("Sign-in", state, actions)}
          {self.view_modal(ctx)}
          </>
        }
    }
}

impl SignInActions {
    fn fetch_state(&mut self, ctx: &Context<Self>) {
        self.common.call_graphql::<GetSignInState, _>(
            ctx,
            get_sign_in_state::Variables {
                id: ctx.props().username.clone(),
            },
            Msg::StateResponse,
            "Error trying to read the user's sign-in state",
        );
    }

    fn view_modal(&self, ctx: &Context<Self>) -> Html {
        let link = &ctx.link();
        let user = &ctx.props().username;
        html! {
          <ModalDialog
            id={format!("reenableModal{user}")}
            label_id={Some("reenableModalLabel")}
            node_ref={self.modal.node_ref()}
            title={format!("Re-enable {user}?")}
            on_close={link.callback(|_| Msg::DismissModal)}
            confirm_label="Yes, re-enable"
            confirm_class="btn btn-primary"
            confirm_disabled={self.common.is_task_running()}
            on_confirm={link.callback(|_| Msg::ConfirmReenable)}>
            <span>{REENABLE_CONFIRM}</span>
          </ModalDialog>
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_the_sign_in_buttons_confirm_and_say_what_they_did() {
        assert_eq!(
            REENABLE_CONFIRM,
            "Re-enable sign-in for this user (resets the inactivity count)"
        );
        assert_eq!(unlocked_line("bob"), "Unlocked bob");
        assert_eq!(reenabled_line("bob"), "Re-enabled bob");
        let unlocked: unlock_user::ResponseData =
            serde_json::from_value(serde_json::json!({"unlockUser": {"ok": true}})).unwrap();
        assert!(unlocked.unlock_user.ok);
        let reenabled: reenable_user::ResponseData =
            serde_json::from_value(serde_json::json!({"reenableUser": {"ok": true}})).unwrap();
        assert!(reenabled.reenable_user.ok);
    }

    fn read(answer: serde_json::Value) -> get_sign_in_state::ResponseData {
        serde_json::from_value(answer).unwrap()
    }

    #[test]
    fn test_the_buttons_come_only_with_their_state() {
        let state = |locked: bool,
                     until: Option<&str>,
                     inactive: bool,
                     since: Option<&str>,
                     refused| {
            serde_json::json!({"user": {"signInState": {
                "locked": locked, "lockedUntil": until, "inactive": inactive, "inactiveSince": since,
                "refusedSources": refused
            }}})
        };
        let locked_line = "until 2027-01-15 08:10 UTC";
        let held_line = "until an admin unlocks";
        let inactive_line = "since 2027-01-14";
        let view = |locked: Option<&str>, inactive: Option<&str>| SignInView {
            known: true,
            locked: locked.map(str::to_owned),
            inactive: inactive.map(str::to_owned),
            unlock: locked.is_some(),
            reenable: inactive.is_some(),
            refused: None,
        };
        let rows = [
            (
                "locked with an end",
                state(true, Some("2027-01-15T08:10:00Z"), false, None, 0),
                view(Some(locked_line), None),
            ),
            (
                "locked until an unlock",
                state(true, None, false, None, 0),
                view(Some(held_line), None),
            ),
            (
                "inactive",
                state(false, None, true, Some("2027-01-14T08:00:00Z"), 0),
                view(None, Some(inactive_line)),
            ),
            (
                "both",
                state(
                    true,
                    Some("2027-01-15T08:10:00Z"),
                    true,
                    Some("2027-01-14T08:00:00Z"),
                    0,
                ),
                view(Some(locked_line), Some(inactive_line)),
            ),
            (
                "neither",
                state(false, None, false, None, 0),
                view(None, None),
            ),
            (
                "one refused source, which the unlock clears",
                state(false, None, false, None, 1),
                SignInView {
                    known: true,
                    refused: Some("from 1 address".into()),
                    unlock: true,
                    ..SignInView::default()
                },
            ),
        ];
        for (label, answer, expected) in rows {
            let data = read(answer);
            let shown = sign_in_view(Some(data.user.sign_in_state.as_ref()));
            assert_eq!(shown, expected, "{label}");
        }
    }

    #[test]
    fn test_a_failed_read_shows_both_buttons_and_an_unanswered_one_shows_nothing() {
        let fallback = SignInView {
            unlock: true,
            reenable: true,
            ..SignInView::default()
        };
        let null = read(serde_json::json!({"user": {"signInState": null}}));
        assert_eq!(
            (
                sign_in_view(Some(null.user.sign_in_state.as_ref())),
                sign_in_view(Some(None)),
                sign_in_view(None),
            ),
            (fallback.clone(), fallback, SignInView::default())
        );
    }
}
