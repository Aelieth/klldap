use crate::components::{keycloak_settings::KeycloakSettings, posix_options::PosixOptions};
use yew::prelude::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Posix,
    Keycloak,
    NfsHost,
}

/// The title, then the toolbar row led by the tabs, as on every page; one job to a tab.
#[function_component(Federation)]
pub fn federation() -> Html {
    let shown = use_state(|| Tab::Posix);
    let tab = |tab: Tab, label: &'static str| {
        let shown = shown.clone();
        html! {
          <li class="nav-item">
            <button type="button"
              class={classes!("nav-link", (*shown == tab).then_some("active"))}
              aria-current={(*shown == tab).then_some("page")}
              onclick={Callback::from(move |_| shown.set(tab))}>
              {label}
            </button>
          </li>
        }
    };
    // Every tab stays mounted, so an untested connection or an unsaved table survives a look
    // at another tab; only the shown one is drawn.
    let pane = |tab: Tab| classes!((*shown != tab).then_some("d-none"));
    html! {
      <div>
        <div class="d-flex justify-content-between align-items-baseline mb-2">
          <h3>{"Federation"}</h3>
        </div>
        <div class="row g-3 align-items-end mb-3 flex-xl-nowrap">
          <div class="col-12 col-xl-auto tb-lead">
            <ul class="nav nav-tabs tab-row flex-nowrap">
              {tab(Tab::Posix, "POSIX")}
              {tab(Tab::Keycloak, "Keycloak")}
              {tab(Tab::NfsHost, "NFS-host")}
            </ul>
          </div>
        </div>
        <div class={pane(Tab::Posix)}>
          <PosixOptions on_status_update={Callback::noop()} />
        </div>
        <div class={pane(Tab::Keycloak)}>
          <KeycloakSettings />
        </div>
        <div class={pane(Tab::NfsHost)}>
          <div class="card mb-4">
            <div class="card-body text-center text-muted py-5">{"NFS-host is coming later."}</div>
          </div>
        </div>
      </div>
    }
}
