use crate::components::toolbar::{page_title, tab_button, tab_row, toolbar};
use crate::components::{
    keycloak_settings::KeycloakSettings, nfs_hosts::NfsHosts, posix_options::PosixOptions,
};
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
        let active = *shown == tab;
        tab_button(
            label,
            active,
            Callback::from(move |_: MouseEvent| shown.set(tab)),
        )
    };
    let lead = tab_row(html! {
        <>
            {tab(Tab::Posix, "POSIX")}
            {tab(Tab::Keycloak, "Keycloak")}
            {tab(Tab::NfsHost, "NFS-host")}
        </>
    });
    // Every tab stays mounted, so an untested connection or an unsaved table survives a look
    // at another tab; only the shown one is drawn.
    let pane = |tab: Tab| classes!((*shown != tab).then_some("d-none"));
    html! {
      <div>
        {page_title("Federation", html! {})}
        {toolbar(lead, html! {})}
        <div class={pane(Tab::Posix)}>
          <PosixOptions on_status_update={Callback::noop()} />
        </div>
        <div class={pane(Tab::Keycloak)}>
          <KeycloakSettings />
        </div>
        <div class={pane(Tab::NfsHost)}>
          <NfsHosts />
        </div>
      </div>
    }
}
