use yew::prelude::*;

/// The block every page opens with: its title, and what stands at the right of it.
pub fn page_title(title: &str, aside: Html) -> Html {
    html! {
      <div class="d-flex justify-content-between align-items-baseline mb-2">
        <h3 class="wrap-anywhere">{title}</h3>
        <div class="flex-shrink-0 ms-2 wrap-anywhere" style="max-width: 50%;">{aside}</div>
      </div>
    }
}

/// The one toolbar row under a title: `lead` (tabs or the directory drop-down) first, then the
/// page's controls, which are columns of a Bootstrap row.
pub fn toolbar(lead: Html, controls: Html) -> Html {
    html! {
      <div class="row g-3 align-items-end mb-3 flex-xl-nowrap">
        <div class="col-12 col-xl-auto tb-lead">{lead}</div>
        {controls}
      </div>
    }
}

/// A tab that is a state of its page, not a route of its own.
pub fn tab_button(label: &str, active: bool, onclick: Callback<MouseEvent>) -> Html {
    html! {
      <li class="nav-item">
        <button type="button" class={classes!("nav-link", active.then_some("active"))}
          aria-current={active.then_some("page")} {onclick}>
          {label}
        </button>
      </li>
    }
}

/// The strip of tabs that leads a toolbar.
pub fn tab_row(tabs: Html) -> Html {
    html! { <ul class="nav nav-tabs tab-row flex-nowrap">{tabs}</ul> }
}
