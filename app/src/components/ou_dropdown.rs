use crate::components::{
    create_ou::CreateOu,
    delete_ou::DeleteOu,
    ou_tree::{OuTree, count_html, filter_of, key_of, path_words},
};
use anyhow::Error;
use std::collections::HashMap;
use yew::prelude::*;

/// The Create OU and Delete OU buttons under a directory tree. Their dialogs stand elsewhere on
/// the page, so that they outlive the drop-down that holds these.
pub fn ou_buttons(on_create: Callback<MouseEvent>, on_delete: Callback<MouseEvent>) -> Html {
    html! {
      <div class="border-top mt-2 pt-2 px-2 d-flex gap-2 flex-shrink-0">
        <button type="button" class="btn btn-sm btn-outline-secondary" onclick={on_create}>
          <i class="bi-plus-circle me-1" aria-hidden="true"></i>{"Create OU"}
        </button>
        <button type="button" class="btn btn-sm btn-outline-danger" onclick={on_delete}>
          <i class="bi-trash me-1" aria-hidden="true"></i>{"Delete OU"}
        </button>
      </div>
    }
}

/// How many of `ous` (one for each entry listed) fall in each OU, the whole list under the realm.
pub fn ou_counts(ous: impl IntoIterator<Item = String>) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    for ou in ous {
        *counts.entry(String::new()).or_insert(0) += 1;
        if !ou.is_empty() {
            *counts.entry(ou).or_insert(0) += 1;
        }
    }
    counts
}

#[derive(Properties, PartialEq)]
pub struct OuPickerProps {
    pub ous: Vec<String>,
    #[prop_or_default]
    pub domain: Option<String>,
    /// Selected OU as a tree key (`""` for realm, `"people"`, `"people\\labs"`) or `"All"`.
    pub current: String,
    pub on_pick: Callback<String>,
    /// Tree keys that cannot be picked.
    #[prop_or_default]
    pub off: Vec<String>,
    /// Trailing content at the right of rows (counts, badges).
    #[prop_or_default]
    pub trailing: HashMap<String, Html>,
    /// Optional static footer pinned beneath the scrollable tree.
    #[prop_or_default]
    pub footer: Html,
    #[prop_or_default]
    pub id: Option<String>,
    /// Stretch trigger and menu to match form controls inside forms and modals.
    #[prop_or_default]
    pub full_width: bool,
    /// Incrementing this closes an open dropdown (used by footer actions).
    #[prop_or_default]
    pub close_tick: u32,
}

/// Modular OU tree dropdown shared by toolbars, forms, and modals.
#[function_component(OuPicker)]
pub fn ou_picker(props: &OuPickerProps) -> Html {
    let open = use_state(|| false);
    {
        let open = open.clone();
        use_effect_with_deps(
            move |_: &u32| {
                open.set(false);
                || ()
            },
            props.close_tick,
        );
    }
    let key = key_of(&props.current);
    let path = path_words(&key, props.domain.as_deref());
    let toggle = {
        let open = open.clone();
        Callback::from(move |_: MouseEvent| open.set(!*open))
    };
    let close = {
        let open = open.clone();
        Callback::from(move |_: MouseEvent| open.set(false))
    };
    let on_escape = {
        let open = open.clone();
        Callback::from(move |e: KeyboardEvent| {
            if e.key() == "Escape" && *open {
                e.stop_propagation();
                open.set(false);
            }
        })
    };
    let on_pick = {
        let open = open.clone();
        let on_pick = props.on_pick.clone();
        Callback::from(move |picked: String| {
            open.set(false);
            on_pick.emit(picked);
        })
    };
    let wide = props.full_width;
    html! {
      <div class="position-relative" onkeydown={on_escape}>
        <button type="button" id={props.id.clone()}
          class={classes!(
            "btn",
            "btn-outline-secondary",
            "d-flex",
            "align-items-center",
            "gap-2",
            wide.then_some("w-100 justify-content-between"),
          )}
          aria-label={format!("Organizational unit: {path}")} aria-expanded={open.to_string()}
          onclick={toggle}>
          <span class="d-flex align-items-center gap-2 text-truncate" style="min-width: 0;">
            <i class="bi-diagram-3 flex-shrink-0" aria-hidden="true"></i>
            <span class={classes!("text-truncate", (!wide).then_some("ou-path"))}>{&path}</span>
          </span>
          <i class="bi-chevron-down small flex-shrink-0" aria-hidden="true"></i>
        </button>
        { if *open { html! {
          <>
          <button type="button" class="ou-menu-backdrop" aria-label="Close" onclick={close}></button>
          <div class={classes!(
              "dropdown-menu", "show", "py-2", "d-flex", "flex-column", "ou-menu",
              wide.then_some("ou-menu-wide"),
            )} data-bs-popper="none">
            <div class="pt-box-list">
              <OuTree
                ous={props.ous.clone()}
                domain={props.domain.clone()}
                selected={Some(key)}
                on_pick={on_pick}
                off={props.off.clone()}
                trailing={props.trailing.clone()} />
            </div>
            {props.footer.clone()}
          </div>
          </>
        }} else { html! {} }}
      </div>
    }
}

#[derive(Properties, PartialEq)]
pub struct OuDropdownProps {
    pub ous: Vec<String>,
    #[prop_or_default]
    pub domain: Option<String>,
    /// The OU the table shows, as its filter names it ("All" for the realm).
    pub current: String,
    /// Entries in each OU, by tree key.
    #[prop_or_default]
    pub counts: HashMap<String, usize>,
    pub on_ou_changed: Callback<String>,
    /// Whether the menu also holds Create OU and Delete OU; a plain filter does not. The four
    /// below are for those two alone.
    #[prop_or(true)]
    pub manages: bool,
    /// "people" or "groups": where a new OU starts and where a deleted OU's members go.
    #[prop_or_default]
    pub default_primary: String,
    #[prop_or_default]
    pub on_ou_created: Callback<String>,
    #[prop_or_default]
    pub on_ou_deleted: Callback<String>,
    #[prop_or_default]
    pub on_error: Callback<Error>,
}

/// The directory tree as a drop-down that leads a toolbar: it picks the OU a table shows, and
/// holds Create OU and Delete OU, or is a filter alone.
#[function_component(OuDropdown)]
pub fn ou_dropdown(props: &OuDropdownProps) -> Html {
    let close_tick = use_state(|| 0u32);
    let create = use_state(|| 0u32);
    let delete = use_state(|| 0u32);
    let on_pick = props.on_ou_changed.reform(|key: String| filter_of(&key));
    // Each opens its dialog and shuts the menu.
    let asks = |count: &UseStateHandle<u32>| {
        let (close_tick, count) = (close_tick.clone(), count.clone());
        Callback::from(move |_: MouseEvent| {
            close_tick.set(*close_tick + 1);
            count.set(*count + 1);
        })
    };
    let trailing: HashMap<String, Html> = props
        .counts
        .iter()
        .map(|(ou, count)| (ou.clone(), count_html(*count)))
        .collect();
    let footer = if props.manages {
        ou_buttons(asks(&create), asks(&delete))
    } else {
        html! {}
    };
    html! {
      <>
        <OuPicker
          ous={props.ous.clone()}
          domain={props.domain.clone()}
          current={props.current.clone()}
          on_pick={on_pick}
          trailing={trailing.clone()}
          footer={footer}
          close_tick={*close_tick} />
        { if props.manages { html! {
          <>
            <CreateOu
              ous={props.ous.clone()}
              domain={props.domain.clone()}
              default_primary={props.default_primary.clone()}
              open={*create}
              on_ou_created={props.on_ou_created.clone()}
              on_error={props.on_error.clone()} />
            <DeleteOu
              ou={props.current.clone()}
              ous={props.ous.clone()}
              domain={props.domain.clone()}
              open={*delete}
              trailing={trailing}
              on_ou_deleted={props.on_ou_deleted.clone()}
              on_error={props.on_error.clone()} />
          </>
        }} else { html! {} }}
      </>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_each_entry_counts_in_its_ou_and_in_the_realm() {
        let ous = ["people", "people\\labs", "people", ""].map(str::to_owned);
        let counts = ou_counts(ous);
        assert_eq!(counts[""], 4);
        assert_eq!(counts["people"], 2);
        assert_eq!(counts["people\\labs"], 1);
        assert_eq!(counts.len(), 3);
    }
}
