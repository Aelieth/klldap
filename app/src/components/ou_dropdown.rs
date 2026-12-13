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
      <div class="border-top mt-2 pt-2 px-2 d-flex gap-2">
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
pub struct OuDropdownProps {
    pub ous: Vec<String>,
    #[prop_or_default]
    pub domain: Option<String>,
    /// The OU the table shows, as its filter names it ("All" for the realm).
    pub current: String,
    /// Entries in each OU, by tree key.
    #[prop_or_default]
    pub counts: HashMap<String, usize>,
    /// "people" or "groups": where a new OU starts and where a deleted OU's members go.
    pub default_primary: String,
    pub on_ou_changed: Callback<String>,
    pub on_ou_created: Callback<String>,
    pub on_ou_deleted: Callback<String>,
    pub on_error: Callback<Error>,
}

/// The directory tree as a drop-down that leads a toolbar: it picks the OU a table shows, and
/// holds Create OU and Delete OU.
#[function_component(OuDropdown)]
pub fn ou_dropdown(props: &OuDropdownProps) -> Html {
    let open = use_state(|| false);
    let create = use_state(|| 0u32);
    let delete = use_state(|| 0u32);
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
            if e.key() == "Escape" {
                open.set(false);
            }
        })
    };
    let on_pick = {
        let open = open.clone();
        let on_ou_changed = props.on_ou_changed.clone();
        Callback::from(move |key: String| {
            open.set(false);
            on_ou_changed.emit(filter_of(&key));
        })
    };
    // Each opens its dialog and shuts the menu.
    let asks = |count: &UseStateHandle<u32>| {
        let (open, count) = (open.clone(), count.clone());
        Callback::from(move |_: MouseEvent| {
            open.set(false);
            count.set(*count + 1);
        })
    };
    let trailing = props.counts.iter();
    let trailing: HashMap<String, Html> = trailing
        .map(|(ou, count)| (ou.clone(), count_html(*count)))
        .collect();
    html! {
      <div class="position-relative" onkeydown={on_escape}>
        <button type="button" class="btn btn-outline-secondary d-flex align-items-center gap-2"
          aria-label={format!("Organizational unit: {path}")} aria-expanded={open.to_string()}
          onclick={toggle}>
          <i class="bi-diagram-3" aria-hidden="true"></i>
          <span class="text-truncate ou-path">{&path}</span>
          <i class="bi-chevron-down small" aria-hidden="true"></i>
        </button>
        { if *open { html! {
          <>
          <button type="button" class="ou-menu-backdrop" aria-label="Close" onclick={close}></button>
          <div class="dropdown-menu show py-2 ou-menu" data-bs-popper="none">
            <OuTree
              ous={props.ous.clone()}
              domain={props.domain.clone()}
              selected={Some(key.clone())}
              on_pick={on_pick}
              trailing={trailing.clone()} />
            {ou_buttons(asks(&create), asks(&delete))}
          </div>
          </>
        }} else { html! {} }}
        <CreateOu
          ous={props.ous.clone()}
          default_primary={props.default_primary.clone()}
          open={*create}
          on_ou_created={props.on_ou_created.clone()}
          on_error={props.on_error.clone()} />
        <DeleteOu
          ou={props.current.clone()}
          ous={props.ous.clone()}
          domain={props.domain.clone()}
          reassign_to={format!("'{}'", props.default_primary)}
          open={*delete}
          trailing={trailing}
          on_ou_deleted={props.on_ou_deleted.clone()}
          on_error={props.on_error.clone()} />
      </div>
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
