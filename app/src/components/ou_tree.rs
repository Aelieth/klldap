use crate::infra::ou_policy::{ROOT_OU, ROOT_OU_WIRE, flatten_ou_rows, ou_display_name};
use std::collections::{HashMap, HashSet};
use yew::prelude::*;

/// One organizational unit as the directory tree lists it: the realm first (key `""`), then each
/// primary OU with its secondaries under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeRow {
    pub key: String,
    pub label: String,
    pub depth: usize,
    pub kids: usize,
}

/// The directory tree of `ous`, in the order and under the names of `flatten_ou_rows`.
pub fn tree_rows(ous: &[String], domain: Option<&str>) -> Vec<TreeRow> {
    let flat = flatten_ou_rows(ous);
    let depth = |key: &str, prefix: &str| match (key.is_empty(), prefix.is_empty()) {
        (true, _) => 0,
        (false, true) => 1,
        (false, false) => 2,
    };
    let depths: Vec<usize> = flat.iter().map(|r| depth(&r.key, &r.prefix)).collect();
    let rows = flat.into_iter().enumerate().map(|(at, row)| {
        let below = depths[at + 1..].iter().take_while(|d| **d > depths[at]);
        TreeRow {
            label: match row.key.is_empty() {
                true => ou_display_name(ROOT_OU_WIRE, domain),
                false => row.leaf,
            },
            kids: below.filter(|d| **d == depths[at] + 1).count(),
            depth: depths[at],
            key: row.key,
        }
    });
    rows.collect()
}

/// The keys above `key` in the tree, the realm's included.
pub fn keys_above(key: &str) -> Vec<String> {
    match key.split_once('\\') {
        _ if key.is_empty() => Vec::new(),
        Some((primary, _)) => vec![String::new(), primary.to_owned()],
        None => vec![String::new()],
    }
}

/// The rows left on show once the OUs in `collapsed` are folded.
pub fn shown_rows<'a>(rows: &'a [TreeRow], collapsed: &HashSet<String>) -> Vec<&'a TreeRow> {
    let hidden = |row: &&TreeRow| keys_above(&row.key).iter().any(|k| collapsed.contains(k));
    rows.iter().filter(|row| !hidden(row)).collect()
}

/// An OU as the tables' filter names it: the realm is "All" there and `""` in the tree.
pub fn filter_of(key: &str) -> String {
    match key.is_empty() {
        true => ROOT_OU.to_owned(),
        false => key.to_owned(),
    }
}

/// The tree key of a table filter value.
pub fn key_of(filter: &str) -> String {
    match filter == ROOT_OU {
        true => ROOT_OU_WIRE.to_owned(),
        false => filter.to_owned(),
    }
}

/// As the server reads an OU, where it refuses a group: the realm, `people` and every OU under it.
fn reads_as_users(ou: &str) -> bool {
    let top = ou.split('\\').map(str::trim).find(|part| !part.is_empty());
    top.is_none_or(|top| top.eq_ignore_ascii_case("people"))
}

/// Tree keys disabled when picking a user OU or parent primary OU (only the realm root).
pub fn disabled_ous_for_users() -> Vec<String> {
    vec![ROOT_OU_WIRE.to_owned()]
}

/// Tree keys disabled when picking a group OU: the realm, `people`, and every OU under it.
pub fn disabled_ous_for_groups(ous: &[String]) -> Vec<String> {
    flatten_ou_rows(ous)
        .into_iter()
        .map(|row| row.key)
        .filter(|key| reads_as_users(key))
        .collect()
}

/// An OU's path from the realm down, as the drop-down's button reads.
pub fn path_words(key: &str, domain: Option<&str>) -> String {
    let realm = ou_display_name(ROOT_OU_WIRE, domain);
    let parts = key.split('\\').filter(|part| !part.is_empty());
    std::iter::once(realm.as_str())
        .chain(parts)
        .collect::<Vec<_>>()
        .join(" › ")
}

#[derive(Properties, PartialEq)]
pub struct OuTreeProps {
    pub ous: Vec<String>,
    #[prop_or_default]
    pub domain: Option<String>,
    /// The tree key of the OU that is picked, `""` for the realm; `None` for none.
    #[prop_or_default]
    pub selected: Option<String>,
    pub on_pick: Callback<String>,
    /// Keys that cannot be picked.
    #[prop_or_default]
    pub off: Vec<String>,
    /// What stands at the right of a row: a count, or a policy's label.
    #[prop_or_default]
    pub trailing: HashMap<String, Html>,
    /// Keys marked as blocking the rules from above.
    #[prop_or_default]
    pub blocked: HashSet<String>,
}

/// The directory tree: one row for each OU, the same in the drop-down, the dialogs and on Policies.
#[function_component(OuTree)]
pub fn ou_tree(props: &OuTreeProps) -> Html {
    let collapsed = use_state(HashSet::<String>::new);
    {
        // The picked OU is never left folded away.
        let collapsed = collapsed.clone();
        use_effect_with_deps(
            move |selected: &Option<String>| {
                let above = keys_above(selected.as_deref().unwrap_or_default());
                if above.iter().any(|k| collapsed.contains(k)) {
                    let mut open = (*collapsed).clone();
                    open.retain(|k| !above.contains(k));
                    collapsed.set(open);
                }
                || ()
            },
            props.selected.clone(),
        );
    }
    let rows = tree_rows(&props.ous, props.domain.as_deref());
    let row_html = |row: &TreeRow| {
        let on = props.selected.as_deref() == Some(row.key.as_str());
        let off = props.off.contains(&row.key);
        let open = !collapsed.contains(&row.key);
        let twist = match row.kids {
            0 => html! { <span class="ou-twist"></span> },
            _ => {
                let key = row.key.clone();
                let collapsed = collapsed.clone();
                let toggle = Callback::from(move |_: MouseEvent| {
                    let mut next = (*collapsed).clone();
                    if !next.remove(&key) {
                        next.insert(key.clone());
                    }
                    collapsed.set(next);
                });
                let (words, icon) = match open {
                    true => ("Collapse", "bi-chevron-down"),
                    false => ("Expand", "bi-chevron-right"),
                };
                html! {
                  <button type="button" class="ou-twist" aria-expanded={open.to_string()}
                    aria-label={format!("{words} {}", row.label)} onclick={toggle}>
                    <i class={icon} aria-hidden="true"></i>
                  </button>
                }
            }
        };
        let key = row.key.clone();
        html! {
          <div class={classes!("ou-row", on.then_some("ou-on"), off.then_some("ou-off"))}>
            <span class="d-flex align-items-center"
              style={format!("min-width: 0; padding-left: {:.1}rem", row.depth as f32 * 1.1)}>
              {twist}
              <button type="button" disabled={off} title={row.label.clone()}
                class={classes!("ou-pick", "stretched-link", "text-truncate",
                  (on || row.key.is_empty()).then_some("fw-semibold"))}
                onclick={props.on_pick.reform(move |_| key.clone())}>
                {&row.label}
              </button>
              { if props.blocked.contains(&row.key) { html! {
                <i class="bi-sign-stop-fill text-danger ms-1 flex-shrink-0" role="img"
                  aria-label="blocks rules from above"></i>
              }} else { html! {} }}
            </span>
            { props.trailing.get(&row.key).cloned().unwrap_or_default() }
          </div>
        }
    };
    html! { <>{ for shown_rows(&rows, &collapsed).into_iter().map(row_html) }</> }
}

/// A count at the right of a tree row; nothing for none.
pub fn count_html(count: usize) -> Html {
    match count {
        0 => html! {},
        n => html! { <span class="text-muted small">{n}</span> },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ous() -> Vec<String> {
        [
            "people",
            "people\\labs",
            "groups",
            "people\\admin",
            "servers",
        ]
        .map(str::to_owned)
        .to_vec()
    }

    #[test]
    fn test_the_tree_lists_the_realm_then_each_primary_with_its_secondaries() {
        let rows = tree_rows(&ous(), Some("example.com"));
        let said: Vec<(&str, usize, usize)> = rows
            .iter()
            .map(|r| (r.label.as_str(), r.depth, r.kids))
            .collect();
        assert_eq!(
            said,
            [
                ("EXAMPLE.COM", 0, 3),
                ("groups", 1, 0),
                ("people", 1, 2),
                ("admin", 2, 0),
                ("labs", 2, 0),
                ("servers", 1, 0),
            ]
        );
        assert_eq!(rows[3].key, "people\\admin");
        assert_eq!(tree_rows(&[], None)[0].label, "All");
    }

    #[test]
    fn test_a_folded_ou_hides_what_is_under_it() {
        let rows = tree_rows(&ous(), None);
        let folded = HashSet::from(["people".to_owned()]);
        let left: Vec<&str> = shown_rows(&rows, &folded)
            .iter()
            .map(|r| r.key.as_str())
            .collect();
        assert_eq!(left, ["", "groups", "people", "servers"]);
        let realm = HashSet::from([String::new()]);
        assert_eq!(shown_rows(&rows, &realm).len(), 1);
    }

    #[test]
    fn test_the_realm_is_all_to_the_tables_and_empty_to_the_tree() {
        assert_eq!(filter_of(""), "All");
        assert_eq!(key_of("All"), "");
        assert_eq!(key_of("people\\labs"), "people\\labs");
        assert_eq!(
            path_words("people\\labs", Some("example.com")),
            "EXAMPLE.COM › people › labs"
        );
        assert_eq!(path_words("", None), "All");
        assert_eq!(keys_above("people\\labs"), ["", "people"]);
        assert!(keys_above("").is_empty());
    }
}
