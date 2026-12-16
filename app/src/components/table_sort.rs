use std::cmp::Ordering;
use yew::prelude::*;

/// Which column a table is sorted by, and which way: the same on every page that sorts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sort<K> {
    pub key: K,
    pub descending: bool,
}

impl<K: Copy + PartialEq> Sort<K> {
    pub fn ascending(key: K) -> Self {
        Self {
            key,
            descending: false,
        }
    }

    pub fn descending(key: K) -> Self {
        Self {
            key,
            descending: true,
        }
    }

    /// A click on a header: the other way on the sorted column, ascending on any other.
    pub fn clicked(self, key: K) -> Self {
        match self.key == key {
            true => Self {
                key,
                descending: !self.descending,
            },
            false => Self::ascending(key),
        }
    }

    /// `ordering` as this sort wants it.
    pub fn directed(self, ordering: Ordering) -> Ordering {
        match self.descending {
            true => ordering.reverse(),
            false => ordering,
        }
    }
}

/// Text compared without regard to case, then by case so that the order is total.
pub fn compare_text(a: &str, b: &str) -> Ordering {
    a.chars()
        .flat_map(char::to_lowercase)
        .cmp(b.chars().flat_map(char::to_lowercase))
        .then_with(|| a.cmp(b))
}

/// A text column's order under `sort`: an empty cell comes last whichever way the sort runs.
pub fn compare_cells<K: Copy + PartialEq>(a: &str, b: &str, sort: Sort<K>) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        _ => sort.directed(compare_text(a, b)),
    }
}

/// A yes-or-no column's order under `sort`: the rows that have it come first when ascending.
pub fn compare_flags<K: Copy + PartialEq>(a: bool, b: bool, sort: Sort<K>) -> Ordering {
    sort.directed(b.cmp(&a))
}

/// The header of the column that marks a row's state with an icon: narrow, named for readers only.
pub fn status_header() -> Html {
    html! { <th class="status-col"><span class="visually-hidden">{"Status"}</span></th> }
}

/// A header cell that sorts by `key` when clicked. The rows of a table that sorts must carry no
/// `key`: Yew 0.19 misplaces keyed rows when their order changes. `words` names the column in the button's
/// title when the label is too short to; `class` and `style` go on the cell.
pub fn sort_header<K: Copy + PartialEq + 'static>(
    label: &'static str,
    words: Option<&'static str>,
    key: K,
    sort: Sort<K>,
    on_sort: &Callback<K>,
    class: &'static str,
    style: Option<&'static str>,
) -> Html {
    let sorted = sort.key == key;
    let (aria, icon) = match (sorted, sort.descending) {
        (false, _) => ("none", "bi bi-chevron-expand"),
        (true, false) => ("ascending", "bi bi-caret-up-fill"),
        (true, true) => ("descending", "bi bi-caret-down-fill"),
    };
    html! {
      <th class={classes!("fw-bold", "fs-8", class)} style={style} aria-sort={aria}>
        <button type="button"
          class={classes!("tbl-sort", sorted.then_some("tbl-sorted"))}
          title={format!("Sort by {}", words.unwrap_or(label))}
          onclick={on_sort.reform(move |_| key)}>
          {label}
          <i class={icon} aria-hidden="true"></i>
        </button>
      </th>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a_click_turns_the_sorted_column_and_starts_any_other_ascending() {
        let by_name = Sort::ascending("name");
        assert_eq!(
            [
                by_name.clicked("name"),
                by_name.clicked("name").clicked("name"),
                by_name.clicked("name").clicked("changed"),
            ],
            [
                Sort::descending("name"),
                Sort::ascending("name"),
                Sort::ascending("changed"),
            ]
        );
        let down = Sort::descending(());
        let mut cells = ["b", "", "a"];
        cells.sort_by(|a, b| compare_cells(a, b, down));
        assert_eq!(cells, ["b", "a", ""]);
        cells.sort_by(|a, b| compare_cells(a, b, Sort::ascending(())));
        assert_eq!(cells, ["a", "b", ""]);
        let mut flags = [false, true, false];
        flags.sort_by(|a, b| compare_flags(*a, *b, Sort::ascending(())));
        assert_eq!(flags, [true, false, false]);
        let mut names = ["bob", "Alice", "alice", "Carol"];
        names.sort_by(|a, b| Sort::descending(()).directed(compare_text(a, b)));
        assert_eq!(names, ["Carol", "bob", "alice", "Alice"]);
    }
}
