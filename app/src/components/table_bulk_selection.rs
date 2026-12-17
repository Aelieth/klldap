#[derive(Default, Clone, PartialEq)]
pub struct TableBulkSelection<T: Clone + PartialEq> {
    pub selected: Vec<T>,
}

impl<T: Clone + PartialEq> TableBulkSelection<T> {
    pub fn toggle(&mut self, item: T) {
        if self.selected.contains(&item) {
            self.selected.retain(|i| i != &item);
        } else {
            self.selected.push(item);
        }
    }

    /// What the box in the header does: it clears the selection when every row on show is
    /// ticked, and otherwise ticks exactly the rows on show. Counting the ticks is not enough:
    /// a row ticked under another filter would then make the box clear instead of tick.
    pub fn toggle_all(&mut self, all_filtered: &[T]) {
        if self.all_selected(all_filtered) {
            self.selected.clear();
        } else {
            self.selected = all_filtered.to_vec();
        }
    }

    /// What the box in a dialog's header does: it ticks or clears the rows on show, and leaves the
    /// ticks made under another search or filter as they are.
    pub fn toggle_shown(&mut self, shown: &[T]) {
        let all = self.all_selected(shown);
        self.selected.retain(|item| !shown.contains(item));
        if !all {
            self.selected.extend_from_slice(shown);
        }
    }

    pub fn clear(&mut self) {
        self.selected.clear();
    }

    pub fn is_selected(&self, item: &T) -> bool {
        self.selected.contains(item)
    }

    pub fn all_selected(&self, filtered: &[T]) -> bool {
        !filtered.is_empty() && filtered.iter().all(|item| self.is_selected(item))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_the_header_box_ticks_the_rows_on_show_whatever_was_ticked_before() {
        let mut selection = TableBulkSelection::<i64>::default();
        selection.toggle(6);
        // One row is ticked, and one other row is on show: the box ticks the one on show.
        selection.toggle_all(&[8]);
        assert_eq!(selection.selected, [8]);
        selection.toggle_all(&[8]);
        assert!(selection.selected.is_empty());
        selection.toggle_all(&[]);
        assert!(selection.selected.is_empty());
        selection.toggle_all(&[1, 2]);
        assert!(selection.all_selected(&[1, 2]) && !selection.all_selected(&[]));
    }

    #[test]
    fn test_a_dialogs_header_box_keeps_the_ticks_of_another_search() {
        let mut selection = TableBulkSelection::<i64>::default();
        selection.toggle(6);
        selection.toggle_shown(&[8, 9]);
        assert_eq!(selection.selected, [6, 8, 9]);
        selection.toggle_shown(&[8, 9]);
        assert_eq!(selection.selected, [6]);
    }
}
