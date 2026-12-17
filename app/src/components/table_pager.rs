//! Shared 25 / 50 / 100 pagination state and compact Bootstrap bar for list tables.
use crate::infra::form_utils::select_value;
use yew::prelude::*;

pub const PAGE_SIZES: [usize; 3] = [25, 50, 100];
pub const DEFAULT_PAGE_SIZE: usize = 25;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageAction {
    Prev,
    Next,
    Size(usize),
}

/// Client-side pagination state: zero-based page index and active page size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pager {
    pub page: usize,
    pub size: usize,
}

impl Default for Pager {
    fn default() -> Self {
        Self {
            page: 0,
            size: DEFAULT_PAGE_SIZE,
        }
    }
}

impl Pager {
    pub fn page_count(total: usize, size: usize) -> usize {
        total.max(1).div_ceil(size.max(1))
    }

    pub fn clamped_page(&self, total: usize) -> usize {
        self.page.min(Self::page_count(total, self.size) - 1)
    }

    pub fn slice<'a, T>(&self, items: &'a [T]) -> &'a [T] {
        let size = self.size.max(1);
        let page = self.clamped_page(items.len());
        let start = page.saturating_mul(size).min(items.len());
        let end = start.saturating_add(size).min(items.len());
        &items[start..end]
    }

    pub fn reset(&mut self) {
        self.page = 0;
    }

    pub fn set_size(&mut self, size: usize) {
        if PAGE_SIZES.contains(&size) {
            self.size = size;
            self.page = 0;
        }
    }

    pub fn prev(&mut self) {
        self.page = self.page.saturating_sub(1);
    }

    pub fn next(&mut self, total: usize) {
        let last = Self::page_count(total, self.size) - 1;
        self.page = self.page.min(last).saturating_add(1).min(last);
    }

    pub fn apply(&mut self, action: PageAction, total: usize) {
        match action {
            PageAction::Prev => self.prev(),
            PageAction::Next => self.next(total),
            PageAction::Size(size) => self.set_size(size),
        }
    }

    /// Compact pager bar for a client-side sliced list; hidden when empty.
    pub fn view(&self, total: usize, on_action: &Callback<PageAction>) -> Html {
        if total == 0 {
            return html! {};
        }
        let size = self.size.max(1);
        let page = self.clamped_page(total);
        let pages = Self::page_count(total, size);
        let shown = total.saturating_sub(page.saturating_mul(size)).min(size);
        let summary = range_label(page, size, shown, total);
        pager_bar(
            page,
            pages,
            size,
            page > 0,
            page + 1 < pages,
            summary,
            on_action,
        )
    }
}

pub fn range_label(page: usize, size: usize, shown: usize, total: usize) -> String {
    if total == 0 || shown == 0 {
        return format!("0 of {total}");
    }
    let first = page * size + 1;
    let last = page * size + shown;
    if first == last {
        format!("{first} of {total}")
    } else {
        format!("{first}–{last} of {total}")
    }
}

/// Shared Bootstrap pager bar (used by both client-side `Pager` and cursor-paged logs).
/// Hides Previous / Page / Next when everything fits on one page, keeping count and size tidy.
pub fn pager_bar(
    page: usize,
    pages: usize,
    size: usize,
    has_prev: bool,
    has_next: bool,
    summary: String,
    on_action: &Callback<PageAction>,
) -> Html {
    let on_prev = on_action.reform(|_: MouseEvent| PageAction::Prev);
    let on_next = on_action.reform(|_: MouseEvent| PageAction::Next);
    let on_size = {
        let on_action = on_action.clone();
        Callback::from(move |e: Event| {
            if let Ok(picked) = select_value(&e).parse::<usize>() {
                on_action.emit(PageAction::Size(picked));
            }
        })
    };
    html! {
      <div class="row justify-content-between align-items-center g-2 mt-2">
        <div class="col-auto">
          { if pages > 1 { html! {
            <nav aria-label="Table pages">
              <ul class="pagination pagination-sm mb-0">
                <li class={classes!("page-item", (!has_prev).then_some("disabled"))}>
                  <button type="button" class="page-link" disabled={!has_prev} onclick={on_prev}>
                    <i class="bi-chevron-left me-1" aria-hidden="true"></i>
                    {"Previous"}
                  </button>
                </li>
                <li class="page-item disabled">
                  <span class="page-link text-muted">{format!("Page {} of {pages}", page + 1)}</span>
                </li>
                <li class={classes!("page-item", (!has_next).then_some("disabled"))}>
                  <button type="button" class="page-link" disabled={!has_next} onclick={on_next}>
                    {"Next"}
                    <i class="bi-chevron-right ms-1" aria-hidden="true"></i>
                  </button>
                </li>
              </ul>
            </nav>
          }} else { html! {} }}
        </div>
        <div class="col-auto d-flex align-items-center gap-2 text-muted small">
          <span>{summary}</span>
          <select class="form-select form-select-sm w-auto" aria-label="Rows per page" onchange={on_size}>
            { for PAGE_SIZES.iter().map(|&n| html! {
              <option value={n.to_string()} selected={size == n}>{format!("{n} / page")}</option>
            })}
          </select>
        </div>
      </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pager_slices_clamps_and_switches_size() {
        let items: Vec<usize> = (1..=60).collect();
        let mut pager = Pager::default();
        assert_eq!(pager.slice(&items).len(), 25);
        assert_eq!(pager.slice(&items)[0], 1);
        pager.next(items.len());
        assert_eq!(pager.slice(&items)[0], 26);
        pager.next(items.len());
        assert_eq!(
            pager.slice(&items),
            &[51, 52, 53, 54, 55, 56, 57, 58, 59, 60]
        );
        pager.next(items.len());
        assert_eq!(pager.page, 2);
        // Shrinking total clamps page cleanly.
        assert_eq!(pager.clamped_page(10), 0);
        assert_eq!(pager.slice(&items[..10]).len(), 10);
        // Changing size resets to page 0.
        pager.set_size(50);
        assert_eq!((pager.page, pager.size), (0, 50));
        assert_eq!(pager.slice(&items).len(), 50);
        assert_eq!(range_label(0, 25, 25, 60), "1–25 of 60");
        assert_eq!(range_label(0, 25, 1, 1), "1 of 1");
    }
}
