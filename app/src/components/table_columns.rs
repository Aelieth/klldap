//! Shared resizable fixed-layout table columns with `localStorage` persistence.
use crate::components::table_sort::{Sort, sort_button};
use std::collections::BTreeMap;
use yew::prelude::*;

pub const SELECT_COL_WIDTH: u32 = 32;
pub const STATUS_COL_WIDTH: u32 = 32;
pub const MAX_COL_WIDTH: u32 = 1200;
pub const STORAGE_PREFIX: &str = "klldap.table.cols.v1.";

const MAX_STORED_COLS: usize = 64;
const MAX_KEY_LEN: usize = 64;

/// Width bounds and storage identity for one column in a fixed-layout table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColSpec {
    /// Stable storage key within the table (empty for fixed non-resizable columns).
    pub id: &'static str,
    /// Initial width in pixels (also the minimum floor for unpinned flex columns).
    pub initial: u32,
    /// Minimum width in pixels when dragged by the user.
    pub min: u32,
    /// Whether the user can drag-resize this column.
    pub resizable: bool,
    /// Grow-only fill: takes spare container width until explicitly dragged by the user.
    pub flex: bool,
}

impl ColSpec {
    pub const fn resizable(id: &'static str, initial: u32, min: u32) -> Self {
        Self {
            id,
            initial,
            min,
            resizable: true,
            flex: false,
        }
    }

    /// Grow-only flex column: takes spare width above `initial` until dragged by the user.
    /// If a table has multiple flex columns, give them equal `initial` widths so CSS fixed
    /// layout's equal split keeps every flex column at or above its default.
    pub const fn flex(id: &'static str, initial: u32, min: u32) -> Self {
        Self {
            id,
            initial,
            min,
            resizable: true,
            flex: true,
        }
    }

    pub const fn fixed(width: u32) -> Self {
        Self {
            id: "",
            initial: width,
            min: width,
            resizable: false,
            flex: false,
        }
    }
}

/// Drag and reset events emitted by a column's resize handle.
#[derive(Clone, Debug)]
pub enum ColAction {
    StartDrag {
        id: &'static str,
        start_x: i32,
        min: u32,
        initial: u32,
        #[cfg(target_arch = "wasm32")]
        handle: Option<web_sys::Element>,
        on_action: Callback<ColAction>,
    },
    Commit {
        id: &'static str,
        width: u32,
        min: u32,
        drag_id: u64,
    },
    EndDrag(u64),
    Reset(&'static str),
}

/// Per-table column width state, active drag listeners, and `localStorage` persistence.
pub struct TableColumns {
    table_id: &'static str,
    overrides: BTreeMap<String, u32>,
    drag_id: u64,
    #[cfg(target_arch = "wasm32")]
    drag: Option<ActiveDrag>,
}

impl TableColumns {
    /// Load remembered column overrides for `table_id` (safe fallback on missing/corrupt data).
    pub fn load(table_id: &'static str) -> Self {
        let key = format!("{STORAGE_PREFIX}{table_id}");
        let overrides = load_storage(&key)
            .map(|raw| parse_widths(&raw))
            .unwrap_or_default();
        Self {
            table_id,
            overrides,
            drag_id: 0,
            #[cfg(target_arch = "wasm32")]
            drag: None,
        }
    }

    fn is_flex(&self, spec: ColSpec) -> bool {
        spec.flex && !self.overrides.contains_key(spec.id)
    }

    pub fn width(&self, spec: ColSpec) -> u32 {
        if !spec.resizable {
            return spec.initial;
        }
        let lo = spec.min.min(MAX_COL_WIDTH);
        self.overrides
            .get(spec.id)
            .copied()
            .unwrap_or(spec.initial)
            .clamp(lo, MAX_COL_WIDTH)
    }

    pub fn total_width(&self, specs: &[ColSpec]) -> u32 {
        specs
            .iter()
            .fold(0u32, |acc, &spec| acc.saturating_add(self.width(spec)))
    }

    /// Table width style: grow-only `100%` with `min-width` floor while any flex column is
    /// unpinned; exact pixel width once every flex column is user-pinned.
    pub fn table_style(&self, specs: &[ColSpec]) -> String {
        let total = self.total_width(specs);
        if specs.iter().any(|&spec| self.is_flex(spec)) {
            format!("width: 100%; min-width: {total}px;")
        } else {
            format!("width: {total}px;")
        }
    }

    pub fn colgroup(&self, specs: &[ColSpec]) -> Html {
        html! {
          <colgroup>
            { for specs.iter().map(|&spec| {
              let is_flex = self.is_flex(spec);
              let style = (!is_flex).then(|| format!("width: {}px;", self.width(spec)));
              let col_id = spec.resizable.then_some(spec.id);
              let flex = is_flex.then_some("1");
              html! { <col data-col={col_id} data-flex={flex} style={style} /> }
            })}
          </colgroup>
        }
    }

    /// Apply a resize action. Returns `true` only when the virtual DOM needs a re-render.
    pub fn apply(&mut self, action: ColAction) -> bool {
        match action {
            ColAction::StartDrag {
                id,
                start_x,
                min,
                initial,
                #[cfg(target_arch = "wasm32")]
                handle,
                on_action,
            } => {
                self.drag_id = self.drag_id.wrapping_add(1);
                let drag_id = self.drag_id;
                let spec_width = self
                    .overrides
                    .get(id)
                    .copied()
                    .unwrap_or(initial)
                    .clamp(min.min(MAX_COL_WIDTH), MAX_COL_WIDTH);
                #[cfg(target_arch = "wasm32")]
                {
                    self.drag = handle.and_then(|el| {
                        ActiveDrag::start(el, id, start_x, spec_width, min, drag_id, on_action)
                    });
                }
                #[cfg(not(target_arch = "wasm32"))]
                {
                    let _ = (id, start_x, spec_width, drag_id, on_action);
                }
                false
            }
            ColAction::Commit {
                id,
                width,
                min,
                drag_id,
            } => {
                if drag_id != self.drag_id {
                    return false;
                }
                #[cfg(target_arch = "wasm32")]
                {
                    self.drag = None;
                }
                let clamped = width.clamp(min.min(MAX_COL_WIDTH), MAX_COL_WIDTH);
                self.overrides.insert(id.to_owned(), clamped);
                self.save();
                true
            }
            ColAction::EndDrag(drag_id) => {
                if drag_id == self.drag_id {
                    #[cfg(target_arch = "wasm32")]
                    {
                        self.drag = None;
                    }
                }
                false
            }
            ColAction::Reset(id) => {
                self.drag_id = self.drag_id.wrapping_add(1);
                #[cfg(target_arch = "wasm32")]
                {
                    self.drag = None;
                }
                let removed = self.overrides.remove(id).is_some();
                if removed {
                    self.save();
                }
                removed
            }
        }
    }

    /// Sortable header cell with a right-edge resize handle when `spec.resizable` is true.
    pub fn sort_header<K: Copy + PartialEq + 'static>(
        &self,
        spec: ColSpec,
        head: (&'static str, Option<&'static str>, K),
        sort: Sort<K>,
        on_sort: &Callback<K>,
        on_col: &Callback<ColAction>,
        class: &'static str,
    ) -> Html {
        let (label, words, key) = head;
        let (button, aria) = sort_button(label, words, key, sort, on_sort);
        let classes = classes!(
            "fw-bold",
            "fs-8",
            spec.resizable.then_some("tbl-col-resizable"),
            class,
        );
        html! {
          <th class={classes} aria-sort={aria}>
            {button}
            {self.resize_handle(spec, words.unwrap_or(label), on_col)}
          </th>
        }
    }

    fn resize_handle(
        &self,
        spec: ColSpec,
        label: &'static str,
        on_action: &Callback<ColAction>,
    ) -> Html {
        if !spec.resizable {
            return html! {};
        }
        let id = spec.id;
        let onmousedown = {
            let on_action = on_action.clone();
            Callback::from(move |e: MouseEvent| {
                if e.button() != 0 || e.detail() > 1 {
                    return;
                }
                e.prevent_default();
                e.stop_propagation();
                #[cfg(target_arch = "wasm32")]
                let handle = {
                    use wasm_bindgen::JsCast;
                    e.target()
                        .and_then(|target| target.dyn_into::<web_sys::Element>().ok())
                        .and_then(|el| el.closest(".tbl-col-resizer").ok().flatten())
                };
                on_action.emit(ColAction::StartDrag {
                    id,
                    start_x: e.client_x(),
                    min: spec.min,
                    initial: spec.initial,
                    #[cfg(target_arch = "wasm32")]
                    handle,
                    on_action: on_action.clone(),
                });
            })
        };
        let onclick = Callback::from(|e: MouseEvent| e.stop_propagation());
        let ondblclick = {
            let on_action = on_action.clone();
            Callback::from(move |e: MouseEvent| {
                e.prevent_default();
                e.stop_propagation();
                on_action.emit(ColAction::Reset(id));
            })
        };
        html! {
          <span
            class="tbl-col-resizer"
            role="separator"
            aria-orientation="vertical"
            aria-label={format!("Resize {label} column")}
            title="Drag to resize; double-click to reset"
            {onmousedown}
            {onclick}
            {ondblclick}
          />
        }
    }

    fn save(&self) {
        let key = format!("{STORAGE_PREFIX}{}", self.table_id);
        let serialized = serialize_widths(&self.overrides);
        save_storage(&key, serialized.as_deref());
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn clamp_drag(start_width: u32, delta: i32, min: u32) -> u32 {
    let next = i64::from(start_width) + i64::from(delta);
    let lo = i64::from(min.min(MAX_COL_WIDTH));
    let hi = i64::from(MAX_COL_WIDTH);
    next.clamp(lo, hi) as u32
}

#[cfg(any(target_arch = "wasm32", test))]
fn parse_table_px(style: &str) -> Option<u32> {
    let mut width = None;
    for decl in style.split(';') {
        let Some((name, val)) = decl.split_once(':') else {
            continue;
        };
        let px = || val.trim().strip_suffix("px")?.trim().parse().ok();
        match name.trim() {
            "min-width" => return px(),
            "width" => width = px(),
            _ => {}
        }
    }
    width
}

fn parse_widths(raw: &str) -> BTreeMap<String, u32> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (key, value) in map {
        if out.len() >= MAX_STORED_COLS {
            break;
        }
        if key.is_empty() || key.len() > MAX_KEY_LEN {
            continue;
        }
        if let Some(width) = value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&w| w > 0 && w <= MAX_COL_WIDTH)
        {
            out.insert(key, width);
        }
    }
    out
}

fn serialize_widths(widths: &BTreeMap<String, u32>) -> Option<String> {
    if widths.is_empty() {
        return None;
    }
    serde_json::to_string(widths).ok()
}

#[cfg(target_arch = "wasm32")]
struct ActiveDrag {
    window: web_sys::Window,
    handle: web_sys::Element,
    on_move: wasm_bindgen::closure::Closure<dyn FnMut(MouseEvent)>,
    on_up: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::Event)>,
    on_blur: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::Event)>,
}

#[cfg(target_arch = "wasm32")]
impl ActiveDrag {
    fn start(
        handle: web_sys::Element,
        id: &'static str,
        start_x: i32,
        spec_width: u32,
        min: u32,
        drag_id: u64,
        on_action: Callback<ColAction>,
    ) -> Option<Self> {
        use std::{cell::Cell, rc::Rc};
        use wasm_bindgen::{JsCast, closure::Closure};

        let window = web_sys::window()?;
        let th = handle.closest("th").ok()??;
        let table = th.closest("table").ok()??;
        let col = table
            .query_selector(&format!("colgroup > col[data-col=\"{id}\"]"))
            .ok()??;
        let other_flex = table
            .query_selector(&format!(
                "colgroup > col[data-flex]:not([data-col=\"{id}\"])"
            ))
            .ok()
            .flatten()
            .is_some();
        let measured = u32::try_from(th.client_width()).ok().filter(|&w| w > 0);
        let start_width = measured
            .unwrap_or(spec_width)
            .clamp(min.min(MAX_COL_WIDTH), MAX_COL_WIDTH);
        let base_other = table
            .get_attribute("style")
            .as_deref()
            .and_then(parse_table_px)
            .unwrap_or(spec_width)
            .saturating_sub(spec_width);

        let ended = Rc::new(Cell::new(false));
        let moved = Rc::new(Cell::new(false));
        let last_width = Rc::new(Cell::new(start_width));

        let on_move = {
            let ended = Rc::clone(&ended);
            let moved = Rc::clone(&moved);
            let last_width = Rc::clone(&last_width);
            Closure::<dyn FnMut(MouseEvent)>::new(move |e: MouseEvent| {
                if ended.get() {
                    return;
                }
                let width = clamp_drag(start_width, e.client_x() - start_x, min);
                if moved.get() && width == last_width.get() {
                    return;
                }
                moved.set(true);
                last_width.set(width);
                let _ = col.set_attribute("style", &format!("width: {width}px;"));
                let total = base_other.saturating_add(width);
                let table_css = if other_flex {
                    format!("width: 100%; min-width: {total}px;")
                } else {
                    format!("width: {total}px;")
                };
                let _ = table.set_attribute("style", &table_css);
            })
        };

        let finish = |ended: Rc<Cell<bool>>,
                      moved: Rc<Cell<bool>>,
                      last_width: Rc<Cell<u32>>,
                      win: web_sys::Window,
                      el: web_sys::Element,
                      cb: Callback<ColAction>| {
            Closure::<dyn FnMut(web_sys::Event)>::new(move |_e: web_sys::Event| {
                if !ended.replace(true) {
                    set_resizing_attr(&win, false);
                    let _ = el.remove_attribute("data-dragging");
                    let action = if moved.get() {
                        ColAction::Commit {
                            id,
                            width: last_width.get(),
                            min,
                            drag_id,
                        }
                    } else {
                        ColAction::EndDrag(drag_id)
                    };
                    let cb = cb.clone();
                    wasm_bindgen_futures::spawn_local(async move {
                        cb.emit(action);
                    });
                }
            })
        };
        let on_up = finish(
            Rc::clone(&ended),
            Rc::clone(&moved),
            Rc::clone(&last_width),
            window.clone(),
            handle.clone(),
            on_action.clone(),
        );
        let on_blur = finish(
            ended,
            moved,
            last_width,
            window.clone(),
            handle.clone(),
            on_action,
        );

        let _ =
            window.add_event_listener_with_callback("mousemove", on_move.as_ref().unchecked_ref());
        let _ = window.add_event_listener_with_callback("mouseup", on_up.as_ref().unchecked_ref());
        let _ = window.add_event_listener_with_callback("blur", on_blur.as_ref().unchecked_ref());
        set_resizing_attr(&window, true);
        let _ = handle.set_attribute("data-dragging", "1");
        Some(Self {
            window,
            handle,
            on_move,
            on_up,
            on_blur,
        })
    }
}

#[cfg(target_arch = "wasm32")]
impl Drop for ActiveDrag {
    fn drop(&mut self) {
        use wasm_bindgen::JsCast;

        let _ = self.window.remove_event_listener_with_callback(
            "mousemove",
            self.on_move.as_ref().unchecked_ref(),
        );
        let _ = self
            .window
            .remove_event_listener_with_callback("mouseup", self.on_up.as_ref().unchecked_ref());
        let _ = self
            .window
            .remove_event_listener_with_callback("blur", self.on_blur.as_ref().unchecked_ref());
        set_resizing_attr(&self.window, false);
        let _ = self.handle.remove_attribute("data-dragging");
    }
}

#[cfg(target_arch = "wasm32")]
fn set_resizing_attr(window: &web_sys::Window, active: bool) {
    if let Some(root) = window.document().and_then(|d| d.document_element()) {
        if active {
            let _ = root.set_attribute("data-col-resizing", "1");
        } else {
            let _ = root.remove_attribute("data-col-resizing");
        }
    }
}

#[cfg(target_arch = "wasm32")]
fn load_storage(key: &str) -> Option<String> {
    web_sys::window()?
        .local_storage()
        .ok()??
        .get_item(key)
        .ok()?
}

#[cfg(not(target_arch = "wasm32"))]
fn load_storage(_key: &str) -> Option<String> {
    None
}

#[cfg(target_arch = "wasm32")]
fn save_storage(key: &str, value: Option<&str>) {
    let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) else {
        return;
    };
    match value {
        Some(v) => {
            let _ = storage.set_item(key, v);
        }
        None => {
            let _ = storage.remove_item(key);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn save_storage(_key: &str, _value: Option<&str>) {}

#[cfg(test)]
mod tests {
    use super::*;

    const SPECS: [ColSpec; 3] = [
        ColSpec::fixed(SELECT_COL_WIDTH),
        ColSpec::resizable("name", 200, 80),
        ColSpec::flex("email", 240, 100),
    ];

    #[test]
    fn test_parse_fallback_flex_fill_and_column_commit_reset() {
        assert!(parse_widths("not-json").is_empty());
        assert!(parse_widths("[1,2,3]").is_empty());
        let parsed =
            parse_widths(r#"{"name":50,"stale":180,"bad":"x","zero":0,"huge":99999,"":100}"#);
        let mut cols = TableColumns::load("users");
        cols.overrides = parsed;
        assert_eq!(cols.width(SPECS[0]), SELECT_COL_WIDTH);
        assert_eq!(cols.width(SPECS[1]), 80); // clamped up to spec.min
        assert_eq!(cols.width(SPECS[2]), 240);
        assert_eq!(cols.table_style(&SPECS), "width: 100%; min-width: 352px;");
        assert_eq!(parse_table_px(&cols.table_style(&SPECS)), Some(352));
        assert_eq!(parse_table_px("max-width: 500px; width: 472px;"), Some(472));
        assert_eq!(clamp_drag(200, -500, 80), 80);
        assert_eq!(clamp_drag(200, 5000, 80), MAX_COL_WIDTH);
        let commit = ColAction::Commit {
            id: "email",
            width: 360,
            min: 100,
            drag_id: 0,
        };
        assert!(cols.apply(commit.clone()));
        assert_eq!(cols.table_style(&SPECS), "width: 472px;");
        assert_eq!(parse_table_px(&cols.table_style(&SPECS)), Some(472));
        assert!(cols.apply(ColAction::Reset("email")));
        assert!(!cols.apply(commit) && !cols.apply(ColAction::EndDrag(0)));
        assert_eq!(cols.table_style(&SPECS), "width: 100%; min-width: 352px;");
        assert!(serialize_widths(&BTreeMap::new()).is_none());
    }
}
