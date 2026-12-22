use crate::infra::form_utils::{input_value, select_value};
use yew::prelude::*;

#[derive(Properties, PartialEq)]
pub struct Props {
    pub search_field: String,
    pub search_term: String,
    pub on_search_field_changed: Callback<String>,
    pub on_search_term_changed: Callback<String>,
    pub search_fields: Vec<String>,
    /// The toolbar opens with tabs or a directory drop-down: the search box gives up their gap.
    #[prop_or_default]
    pub after_lead: bool,
}

#[function_component(SearchControls)]
pub fn search_controls(props: &Props) -> Html {
    html! {
        <>
            { if props.search_fields.len() > 1 { html! {
                <div class="col-md-2 ms-auto">
                    <select class="form-select" aria-label="Search field" onchange={props.on_search_field_changed.reform(|e: Event| {
                        select_value(&e)
                    })}>
                        { for props.search_fields.iter().map(|f| html! {
                            <option value={f.clone()} selected={f == &props.search_field}>{f}</option>
                        }) }
                    </select>
                </div>
            }} else { html! {} }}
            <div class={classes!(
                "col-md-4",
                (props.search_fields.len() < 2).then_some("ms-auto"),
                props.after_lead.then_some("tb-search"),
            )}>
                <input type="text" class="form-control" aria-label="Search" placeholder="Type to search..." value={props.search_term.clone()}
                oninput={props.on_search_term_changed.reform(|e: InputEvent| {
                    input_value(&e)
                })} />
            </div>
        </>
    }
}
