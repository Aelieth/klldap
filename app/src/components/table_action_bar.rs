use crate::components::{
    change_ou::{ChangeOu, OuChangeKind},
    router::{AppRoute, Link},
    search::SearchControls,
};
use yew::prelude::*;

#[derive(Properties, PartialEq)]
pub struct TableActionBarProps {
    pub create_route: AppRoute,
    pub create_label: String,
    pub create_icon: String,
    #[prop_or_default]
    pub create_disabled: bool,
    /// Without an OU kind, `children` stand where "Change OU" is.
    #[prop_or_default]
    pub kind: Option<OuChangeKind>,
    #[prop_or_default]
    pub ous: Vec<String>,
    #[prop_or_default]
    pub on_ou_changed: Callback<String>,
    #[prop_or_default]
    pub on_error: Callback<anyhow::Error>,
    pub search_field: String,
    pub search_term: String,
    pub search_fields: Vec<String>,
    pub on_search_field_changed: Callback<String>,
    pub on_search_term_changed: Callback<String>,
    #[prop_or_default]
    pub children: Children,
}

#[function_component(TableActionBar)]
pub fn table_action_bar(props: &TableActionBarProps) -> Html {
    let change_ou_html = match &props.kind {
        Some(kind) => html! {
            <ChangeOu
                kind={kind.clone()}
                ous={props.ous.clone()}
                on_ou_changed={props.on_ou_changed.clone()}
                on_error={props.on_error.clone()} />
        },
        None => html! { for props.children.iter() },
    };

    html! {
        <div class="row g-3 align-items-end mb-3">
            <div class="col-auto">
                <Link
                    classes={classes!("btn", "btn-primary", props.create_disabled.then_some("disabled"))}
                    to={props.create_route.clone()}
                    disabled={props.create_disabled}>
                    <i class={props.create_icon.clone()}></i>
                    { " " }
                    { &props.create_label }
                </Link>
            </div>
            <div class="col-auto">
                { change_ou_html }
            </div>
            <SearchControls
                search_field={props.search_field.clone()}
                search_term={props.search_term.clone()}
                on_search_field_changed={props.on_search_field_changed.clone()}
                on_search_term_changed={props.on_search_term_changed.clone()}
                search_fields={props.search_fields.clone()}
            />
        </div>
    }
}
