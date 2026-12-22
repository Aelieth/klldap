use crate::infra::tooltip::Tooltip;
use web_sys::Element;
use yew::prelude::*;

#[derive(Properties, PartialEq)]
pub struct InfoTipProps {
    /// What the tooltip says. It may change while the page is open.
    pub text: String,
}

/// The info icon that carries a description in a tooltip, on hover and on keyboard focus.
#[function_component(InfoTip)]
pub fn info_tip(props: &InfoTipProps) -> Html {
    let icon = use_node_ref();
    use_effect_with_deps(
        // Bootstrap reads the title once, when the tooltip is made: a new text needs a new one.
        |(icon, _text): &(NodeRef, String)| {
            let tooltip = icon.cast::<Element>().map(Tooltip::new);
            move || {
                if let Some(tooltip) = tooltip {
                    tooltip.dispose();
                }
            }
        },
        (icon.clone(), props.text.clone()),
    );
    html! {
      <i class="bi-info-circle text-muted small ms-1 info-tip" tabindex="0" role="img"
        aria-label={props.text.clone()}
        data-bs-toggle="tooltip" data-bs-placement="top"
        title={props.text.clone()}
        ref={icon}></i>
    }
}
