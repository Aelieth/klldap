use yew::{prelude::*, virtual_dom::AttrValue};

#[derive(Properties, PartialEq)]
pub struct ModalDialogProps {
    pub id: AttrValue,
    #[prop_or_default]
    pub label_id: Option<AttrValue>,
    #[prop_or_default]
    pub node_ref: NodeRef,
    #[prop_or_default]
    pub open: bool,
    #[prop_or_default]
    pub locked: bool,
    pub title: AttrValue,
    #[prop_or(AttrValue::Static("modal-dialog"))]
    pub dialog_class: AttrValue,
    pub on_close: Callback<()>,
    #[prop_or(AttrValue::Static(""))]
    pub confirm_label: AttrValue,
    #[prop_or(AttrValue::Static("btn btn-danger"))]
    pub confirm_class: AttrValue,
    #[prop_or_default]
    pub confirm_disabled: bool,
    #[prop_or_default]
    pub on_confirm: Callback<()>,
    #[prop_or_default]
    pub footer: Option<Html>,
    #[prop_or_default]
    pub children: Children,
}

#[function_component(ModalDialog)]
pub fn modal_dialog(props: &ModalDialogProps) -> Html {
    let label_id = props
        .label_id
        .clone()
        .unwrap_or_else(|| format!("{}Label", props.id).into());
    let footer = props.footer.clone().unwrap_or_else(|| {
        html! {
            <>
              <button type="button" class="btn btn-secondary" onclick={props.on_close.reform(|_| ())}>
                <i class="bi-x-circle me-2" aria-hidden="true"></i>
                {"Cancel"}
              </button>
              <button type="button" class={props.confirm_class.to_string()}
                disabled={props.confirm_disabled} onclick={props.on_confirm.reform(|_| ())}>
                <i class="bi-check-circle me-2" aria-hidden="true"></i>
                {&props.confirm_label}
              </button>
            </>
        }
    });
    let close = if props.locked {
        html! {}
    } else {
        html! {
          <button type="button" class="btn-close" aria-label="Close"
            onclick={props.on_close.reform(|_| ())} />
        }
    };
    let inner = html! {
        <div class={props.dialog_class.to_string()}>
          <div class="modal-content">
            <div class="modal-header">
              <h5 class="modal-title" id={label_id.clone()}>{&props.title}</h5>
              {close}
            </div>
            <div class="modal-body">{ for props.children.iter() }</div>
            <div class="modal-footer">{footer}</div>
          </div>
        </div>
    };
    let backdrop = props.locked.then_some("static");
    let keyboard = props.locked.then_some("false");
    if props.open {
        html! {
          <div class="modal fade show d-block pt-dialog" id={props.id.clone()} tabindex="-1"
            role="dialog" aria-modal="true" aria-labelledby={label_id}
            data-bs-backdrop={backdrop} data-bs-keyboard={keyboard}
            ref={props.node_ref.clone()}>
            {inner}
          </div>
        }
    } else {
        html! {
          <div class="modal fade" id={props.id.clone()} tabindex="-1"
            aria-labelledby={label_id} aria-hidden="true"
            data-bs-backdrop={backdrop} data-bs-keyboard={keyboard}
            ref={props.node_ref.clone()}>
            {inner}
          </div>
        }
    }
}
