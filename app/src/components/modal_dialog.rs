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
    #[prop_or_default]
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
        let cancel = (!props.locked).then(|| {
            html! {
              <button type="button" class="btn btn-secondary" onclick={props.on_close.reform(|_| ())}>
                <i class="bi-x-circle me-2" aria-hidden="true"></i>
                {"Cancel"}
              </button>
            }
        });
        html! {
            <>
              {for cancel}
              <button type="button" class={props.confirm_class.to_string()}
                disabled={props.confirm_disabled} onclick={props.on_confirm.reform(|_| ())}>
                <i class="bi-check-circle me-2" aria-hidden="true"></i>
                {&props.confirm_label}
              </button>
            </>
        }
    });
    let close = (!props.locked).then(|| {
        html! {
          <button type="button" class="btn-close" aria-label="Close"
            onclick={props.on_close.reform(|_| ())} />
        }
    });
    let class = if props.open {
        "modal fade show d-block pt-dialog"
    } else {
        "modal fade"
    };
    let bs_locked = props.locked && !props.open;
    html! {
      <div class={class} id={props.id.clone()} tabindex="-1"
        role={props.open.then_some("dialog")}
        aria-modal={props.open.then_some("true")}
        aria-labelledby={label_id.clone()}
        aria-hidden={(!props.open).then_some("true")}
        data-bs-backdrop={bs_locked.then_some("static")}
        data-bs-keyboard={bs_locked.then_some("false")}
        ref={props.node_ref.clone()}>
        <div class={props.dialog_class.to_string()}>
          <div class="modal-content">
            <div class="modal-header">
              <h5 class="modal-title" id={label_id}>{&props.title}</h5>
              {for close}
            </div>
            <div class="modal-body">{ for props.children.iter() }</div>
            <div class="modal-footer">{footer}</div>
          </div>
        </div>
      </div>
    }
}
