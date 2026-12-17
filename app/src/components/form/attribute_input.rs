use crate::{
    components::form::{date_input::DateTimeInput, file_input::AvatarFileInput},
    infra::{
        form_utils::{input_checked, input_value},
        schema::AttributeType,
        tooltip::Tooltip,
    },
};
use web_sys::{Element, InputEvent};
use yew::{
    Callback, Component, Context, Event, Html, Properties, function_component, html,
    use_effect_with_deps, use_node_ref, use_state, virtual_dom::AttrValue,
};

fn attribute_display_name(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => format!(
            "{}{}",
            first.to_uppercase(),
            chars.as_str().replace('_', " ")
        ),
        None => String::new(),
    }
}

fn auto_assign_active(configured: Option<bool>, checked: bool) -> bool {
    configured.is_some_and(|on| on && checked)
}

#[derive(Properties, PartialEq)]
struct AttributeInputProps {
    name: AttrValue,
    attribute_type: AttributeType,
    #[prop_or(None)]
    value: Option<String>,
    #[prop_or_default]
    auto_assign: Option<bool>,
}

#[function_component(AttributeInput)]
fn attribute_input(props: &AttributeInputProps) -> Html {
    let current_value = use_state(|| props.value.clone().unwrap_or_default());
    let auto_checked = use_state(|| props.auto_assign == Some(true));

    let name_lower = props.name.to_lowercase();
    if props.attribute_type == AttributeType::Avatar
        || name_lower == "avatar"
        || name_lower == "jpegphoto"
    {
        return html! {
            <AvatarFileInput name={props.name.clone()} value={props.value.clone()} />
        };
    }

    let is_auto_assign = auto_assign_active(props.auto_assign, *auto_checked);
    let input_type = if is_auto_assign {
        "text"
    } else {
        match props.attribute_type {
            AttributeType::String => "text",
            AttributeType::Integer => "number",
            AttributeType::DateTime => {
                return html! {
                    <DateTimeInput name={props.name.clone()} value={props.value.clone()} />
                };
            }
            // This arm is unreachable because of the if-guard above, but Rust requires it for exhaustiveness
            AttributeType::Avatar => unreachable!("Avatar already handled by guard above"),
        }
    };

    let oninput = {
        let current_value = current_value.clone();
        Callback::from(move |e: InputEvent| {
            current_value.set(input_value(&e));
        })
    };

    let input_class = if is_auto_assign {
        "form-control text-muted fst-italic"
    } else {
        "form-control"
    };
    let display_value = if is_auto_assign {
        "Auto-assigned".to_string()
    } else {
        (*current_value).clone()
    };
    let number_field = matches!(
        name_lower.as_str(),
        "uidnumber" | "uid_number" | "gidnumber" | "gid_number"
    );
    let auto_hover = "Auto-assigned by POSIX config";
    let number_hover = "Files and ACLs on other machines follow this number. A number used before brings them with it.";
    let title = match (number_field, is_auto_assign) {
        (true, true) => format!("{auto_hover}. {number_hover}"),
        (true, false) => number_hover.to_string(),
        (false, true) => auto_hover.to_string(),
        (false, false) => String::new(),
    };

    let input = html! {
        <input
            type={input_type}
            name={props.name.clone()}
            class={input_class}
            value={display_value}
            disabled={is_auto_assign}
            oninput={oninput}
            title={title} />
    };

    let Some(configured) = props.auto_assign else {
        return input;
    };

    let checkbox_id = format!("{}-auto-assign", props.name);
    let on_toggle = {
        let auto_checked = auto_checked.clone();
        Callback::from(move |e: Event| {
            auto_checked.set(input_checked(&e));
        })
    };
    let checkbox_title = if configured {
        "Auto-assign from POSIX settings"
    } else {
        "Auto-assign is off in POSIX settings"
    };

    html! {
        <div class="d-flex align-items-center gap-3">
            {input}
            <div class="form-check text-nowrap flex-shrink-0 mb-0" title={checkbox_title}>
                <input
                    type="checkbox"
                    class="form-check-input"
                    id={checkbox_id.clone()}
                    checked={is_auto_assign}
                    disabled={!configured}
                    onchange={on_toggle} />
                <label class="form-check-label" for={checkbox_id}>
                    {"Auto-assign"}
                </label>
            </div>
        </div>
    }
}

#[derive(Properties, PartialEq)]
struct AttributeLabelProps {
    pub name: String,
    #[prop_or(false)]
    pub required: bool,
}
#[function_component(AttributeLabel)]
fn attribute_label(props: &AttributeLabelProps) -> Html {
    let tooltip_ref = use_node_ref();

    use_effect_with_deps(
        move |tooltip_ref| {
            Tooltip::new(
                tooltip_ref
                    .cast::<Element>()
                    .expect("Tooltip element should exist"),
            );
            || {}
        },
        tooltip_ref.clone(),
    );

    html! {
        <label for={props.name.clone()}
            class="form-label col-4 col-form-label"
            >
            {attribute_display_name(&props.name)}
            {if props.required { html!{<span class="text-danger">{"*"}</span>} } else { html!{} }}
            {":"}
            <button
                class="btn btn-sm btn-link"
                type="button"
                data-bs-placement="right"
                title={props.name.clone()}
                ref={tooltip_ref}>
                <i class="bi bi-info-circle" aria-label="Info" />
            </button>
        </label>
    }
}

#[derive(Properties, PartialEq)]
pub struct SingleAttributeInputProps {
    pub name: String,
    pub(crate) attribute_type: AttributeType,
    #[prop_or(None)]
    pub value: Option<String>,
    #[prop_or(false)]
    pub required: bool,
    #[prop_or_default]
    pub auto_assign: Option<bool>,
}

#[function_component(SingleAttributeInput)]
pub fn single_attribute_input(props: &SingleAttributeInputProps) -> Html {
    html! {
        <div class="row mb-3">
            <AttributeLabel name={props.name.clone()} required={props.required} />
            <div class="col-8">
            <AttributeInput
                attribute_type={props.attribute_type}
                name={props.name.clone()}
                value={props.value.clone()}
                auto_assign={props.auto_assign} />
            </div>
        </div>
    }
}

#[derive(Properties, PartialEq)]
pub struct ListAttributeInputProps {
    pub name: String,
    pub(crate) attribute_type: AttributeType,
    #[prop_or(vec!())]
    pub values: Vec<String>,
    #[prop_or(false)]
    pub required: bool,
}

pub enum ListAttributeInputMsg {
    Remove(usize),
    Append,
}

pub struct ListAttributeInput {
    indices: Vec<usize>,
    next_index: usize,
    values: Vec<String>,
}
impl Component for ListAttributeInput {
    type Message = ListAttributeInputMsg;
    type Properties = ListAttributeInputProps;

    fn create(ctx: &Context<Self>) -> Self {
        let values = ctx.props().values.clone();
        Self {
            indices: (0..values.len()).collect(),
            next_index: values.len(),
            values,
        }
    }

    fn update(&mut self, _ctx: &Context<Self>, msg: Self::Message) -> bool {
        match msg {
            ListAttributeInputMsg::Remove(removed) => {
                self.indices.retain_mut(|x| *x != removed);
            }
            ListAttributeInputMsg::Append => {
                self.indices.push(self.next_index);
                self.next_index += 1;
            }
        };
        true
    }

    fn changed(&mut self, ctx: &Context<Self>) -> bool {
        if ctx.props().values != self.values {
            self.values.clone_from(&ctx.props().values);
            self.indices = (0..self.values.len()).collect();
            self.next_index = self.values.len();
        }
        true
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let props = &ctx.props();
        let link = &ctx.link();
        html! {
            <div class="row mb-3">
                <AttributeLabel name={props.name.clone()} required={props.required} />
                <div class="col-8">
                {self.indices.iter().map(|&i| html! {
                    <div class="input-group mb-2" key={i}>
                    <AttributeInput
                        attribute_type={props.attribute_type}
                        name={props.name.clone()}
                        value={props.values.get(i).cloned().unwrap_or_default()} />
                    <button
                        class="btn btn-danger"
                        type="button"
                        onclick={link.callback(move |_| ListAttributeInputMsg::Remove(i))}>
                        <i class="bi-x-circle-fill" aria-label="Remove value" />
                    </button>
                    </div>
                }).collect::<Html>()}
                <button
                    class="btn btn-secondary"
                    type="button"
                    onclick={link.callback(|_| ListAttributeInputMsg::Append)}>
                    <i class="bi-plus-circle me-2"></i>
                    {"Add value"}
                </button>
                </div>
            </div>
        }
    }
}
#[cfg(test)]
mod tests {
    use super::{attribute_display_name, auto_assign_active};

    #[test]
    fn test_attribute_display_name() {
        for (input, expected) in [
            ("firstname", "Firstname"),
            ("home_directory", "Home directory"),
            ("", ""),
            // Regression: byte-slicing name[0..1] panicked on non-ASCII first bytes.
            ("émail", "Émail"),
            ("日本_語", "日本 語"),
        ] {
            assert_eq!(attribute_display_name(input), expected, "{input:?}");
        }
    }

    #[test]
    fn test_auto_assign_active() {
        assert!(!auto_assign_active(None, true));
        assert!(!auto_assign_active(Some(false), true));
        assert!(!auto_assign_active(Some(true), false));
        assert!(auto_assign_active(Some(true), true));
    }
}
