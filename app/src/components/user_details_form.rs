use crate::components::fragments::attribute_order::attribute_priority;
use crate::{
    components::{
        avatar::Avatar,
        form::{
            attribute_input::{ListAttributeInput, SingleAttributeInput},
            static_value::StaticValue,
            submit::Submit,
        },
        user_details::{Attribute, AttributeSchema, User},
    },
    infra::{
        common_component::{CommonComponent, CommonComponentParts},
        form_utils::{
            AttributeValue, EmailIsRequired, IsAdmin, format_static_attribute_value,
            read_all_form_attributes,
        },
        schema::AttributeType,
    },
};
use anyhow::Result;
use graphql_client::GraphQLQuery;
use std::collections::HashMap;
use yew::Callback;
use yew::prelude::*;
use yew::virtual_dom::AttrValue;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/update_user.graphql",
    response_derives = "Debug",
    variables_derives = "Clone,PartialEq,Eq",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct UpdateUser;

/// The attributes the status strip shows in the form's place.
const IN_STRIP: [&str; 3] = ["kerberossync", "krbprincipalname", "passwordmodifieddate"];

pub struct UserDetailsForm {
    common: CommonComponentParts<Self>,
    just_updated: bool,
    user: User,
    form_ref: NodeRef,
    /// What this page's saves have set, by lower-case name: a save compares with these first.
    saved: HashMap<String, Vec<String>>,
    /// What the save in flight sends.
    sending: Vec<(String, Vec<String>)>,
}

pub enum Msg {
    SubmitClicked,
    UserUpdated(Result<update_user::ResponseData>),
}

#[derive(yew::Properties, Clone, PartialEq)]
pub struct Props {
    pub user: User,
    pub user_attributes_schema: Vec<AttributeSchema>,
    pub is_admin: bool,
    pub is_edited_user_admin: bool,
    #[prop_or_default]
    pub on_updated: Option<Callback<()>>,
}

impl CommonComponent<UserDetailsForm> for UserDetailsForm {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        self.just_updated = false;
        match msg {
            Msg::SubmitClicked => Ok(self.submit_user_update_form(ctx)),
            Msg::UserUpdated(response) => {
                response?;
                let sent = std::mem::take(&mut self.sending);
                self.keep(&sent);
                self.saved.extend(sent);
                self.just_updated = true;
                if let Some(cb) = &ctx.props().on_updated {
                    cb.emit(());
                }
                Ok(true)
            }
        }
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for UserDetailsForm {
    type Message = Msg;
    type Properties = Props;

    fn create(ctx: &Context<Self>) -> Self {
        Self {
            common: CommonComponentParts::<Self>::create(),
            just_updated: false,
            user: ctx.props().user.clone(),
            form_ref: NodeRef::default(),
            saved: HashMap::new(),
            sending: Vec::new(),
        }
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn changed(&mut self, ctx: &Context<Self>) -> bool {
        self.user = ctx.props().user.clone();
        let sent: Vec<_> = self
            .saved
            .iter()
            .map(|(name, values)| (name.clone(), values.clone()))
            .collect();
        self.keep(&sent);
        true
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let is_admin = ctx.props().is_admin;

        let can_edit = |a: &AttributeSchema| !a.is_readonly && (is_admin || a.is_editable);

        let is_edited_user_admin = ctx.props().is_edited_user_admin;

        let display_field = |a: &AttributeSchema| {
            if can_edit(a) {
                get_custom_attribute_input(a, &self.user.attributes, is_edited_user_admin)
            } else {
                get_custom_attribute_static(a, &self.user.attributes, &self.user.id)
            }
        };

        let mut all_attrs: Vec<&AttributeSchema> = ctx
            .props()
            .user_attributes_schema
            .iter()
            .filter(|a| a.name != "userid" && !IN_STRIP.contains(&a.name.as_str()))
            .collect();
        all_attrs.sort_by_key(|a| attribute_priority(&a.name));

        html! {
            <div class="py-3">
            <form class="form" ref={self.form_ref.clone()}>
            <StaticValue label="User ID" id="userId">
            <i>{&self.user.id}</i>
            </StaticValue>

            { all_attrs.iter().map(|&a| display_field(a)).collect::<Vec<_>>() }

            <Submit
            text="Save changes"
            disabled={self.common.is_task_running()}
            onclick={link.callback(|e: MouseEvent| {e.prevent_default(); Msg::SubmitClicked})} />
            </form>

            { if let Some(e) = &self.common.error {
                html! { <div class="alert alert-danger mt-3">{e.to_string()}</div> }
            } else { html! {} }}

            <div hidden={!self.just_updated}>
            <div class="alert alert-success mt-4">{"User successfully updated!"}</div>
            </div>
            </div>
        }
    }
}

impl UserDetailsForm {
    fn submit_user_update_form(&mut self, ctx: &Context<Self>) -> bool {
        let form_values = match read_all_form_attributes(
            ctx.props().user_attributes_schema.iter(),
            &self.form_ref,
            IsAdmin(ctx.props().is_admin),
            EmailIsRequired(!ctx.props().is_edited_user_admin),
        ) {
            Ok(values) => values,
            Err(e) => {
                self.common.error = Some(e);
                return true;
            }
        };

        let base_attributes = &self.user.attributes;
        let empty: Vec<String> = vec![];

        let mut to_insert: Vec<AttributeValue> = vec![];
        let mut to_remove: Vec<String> = vec![];
        let mut sending = vec![];

        for attr in form_values {
            let name_lower = attr.name.to_lowercase();

            // Kerberos sync is changed in the status strip, not here.
            if name_lower == "kerberossync" {
                continue;
            }

            let old_val = base_attributes
                .iter()
                .find(|b| b.schema.name.to_lowercase() == name_lower);
            let old_values = self
                .saved
                .get(&name_lower)
                .unwrap_or_else(|| old_val.map_or(&empty, |v| &v.value));

            let has_changed = old_values != &attr.values;

            if !has_changed {
                continue;
            }
            sending.push((name_lower.clone(), attr.values.clone()));

            if name_lower == "avatar"
                && (attr.values.is_empty()
                    || attr.values.first().is_none_or(|s| s.trim().is_empty()))
            {
                to_remove.push(attr.name.clone());
                continue;
            }

            if attr.values.is_empty() {
                to_remove.push(attr.name.clone());
            } else {
                to_insert.push(attr);
            }
        }

        if to_insert.is_empty() && to_remove.is_empty() {
            return false;
        }
        self.sending = sending;
        let remove_attributes = if to_remove.is_empty() {
            None
        } else {
            Some(to_remove)
        };

        let insert_attributes: Option<Vec<update_user::AttributeValueInput>> =
            if to_insert.is_empty() {
                None
            } else {
                Some(
                    to_insert
                        .into_iter()
                        .map(
                            |AttributeValue { name, values }| update_user::AttributeValueInput {
                                name,
                                value: values,
                            },
                        )
                        .collect(),
                )
            };

        let mut display_name = None;
        if let Some(dn_attr) = insert_attributes.as_ref().and_then(|attrs| {
            attrs
                .iter()
                .find(|a| a.name.to_lowercase() == "displayname")
        }) {
            display_name = dn_attr.value.first().cloned();
        }

        let mut avatar = None;
        if let Some(av_attr) = insert_attributes.as_ref().and_then(|attrs| {
            attrs
                .iter()
                .find(|a| a.name.to_lowercase() == "avatar" || a.name.to_lowercase() == "jpegphoto")
        }) {
            avatar = av_attr.value.first().cloned();
        }

        let user_input = update_user::UpdateUserInput {
            id: self.user.id.clone(),
            email: None,
            display_name,
            first_name: None,
            last_name: None,
            avatar,
            remove_attributes,
            insert_attributes,
        };

        let req = update_user::Variables { user: user_input };
        self.common.call_graphql::<UpdateUser, _>(
            ctx,
            req,
            Msg::UserUpdated,
            "Error trying to update user",
        );
        // Render now: Save stays disabled until the answer moves the baseline.
        true
    }

    fn keep(&mut self, sent: &[(String, Vec<String>)]) {
        for (name, values) in sent {
            if name.eq_ignore_ascii_case("displayname")
                && let Some(value) = values.first()
            {
                self.user.display_name = value.clone();
            }
            if let Some(attr) = self
                .user
                .attributes
                .iter_mut()
                .find(|attr| attr.schema.name.eq_ignore_ascii_case(name))
            {
                attr.value.clone_from(values);
            }
        }
    }
}

fn get_custom_attribute_input(
    attribute_schema: &AttributeSchema,
    user_attributes: &[Attribute],
    is_edited_user_admin: bool,
) -> Html {
    let values = user_attributes
        .iter()
        .find(|a| a.schema.name.to_lowercase() == attribute_schema.name.to_lowercase())
        .map(|attribute| attribute.value.clone())
        .unwrap_or_default();

    let name_lower = attribute_schema.name.to_lowercase();
    let mail_is_required = name_lower == "mail" && !is_edited_user_admin;

    if attribute_schema.is_list {
        html! {
            <ListAttributeInput
            name={attribute_schema.name.clone()}
            attribute_type={attribute_schema.attribute_type}
            values={values}
            required={mail_is_required}
            />
        }
    } else {
        html! {
            <SingleAttributeInput
            name={attribute_schema.name.clone()}
            attribute_type={attribute_schema.attribute_type}
            value={values.first().cloned().unwrap_or_default()}
            required={mail_is_required}
            />
        }
    }
}

fn get_custom_attribute_static(
    attribute_schema: &AttributeSchema,
    user_attributes: &[Attribute],
    user_id: &str,
) -> Html {
    let values = user_attributes
        .iter()
        .find(|a| a.schema.name.to_lowercase() == attribute_schema.name.to_lowercase())
        .map(|attribute| attribute.value.clone())
        .unwrap_or_default();

    if attribute_schema.attribute_type == AttributeType::Avatar {
        // Use GraphQL path (same as banner) — reliable
        return html! {
            <StaticValue label={attribute_schema.name.clone()} id={attribute_schema.name.clone()}>
                <Avatar
                    user={Some(AttrValue::from(user_id.to_string()))}
                    width={128}
                    height={128}
                />
            </StaticValue>
        };
    }

    html! {
        <StaticValue label={attribute_schema.name.clone()} id={attribute_schema.name.clone()}>
        {values.into_iter().map(|x| html!{<div>{format_static_attribute_value(attribute_schema.attribute_type, x)}</div>}).collect::<Vec<_>>()}
        </StaticValue>
    }
}
