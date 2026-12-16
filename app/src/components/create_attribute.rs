use crate::{
    components::{
        form::{checkbox::CheckBox, field::Field, select::Select, submit::Submit},
        router::AppRoute,
    },
    infra::{
        common_component::{CommonComponent, CommonComponentParts},
        schema::{AttributeType, validate_attribute_type},
    },
};
use anyhow::{Result, bail};
use graphql_client::GraphQLQuery;
use lldap_validation::attributes::validate_attribute_name;
use validator_derive::Validate;
use yew::prelude::*;
use yew_form_derive::Model;
use yew_router::{prelude::History, scope_ext::RouterScopeExt};

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/create_user_attribute.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql",
    extern_enums("AttributeType")
)]
pub struct CreateUserAttribute;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/create_group_attribute.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql",
    extern_enums("AttributeType")
)]
pub struct CreateGroupAttribute;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttributeKind {
    User,
    Group,
}

impl AttributeKind {
    fn heading(self) -> &'static str {
        match self {
            Self::User => "Create a user attribute",
            Self::Group => "Create a group attribute",
        }
    }

    fn error(self) -> &'static str {
        match self {
            Self::User => "Error trying to create user attribute",
            Self::Group => "Error trying to create group attribute",
        }
    }

    fn list_route(self) -> AppRoute {
        match self {
            Self::User => AppRoute::ListUserSchema,
            Self::Group => AppRoute::ListGroupSchema,
        }
    }
}

#[derive(Properties, Clone, Copy, PartialEq, Eq)]
pub struct Props {
    pub kind: AttributeKind,
}

pub struct CreateAttributeForm {
    common: CommonComponentParts<Self>,
    form: yew_form::Form<CreateAttributeModel>,
}

#[derive(Model, Validate, PartialEq, Eq, Clone, Default, Debug)]
pub struct CreateAttributeModel {
    #[validate(length(min = 1, message = "attribute_name is required"))]
    attribute_name: String,
    #[validate(custom = "validate_attribute_type")]
    attribute_type: String,
    is_editable: bool,
    is_list: bool,
    is_visible: bool,
}

fn editable_sent(kind: AttributeKind, editable: bool, visible: bool) -> Result<bool, &'static str> {
    match kind {
        AttributeKind::User if editable && !visible => {
            Err("Editable attributes must also be visible")
        }
        AttributeKind::User => Ok(editable),
        AttributeKind::Group => Ok(false),
    }
}

pub enum Msg {
    Update,
    SubmitForm,
    Created(Result<()>),
}

impl CommonComponent<CreateAttributeForm> for CreateAttributeForm {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::Update => Ok(true),
            Msg::SubmitForm => {
                if !self.form.validate() {
                    bail!("Check the form for errors");
                }
                let model = self.form.model();
                validate_attribute_name(&model.attribute_name).or_else(|invalid_chars| {
                    let invalid = String::from_iter(invalid_chars);
                    bail!(
                        "Attribute name contains one or more invalid characters: {}",
                        invalid
                    );
                })?;
                let is_editable =
                    match editable_sent(ctx.props().kind, model.is_editable, model.is_visible) {
                        Ok(value) => value,
                        Err(message) => bail!("{message}"),
                    };
                let attribute_type =
                    AttributeType::try_from(model.attribute_type.as_str()).unwrap();
                let error = ctx.props().kind.error();
                match ctx.props().kind {
                    AttributeKind::User => {
                        let req = create_user_attribute::Variables {
                            name: model.attribute_name,
                            attribute_type,
                            is_editable,
                            is_list: model.is_list,
                            is_visible: model.is_visible,
                        };
                        self.common.call_graphql::<CreateUserAttribute, _>(
                            ctx,
                            req,
                            |response| Msg::Created(response.map(|_| ())),
                            error,
                        );
                    }
                    AttributeKind::Group => {
                        let req = create_group_attribute::Variables {
                            name: model.attribute_name,
                            attribute_type,
                            is_list: model.is_list,
                            is_visible: model.is_visible,
                        };
                        self.common.call_graphql::<CreateGroupAttribute, _>(
                            ctx,
                            req,
                            |response| Msg::Created(response.map(|_| ())),
                            error,
                        );
                    }
                }
                Ok(true)
            }
            Msg::Created(response) => {
                response?;
                ctx.link()
                    .history()
                    .unwrap()
                    .push(ctx.props().kind.list_route());
                Ok(true)
            }
        }
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for CreateAttributeForm {
    type Message = Msg;
    type Properties = Props;

    fn create(_: &Context<Self>) -> Self {
        let model = CreateAttributeModel {
            attribute_type: AttributeType::String.to_string(),
            ..Default::default()
        };
        Self {
            common: CommonComponentParts::<Self>::create(),
            form: yew_form::Form::<CreateAttributeModel>::new(model),
        }
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let kind = ctx.props().kind;
        html! {
          <div class="row justify-content-center">
            <form class="form py-3" style="max-width: 636px">
              <h5 class="fw-bold">{kind.heading()}</h5>
              <Field<CreateAttributeModel>
                label="Name"
                required={true}
                form={&self.form}
                field_name="attribute_name"
                oninput={link.callback(|_| Msg::Update)} />
              <Select<CreateAttributeModel>
                label="Type"
                required={true}
                form={&self.form}
                field_name="attribute_type"
                oninput={link.callback(|_| Msg::Update)}>
                <option selected=true value="String">{"String"}</option>
                <option value="Integer">{"Integer"}</option>
                <option value="Avatar">{"Avatar"}</option>
                <option value="DateTime">{"DateTime"}</option>
              </Select<CreateAttributeModel>>
              <CheckBox<CreateAttributeModel>
                label="Multiple values"
                form={&self.form}
                field_name="is_list"
                ontoggle={link.callback(|_| Msg::Update)} />
              { self.visible_checkbox(ctx) }
              { if kind == AttributeKind::User {
                  html! {
                    <CheckBox<CreateAttributeModel>
                      label="Editable by users"
                      form={&self.form}
                      field_name="is_editable"
                      ontoggle={link.callback(|_| Msg::Update)} />
                  }
                } else { html! {} }
              }
              <Submit
                disabled={self.common.is_task_running()}
                onclick={link.callback(|e: MouseEvent| {e.prevent_default(); Msg::SubmitForm})}/>
            </form>
            { if let Some(e) = &self.common.error {
                html! {
                  <div class="alert alert-danger mt-3">
                    {e.to_string() }
                  </div>
                }
              } else { html! {} }
            }
          </div>
        }
    }
}

impl CreateAttributeForm {
    fn visible_checkbox(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let checkbox = html! {
          <CheckBox<CreateAttributeModel>
            label="Visible to users"
            form={&self.form}
            field_name="is_visible"
            ontoggle={link.callback(|_| Msg::Update)} />
        };
        match ctx.props().kind {
            AttributeKind::User => checkbox,
            AttributeKind::Group => {
                // remove when backend doesn't return group attributes for normal users
                checkbox
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_the_kind_decides_the_refusal_and_what_is_editable_is_sent() {
        use AttributeKind::{Group, User};
        let rows = [
            (User, false, false, Ok(false)),
            (User, false, true, Ok(false)),
            (
                User,
                true,
                false,
                Err("Editable attributes must also be visible"),
            ),
            (User, true, true, Ok(true)),
            (Group, false, false, Ok(false)),
            (Group, false, true, Ok(false)),
            (Group, true, false, Ok(false)),
            (Group, true, true, Ok(false)),
        ];
        for (kind, editable, visible, expected) in rows {
            assert_eq!(
                editable_sent(kind, editable, visible),
                expected,
                "{kind:?} editable={editable} visible={visible}"
            );
        }
    }
}
