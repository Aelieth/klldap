use crate::components::{
    form::{field::Field, select::Select, static_value::StaticValue, submit::Submit},
    kerberos_page::{
        DISABLED, GetKerberosHeading, KerberosHeading, KerberosTab, get_kerberos_heading,
        not_https_warning, not_ready,
    },
    keytab_panel::{IssuedKeytab, KeytabPanel},
    router::AppRoute,
};
use crate::infra::common_component::{CommonComponent, CommonComponentParts};
use anyhow::{Result, ensure};
use graphql_client::GraphQLQuery;
use validator_derive::Validate;
use yew::prelude::*;
use yew_form_derive::Model;
use yew_router::{prelude::History, scope_ext::RouterScopeExt};

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/create_kerberos_device.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct CreateKerberosDevice;

const SERVICES: [&str; 8] = [
    "HTTP", "nfs", "cifs", "ldap", "imap", "smtp", "postgres", "other",
];

/// Each select's default is its first option: `yew_form` writes a select only on its input.
#[derive(Model, Validate, PartialEq, Eq, Clone)]
pub struct AddDeviceModel {
    kind: String,
    service: String,
    other_service: String,
    #[validate(length(min = 1, message = "A host name is required"))]
    host: String,
    other_hosts: String,
    note: String,
}

impl Default for AddDeviceModel {
    fn default() -> Self {
        Self {
            kind: "Host".to_owned(),
            service: SERVICES[0].to_owned(),
            other_service: String::new(),
            host: String::new(),
            other_hosts: String::new(),
            note: String::new(),
        }
    }
}

impl AddDeviceModel {
    fn service(&self) -> String {
        match (self.kind.as_str(), self.service.as_str()) {
            ("Host", _) => "host".to_owned(),
            (_, "other") => self.other_service.trim().to_owned(),
            (_, service) => service.to_owned(),
        }
    }

    fn other_hosts(&self) -> Vec<String> {
        let hosts = self
            .other_hosts
            .split(|c: char| c.is_whitespace() || c == ',');
        hosts.filter(|h| !h.is_empty()).map(str::to_owned).collect()
    }
}

pub struct AddDevice {
    common: CommonComponentParts<Self>,
    form: yew_form::Form<AddDeviceModel>,
    realm: String,
    heading: Option<(String, String)>,
    ready: bool,
    cause: Option<String>,
    disabled: bool,
    issued: Option<IssuedKeytab>,
}

pub enum Msg {
    State(Result<get_kerberos_heading::ResponseData>),
    Update,
    Submit,
    Created(Result<create_kerberos_device::ResponseData>),
    Done,
}

impl CommonComponent<AddDevice> for AddDevice {
    fn handle_msg(&mut self, ctx: &Context<Self>, msg: Msg) -> Result<bool> {
        match msg {
            Msg::State(info) => {
                let info = info?.kerberos_info;
                self.realm = info.realm;
                self.ready = info.state == "ready";
                self.heading = Some((self.realm.clone(), info.state));
                self.cause = info.cause;
                self.disabled = !info.enabled;
            }
            Msg::Update => {}
            Msg::Submit => {
                ensure!(self.form.validate(), "Check the form for errors");
                let model = self.form.model();
                ensure!(!model.service().is_empty(), "A service name is required");
                let note = Some(model.note.trim().to_owned()).filter(|note| !note.is_empty());
                self.common.call_graphql::<CreateKerberosDevice, _>(
                    ctx,
                    create_kerberos_device::Variables {
                        service: model.service(),
                        host: model.host.trim().to_owned(),
                        note,
                        other_hosts: Some(model.other_hosts()),
                    },
                    Msg::Created,
                    "Error trying to add the device",
                );
            }
            Msg::Created(response) => {
                let made = response?.create_kerberos_device;
                self.issued = Some(IssuedKeytab {
                    principal: made.principal,
                    kvno: made.kvno,
                    enctypes: made.enctypes,
                    keytab_base64: made.keytab_base64,
                });
            }
            Msg::Done => {
                let model = self.form.model();
                let (service, host) = (model.service(), model.host.trim().to_owned());
                self.issued = None;
                if let Some(history) = ctx.link().history() {
                    history.push(AppRoute::KerberosDevice { service, host });
                }
            }
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for AddDevice {
    type Message = Msg;
    type Properties = ();

    fn create(ctx: &Context<Self>) -> Self {
        let mut page = Self {
            common: CommonComponentParts::<Self>::create(),
            form: yew_form::Form::<AddDeviceModel>::new(AddDeviceModel::default()),
            realm: String::new(),
            heading: None,
            ready: false,
            cause: None,
            disabled: false,
            issued: None,
        };
        page.common.call_graphql::<GetKerberosHeading, _>(
            ctx,
            get_kerberos_heading::Variables {},
            Msg::State,
            "Error trying to fetch the Kerberos state",
        );
        page
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let body = match &self.issued {
            _ if self.disabled => html! { <p>{DISABLED}</p> },
            Some(keytab) => html! {
                <KeytabPanel keytab={keytab.clone()} on_done={link.callback(|_| Msg::Done)} />
            },
            None => self.view_form(ctx),
        };
        html! {
          <div>
            <KerberosHeading tab={KerberosTab::Devices} info={Some(self.heading.clone())} />
            <h5 class="fw-bold">{"Add a device"}</h5>
            {body}
            { match &self.common.error {
                Some(e) => html! { <div class="alert alert-danger mt-3">{"Error: "}{e.to_string()}</div> },
                None => html! {},
            }}
          </div>
        }
    }
}

impl AddDevice {
    fn view_form(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let model = self.form.model();
        let service = html! {
          <Select<AddDeviceModel>
            label="Service"
            required={true}
            form={&self.form}
            field_name="service"
            oninput={link.callback(|_| Msg::Update)}>
            { for SERVICES.iter().map(|s| html! {
              <option value={*s} selected={model.service == *s}>
                {if *s == "other" { "other…" } else { *s }}
              </option>
            })}
          </Select<AddDeviceModel>>
        };
        let other = html! {
          <Field<AddDeviceModel>
            label="Service name"
            required={true}
            form={&self.form}
            field_name="other_service"
            oninput={link.callback(|_| Msg::Update)} />
        };
        html! {
          <form class="form py-3" style="max-width: 636px">
            { if self.ready { html! {} } else { not_ready(self.cause.as_deref()) } }
            <Select<AddDeviceModel>
              label="Kind"
              required={true}
              form={&self.form}
              field_name="kind"
              oninput={link.callback(|_| Msg::Update)}>
              <option value="Host" selected={model.kind == "Host"}>{"Host"}</option>
              <option value="Service" selected={model.kind == "Service"}>{"Service"}</option>
            </Select<AddDeviceModel>>
            { if model.kind == "Service" { service } else { html! {} } }
            { if model.kind == "Service" && model.service == "other" { other } else { html! {} } }
            <Field<AddDeviceModel>
              label="Host name"
              required={true}
              form={&self.form}
              field_name="host"
              oninput={link.callback(|_| Msg::Update)} />
            <Field<AddDeviceModel>
              label="Other host names"
              form={&self.form}
              field_name="other_hosts"
              oninput={link.callback(|_| Msg::Update)} />
            <Field<AddDeviceModel>
              label="Note"
              form={&self.form}
              field_name="note"
              oninput={link.callback(|_| Msg::Update)} />
            <StaticValue label="Will be made" id="device-principal">
              {std::iter::once(model.host.trim().to_owned())
                .chain(model.other_hosts())
                .map(|host| format!("{}/{host}@{}", model.service(), self.realm))
                .collect::<Vec<_>>()
                .join(", ")}
            </StaticValue>
            {not_https_warning()}
            <Submit
              disabled={self.common.is_task_running() || !self.ready}
              onclick={link.callback(|e: MouseEvent| { e.prevent_default(); Msg::Submit })} />
          </form>
        }
    }
}
