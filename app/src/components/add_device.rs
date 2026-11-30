use crate::components::{
    form::{static_value::StaticValue, submit::Submit},
    kerberos_page::{
        DISABLED, GetKerberosHeading, KerberosHeading, KerberosTab, NOT_READY,
        get_kerberos_heading, not_https_warning,
    },
    keytab_panel::{IssuedKeytab, KeytabPanel},
    router::AppRoute,
};
use crate::infra::{
    common_component::{CommonComponent, CommonComponentParts},
    form_utils::{input_value, select_value},
};
use anyhow::{Result, ensure};
use graphql_client::GraphQLQuery;
use yew::prelude::*;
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

pub struct AddDevice {
    common: CommonComponentParts<Self>,
    realm: String,
    ready: bool,
    disabled: bool,
    host_kind: bool,
    service: String,
    other_service: String,
    host: String,
    note: String,
    issued: Option<IssuedKeytab>,
}

pub enum Msg {
    State(Result<get_kerberos_heading::ResponseData>),
    Kind(String),
    Service(String),
    OtherService(String),
    Host(String),
    Note(String),
    Submit,
    Created(Result<create_kerberos_device::ResponseData>),
    Done,
}

impl AddDevice {
    fn service(&self) -> String {
        match (self.host_kind, self.service.as_str()) {
            (true, _) => "host".to_owned(),
            (false, "other") => self.other_service.trim().to_owned(),
            (false, service) => service.to_owned(),
        }
    }

    fn principal(&self) -> String {
        format!("{}/{}@{}", self.service(), self.host.trim(), self.realm)
    }
}

impl CommonComponent<AddDevice> for AddDevice {
    fn handle_msg(&mut self, ctx: &Context<Self>, msg: Msg) -> Result<bool> {
        match msg {
            Msg::State(info) => {
                let info = info?.kerberos_info;
                self.realm = info.realm;
                self.ready = info.state == "ready";
                self.disabled = !info.enabled;
            }
            Msg::Kind(kind) => self.host_kind = kind == "Host",
            Msg::Service(service) => self.service = service,
            Msg::OtherService(service) => self.other_service = service,
            Msg::Host(host) => self.host = host,
            Msg::Note(note) => self.note = note,
            Msg::Submit => {
                ensure!(!self.host.trim().is_empty(), "A host name is required");
                ensure!(!self.service().is_empty(), "A service name is required");
                let note = Some(self.note.trim().to_owned()).filter(|note| !note.is_empty());
                self.common.call_graphql::<CreateKerberosDevice, _>(
                    ctx,
                    create_kerberos_device::Variables {
                        service: self.service(),
                        host: self.host.trim().to_owned(),
                        note,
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
                let (service, host) = (self.service(), self.host.trim().to_owned());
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
            realm: String::new(),
            ready: false,
            disabled: false,
            host_kind: true,
            service: SERVICES[0].to_owned(),
            other_service: String::new(),
            host: String::new(),
            note: String::new(),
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
            <KerberosHeading tab={KerberosTab::Devices} />
            <h5 class="fw-bold">{"Add a device"}</h5>
            {body}
            { match &self.common.error {
                Some(e) => html! { <div class="alert alert-danger">{"Error: "}{e.to_string()}</div> },
                None => html! {},
            }}
          </div>
        }
    }
}

impl AddDevice {
    fn row(label: &str, id: &str, control: Html) -> Html {
        html! {
          <div class="row mb-3">
            <label for={id.to_owned()} class="form-label col-4 col-form-label">
              {label}<span class="text-danger">{"*"}</span>{":"}
            </label>
            <div class="col-8">{control}</div>
          </div>
        }
    }

    fn view_form(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let text = |id: &str, value: &str, msg: fn(String) -> Msg| {
            html! {
              <input id={id.to_owned()} class="form-control" type="text" autocomplete="off"
                value={value.to_owned()}
                oninput={link.callback(move |e: InputEvent| msg(input_value(&e)))} />
            }
        };
        let kind = html! {
          <select id="device-kind" class="form-select"
            onchange={link.callback(|e: Event| Msg::Kind(select_value(&e)))}>
            <option value="Host" selected={self.host_kind}>{"Host"}</option>
            <option value="Service" selected={!self.host_kind}>{"Service"}</option>
          </select>
        };
        let service = html! {
          <select id="device-service" class="form-select"
            onchange={link.callback(|e: Event| Msg::Service(select_value(&e)))}>
            { for SERVICES.iter().map(|s| html! {
              <option value={*s} selected={self.service == *s}>
                {if *s == "other" { "other…" } else { *s }}
              </option>
            })}
          </select>
        };
        html! {
          <form class="form" onsubmit={link.callback(|e: web_sys::FocusEvent| { e.prevent_default(); Msg::Submit })}>
            { if self.ready { html! {} } else { html! {
              <div class="alert alert-warning">{NOT_READY}</div>
            }}}
            {Self::row("Kind", "device-kind", kind)}
            { if self.host_kind { html! {} } else { html! {
              <>
                {Self::row("Service", "device-service", service)}
                { if self.service == "other" {
                    Self::row("Service name", "device-other", text("device-other", &self.other_service, Msg::OtherService))
                } else { html! {} }}
              </>
            }}}
            {Self::row("Host name", "device-host", text("device-host", &self.host, Msg::Host))}
            <div class="row mb-3">
              <label for="device-note" class="form-label col-4 col-form-label">{"Note:"}</label>
              <div class="col-8">{text("device-note", &self.note, Msg::Note)}</div>
            </div>
            <StaticValue label="Will be made" id="device-principal">{self.principal()}</StaticValue>
            {not_https_warning()}
            <Submit
              disabled={self.common.is_task_running() || !self.ready}
              onclick={link.callback(|e: MouseEvent| { e.prevent_default(); Msg::Submit })} />
          </form>
        }
    }
}
