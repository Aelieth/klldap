use crate::components::{
    form::{static_value::StaticValue, submit::Submit},
    kerberos_devices::{DeleteDevice, keytab_text},
    kerberos_page::{DISABLED, KerberosHeading, KerberosTab, hours, not_https_warning, not_ready},
    keytab_panel::{IssuedKeytab, KeytabPanel},
    router::{AppRoute, Link},
};
use crate::infra::{
    common_component::{CommonComponent, CommonComponentParts},
    form_utils::input_value,
    modal::ModalHandle,
};
use anyhow::{Error, Result};
use graphql_client::GraphQLQuery;
use yew::prelude::*;
use yew_router::{prelude::History, scope_ext::RouterScopeExt};

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_kerberos_device.graphql",
    response_derives = "Debug,Clone",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct GetKerberosDevice;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/rotate_kerberos_device_keys.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct RotateKerberosDeviceKeys;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/set_kerberos_device_enabled.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct SetKerberosDeviceEnabled;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/set_kerberos_device_note.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct SetKerberosDeviceNote;

type Device = get_kerberos_device::GetKerberosDeviceKerberosDevice;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Rotate {
    Now,
    Routine,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Asking {
    Rotate,
    Suspend,
}

#[derive(Properties, PartialEq)]
pub struct Props {
    pub service: String,
    pub host: String,
}

pub struct KerberosDeviceDetails {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
    device: Option<Option<Device>>,
    realm: String,
    ready: bool,
    cause: Option<String>,
    disabled: bool,
    lifetime: (f64, f64),
    note: String,
    asking: Asking,
    rotate: Option<Rotate>,
    issued: Option<IssuedKeytab>,
    saved: Option<&'static str>,
}

pub enum Msg {
    Loaded(Box<Result<get_kerberos_device::ResponseData>>),
    Note(String),
    SaveNote,
    NoteSaved(Result<set_kerberos_device_note::ResponseData>),
    ToggleClicked,
    Choose(Rotate),
    RotateClicked,
    Confirm,
    Dismiss,
    Rotated(Result<rotate_kerberos_device_keys::ResponseData>),
    Enabled(Result<set_kerberos_device_enabled::ResponseData>, bool),
    Removed(String),
    KeytabDone,
    OnError(Error),
}

impl KerberosDeviceDetails {
    fn name(ctx: &Context<Self>) -> String {
        format!("{}/{}", ctx.props().service, ctx.props().host)
    }

    fn fetch(&mut self, ctx: &Context<Self>) {
        self.common.call_graphql::<GetKerberosDevice, _>(
            ctx,
            get_kerberos_device::Variables {
                name: Self::name(ctx),
            },
            |response| Msg::Loaded(Box::new(response)),
            "Error trying to fetch the device",
        );
    }

    fn set_enabled(&mut self, ctx: &Context<Self>, enabled: bool) {
        self.common.call_graphql::<SetKerberosDeviceEnabled, _>(
            ctx,
            set_kerberos_device_enabled::Variables {
                name: Self::name(ctx),
                enabled,
            },
            move |response| Msg::Enabled(response, enabled),
            "Error trying to change the device's status",
        );
    }
}

/// After a change has answered, the details are read again (J2).
fn fetches_again(msg: &Msg) -> bool {
    match msg {
        Msg::NoteSaved(answer) => answer.is_ok(),
        Msg::Rotated(answer) => answer.is_ok(),
        Msg::Enabled(answer, _) => answer.is_ok(),
        _ => false,
    }
}

impl CommonComponent<KerberosDeviceDetails> for KerberosDeviceDetails {
    fn handle_msg(&mut self, ctx: &Context<Self>, msg: Msg) -> Result<bool> {
        if fetches_again(&msg) {
            self.fetch(ctx);
        }
        match msg {
            Msg::Loaded(response) => {
                let data = (*response)?;
                self.ready = data.kerberos_info.state == "ready";
                self.disabled = data.kerberos_info.state == "disabled";
                self.cause = data.kerberos_info.cause.clone();
                self.realm = data.kerberos_info.realm;
                self.lifetime = (
                    data.kerberos_overview.ticket_lifetime_seconds,
                    data.kerberos_overview.renew_lifetime_seconds,
                );
                self.note = data
                    .kerberos_device
                    .as_ref()
                    .and_then(|d| d.note.clone())
                    .unwrap_or_default();
                self.device = Some(data.kerberos_device);
            }
            Msg::Note(note) => {
                self.note = note;
                self.saved = None;
            }
            Msg::SaveNote => {
                let note = Some(self.note.trim().to_owned()).filter(|note| !note.is_empty());
                self.common.call_graphql::<SetKerberosDeviceNote, _>(
                    ctx,
                    set_kerberos_device_note::Variables {
                        name: Self::name(ctx),
                        note,
                    },
                    Msg::NoteSaved,
                    "Error trying to save the note",
                );
            }
            Msg::NoteSaved(response) => {
                response?;
                self.saved = Some("The note was saved.");
            }
            Msg::ToggleClicked => {
                let suspended = self
                    .device
                    .as_ref()
                    .and_then(|d| d.as_ref()?.disabled)
                    .unwrap_or(false);
                match suspended {
                    true => self.set_enabled(ctx, true),
                    false => {
                        self.asking = Asking::Suspend;
                        self.modal.show();
                    }
                }
            }
            Msg::RotateClicked => {
                self.asking = Asking::Rotate;
                self.rotate = None;
                self.modal.show();
            }
            Msg::Choose(choice) => self.rotate = Some(choice),
            Msg::Confirm => {
                self.modal.hide();
                match (self.asking, self.rotate) {
                    (Asking::Suspend, _) => self.set_enabled(ctx, false),
                    (Asking::Rotate, Some(choice)) => {
                        self.common.call_graphql::<RotateKerberosDeviceKeys, _>(
                            ctx,
                            rotate_kerberos_device_keys::Variables {
                                name: Self::name(ctx),
                                keep_old: choice == Rotate::Routine,
                            },
                            Msg::Rotated,
                            "Error trying to change the device's keys",
                        );
                    }
                    (Asking::Rotate, None) => {}
                }
            }
            Msg::Dismiss => self.modal.hide(),
            Msg::Rotated(response) => {
                let made = response?.rotate_kerberos_device_keys;
                self.issued = Some(IssuedKeytab {
                    principal: made.principal,
                    kvno: made.kvno,
                    enctypes: made.enctypes,
                    keytab_base64: made.keytab_base64,
                });
            }
            Msg::Enabled(response, enabled) => {
                response?;
                if let Some(Some(device)) = &mut self.device {
                    device.disabled = Some(!enabled);
                }
            }
            Msg::Removed(_) => {
                if let Some(history) = ctx.link().history() {
                    history.push(AppRoute::KerberosDevices);
                }
            }
            Msg::KeytabDone => {
                self.issued = None;
                self.fetch(ctx);
            }
            Msg::OnError(e) => return Err(e),
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for KerberosDeviceDetails {
    type Message = Msg;
    type Properties = Props;

    fn create(ctx: &Context<Self>) -> Self {
        let mut page = Self {
            common: CommonComponentParts::<Self>::create(),
            modal: ModalHandle::new(),
            device: None,
            realm: String::new(),
            ready: false,
            cause: None,
            disabled: false,
            lifetime: (0.0, 0.0),
            note: String::new(),
            asking: Asking::Rotate,
            rotate: None,
            issued: None,
            saved: None,
        };
        page.fetch(ctx);
        page
    }

    fn changed(&mut self, ctx: &Context<Self>) -> bool {
        self.modal.hide();
        (self.device, self.issued, self.saved, self.rotate) = (None, None, None, None);
        self.note.clear();
        self.fetch(ctx);
        true
    }

    fn rendered(&mut self, _: &Context<Self>, _: bool) {
        self.modal.init_once();
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let body = match &self.device {
            _ if self.disabled => html! { <p>{DISABLED}</p> },
            None => html! { {"Loading..."} },
            Some(None) => html! {
              <div class="alert alert-danger">{format!("There is no principal {}.", Self::name(ctx))}</div>
            },
            Some(Some(device)) => self.view_device(ctx, device),
        };
        html! {
          <div>
            <KerberosHeading tab={KerberosTab::Devices} />
            {body}
            { match &self.common.error {
                Some(e) => html! { <div class="alert alert-danger">{"Error: "}{e.to_string()}</div> },
                None => html! {},
            }}
          </div>
        }
    }
}

impl KerberosDeviceDetails {
    fn view_device(&self, ctx: &Context<Self>, device: &Device) -> Html {
        let link = ctx.link();
        let busy = self.common.is_task_running() || !self.ready;
        let showing_keytab = self.issued.is_some();
        let suspended = device.disabled == Some(true);
        let (toggle_text, toggle_class) = match suspended {
            true => ("✖️ Suspended", "btn btn-outline-secondary"),
            false => ("🟢 Active", "btn btn-success"),
        };
        let issued = device.issued_kvno.map(|kvno| {
            let at = device
                .issued_at
                .map(|at| at.naive_local().date().to_string())
                .unwrap_or_default();
            (kvno, at, device.issued_by.clone())
        });
        let kind = match device.service.as_deref() {
            Some("host") | None => "host".to_owned(),
            Some(service) => format!("service ({service})"),
        };
        let made = match (&device.created_at, &device.created_by) {
            (Some(at), by) => format!(
                "{}{}",
                at.naive_local().date(),
                by.as_ref()
                    .map(|by| format!(" by {by}"))
                    .unwrap_or_default()
            ),
            (None, _) => "outside this page".to_owned(),
        };
        let rotate = match device.keycloak {
            true => html! {
              <Link classes="btn btn-secondary me-2" to={AppRoute::Federation}>{"Open Federation"}</Link>
            },
            false => html! {
              <button class="btn btn-secondary me-2" disabled={busy || showing_keytab}
                onclick={link.callback(|_| Msg::RotateClicked)}>
                <i class="bi-arrow-repeat me-2"></i>{"Rotate keys"}
              </button>
            },
        };
        html! {
          <>
            <h3>{&device.name}</h3>
            <div class="d-flex flex-row-reverse mb-2">
              <button class={toggle_class} disabled={busy || showing_keytab}
                onclick={link.callback(|_| Msg::ToggleClicked)}>{toggle_text}</button>
            </div>
            { if self.ready { html! {} } else { not_ready(self.cause.as_deref()) } }
            <div class="d-flex flex-row-reverse mb-3">
              <DeleteDevice
                selected={vec![device.name.clone()]}
                keycloak={if device.keycloak { vec![device.name.clone()] } else { Vec::new() }}
                realm={self.realm.clone()}
                disabled={!self.ready || showing_keytab}
                on_deleted={link.callback(Msg::Removed)}
                on_error={link.callback(Msg::OnError)} />
              {rotate}
            </div>
            { match &self.issued {
                Some(keytab) => html! {
                  <KeytabPanel
                    key={format!("{}-{}", keytab.principal, keytab.kvno)}
                    keytab={keytab.clone()}
                    rotated={true}
                    on_done={link.callback(|_| Msg::KeytabDone)} />
                },
                None => html! {},
            }}
            <h5 class="fw-bold">{"Device details"}</h5>
            <StaticValue label="Kind" id="device-kind">{kind}</StaticValue>
            <StaticValue label="Names" id="device-names">{device.names.join(", ")}</StaticValue>
            <StaticValue label="Key version" id="device-kvno">
              {device.kvno.map(|k| k.to_string()).unwrap_or_default()}
            </StaticValue>
            <StaticValue label="Keytab" id="device-keytab">{keytab_text(device.kvno, issued, device.keycloak)}</StaticValue>
            <StaticValue label="Made" id="device-made">{made}</StaticValue>
            <StaticValue label="Changed" id="device-changed">{device.modified_date.naive_local().date()}</StaticValue>
            <div class="row mb-3">
              <label for="device-note" class="form-label col-4 col-form-label">{"Note:"}</label>
              <div class="col-8">
                <input id="device-note" class="form-control" type="text" autocomplete="off"
                  value={self.note.clone()}
                  oninput={link.callback(|e: InputEvent| Msg::Note(input_value(&e)))} />
              </div>
            </div>
            <Submit disabled={busy} onclick={link.callback(|e: MouseEvent| { e.prevent_default(); Msg::SaveNote })} />
            { match self.saved {
                Some(text) => html! { <div class="alert alert-success mt-4">{text}</div> },
                None => html! {},
            }}
            {self.view_modal(ctx, device.keycloak)}
          </>
        }
    }

    fn view_modal(&self, ctx: &Context<Self>, keycloak: bool) -> Html {
        let link = ctx.link();
        let (title, body, ready) = match self.asking {
            Asking::Suspend => (
                "Suspend this device?",
                html! {
                  <>
                    <p>
                      {"The KDC issues nothing for or to the device until it is resumed; its keytab \
                        stays valid. Tickets already issued run out on their own."}
                    </p>
                    { if keycloak { html! {
                      <div class="alert alert-warning">
                        {"This is the Keycloak principal: Keycloak's Kerberos sign-in stops until it \
                          is resumed."}
                      </div>
                    }} else { html! {} }}
                  </>
                },
                true,
            ),
            Asking::Rotate => {
                let (life, grace) = (
                    hours(self.lifetime.0),
                    hours(self.lifetime.0 + self.lifetime.1),
                );
                let choice = |id: &'static str, value: Rotate, text: String| {
                    html! {
                      <div class="form-check mb-2">
                        <input class="form-check-input" type="radio" name="rotate-mode" id={id}
                          checked={self.rotate == Some(value)}
                          onchange={link.callback(move |_| Msg::Choose(value))} />
                        <label class="form-check-label" for={id}>{text}</label>
                      </div>
                    }
                };
                (
                    "Rotate this device's keys?",
                    html! {
                      <>
                        <p>
                          {"Install the new keytab on the device right away. Until it is installed, \
                            new tickets for this device cannot be read by it, and the device cannot \
                            sign in with its old keytab."}
                        </p>
                        {choice("rotate-now", Rotate::Now, format!(
                            "The keytab may have leaked: the old key stops now. Once the new keytab \
                             is installed, people holding a ticket from before are refused until it \
                             runs out (up to {life}) or they sign in again."
                        ))}
                        {choice("rotate-routine", Rotate::Routine, routine_words(&grace))}
                        {not_https_warning()}
                      </>
                    },
                    self.rotate.is_some(),
                )
            }
        };
        html! {
          <div class="modal fade" id="deviceModal" tabindex="-1" aria-labelledby="deviceModalLabel"
            aria-hidden="true" ref={self.modal.node_ref()}>
            <div class="modal-dialog">
              <div class="modal-content">
                <div class="modal-header">
                  <h5 class="modal-title" id="deviceModalLabel">{title}</h5>
                  <button type="button" class="btn-close" aria-label="Close"
                    onclick={link.callback(|_| Msg::Dismiss)} />
                </div>
                <div class="modal-body">{body}</div>
                <div class="modal-footer">
                  <button type="button" class="btn btn-secondary"
                    onclick={link.callback(|_| Msg::Dismiss)}>{"Cancel"}</button>
                  <button type="button" class="btn btn-danger"
                    disabled={!ready || self.common.is_task_running()}
                    onclick={link.callback(|_| Msg::Confirm)}>{"Confirm"}</button>
                </div>
              </div>
            </div>
          </div>
        }
    }
}

/// The routine rotate: the old key leaves the KDC's database after the grace; a keytab keeps it (L4).
fn routine_words(grace: &str) -> String {
    format!(
        "Routine change: the new keytab holds the old key too, so tickets from before keep working \
         once it is installed. The old key is removed from the KDC's database after about {grace}."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_the_routine_rotate_says_the_old_key_leaves_the_kdcs_database() {
        assert!(
            routine_words("8 days")
                .ends_with("The old key is removed from the KDC's database after about 8 days.")
        );
    }

    #[test]
    fn test_the_details_are_read_again_once_a_change_has_answered() {
        let ok = serde_json::json!({"ok": true, "warnings": []});
        let note: set_kerberos_device_note::ResponseData =
            serde_json::from_value(serde_json::json!({"setKerberosDeviceNote": ok})).unwrap();
        let status: set_kerberos_device_enabled::ResponseData =
            serde_json::from_value(serde_json::json!({"setKerberosDeviceEnabled": ok})).unwrap();
        let keys = serde_json::json!({"rotateKerberosDeviceKeys": {
            "principal": "nfs/nas.example.com@EXAMPLE.COM", "kvno": 2,
            "enctypes": ["aes256-cts-hmac-sha1-96"], "keytabBase64": ""}});
        let rotated: rotate_kerberos_device_keys::ResponseData =
            serde_json::from_value(keys).unwrap();
        let failed = || anyhow::anyhow!("refused");
        let rows = [
            ("a note saved", Msg::NoteSaved(Ok(note)), true),
            ("a rotate", Msg::Rotated(Ok(rotated)), true),
            ("a suspend", Msg::Enabled(Ok(status), false), true),
            ("a note refused", Msg::NoteSaved(Err(failed())), false),
            ("a rotate refused", Msg::Rotated(Err(failed())), false),
            ("a resume refused", Msg::Enabled(Err(failed()), true), false),
            ("the keytab put away", Msg::KeytabDone, false),
            ("a note typed", Msg::Note("x".to_owned()), false),
        ];
        for (label, msg, again) in rows {
            assert_eq!(fetches_again(&msg), again, "{label}");
        }
    }
}
