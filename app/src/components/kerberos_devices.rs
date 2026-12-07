use crate::components::{
    kerberos_page::{DISABLED, KerberosHeading, KerberosTab, not_ready},
    router::{AppRoute, Link},
    table_action_bar::TableActionBar,
    table_bulk_selection::TableBulkSelection,
};
use crate::infra::{
    common_component::{CommonComponent, CommonComponentParts},
    form_utils::select_value,
    modal::ModalHandle,
};
use anyhow::{Error, Result};
use graphql_client::GraphQLQuery;
use web_sys::{HtmlInputElement, InputEvent};
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/list_kerberos_principals.graphql",
    response_derives = "Debug,Clone,PartialEq",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct ListKerberosPrincipals;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/delete_kerberos_device.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct DeleteKerberosDevice;

pub type Principal = list_kerberos_principals::ListKerberosPrincipalsKerberosPrincipals;
use list_kerberos_principals::PrincipalClass;

const SHOW: [&str; 5] = ["Devices", "Users", "Admin names", "All", "Realm"];
const FIELDS: [&str; 5] = ["Name", "Kind", "Status", "Keytab", "Changed"];

fn class_of(show: &str) -> Option<PrincipalClass> {
    match show {
        "Users" => Some(PrincipalClass::USER),
        "Admin names" => Some(PrincipalClass::ADMIN_NAME),
        "Realm" => Some(PrincipalClass::REALM),
        "All" => None,
        _ => Some(PrincipalClass::DEVICE),
    }
}

fn kind(p: &Principal) -> String {
    match (&p.class, p.service.as_deref()) {
        (PrincipalClass::DEVICE, Some("host")) => "host".to_owned(),
        (PrincipalClass::DEVICE, _) => "service".to_owned(),
        (PrincipalClass::USER, _) => "user".to_owned(),
        (PrincipalClass::ADMIN_NAME, _) => "admin name".to_owned(),
        (PrincipalClass::REALM, _) => "realm".to_owned(),
        (PrincipalClass::ALIAS, _) => "alias".to_owned(),
        _ => "other".to_owned(),
    }
}

fn status(p: &Principal) -> &'static str {
    match p.disabled {
        Some(true) => "suspended",
        Some(false) => "active",
        None => "",
    }
}

/// What this page knows of the device's keytab.
pub fn keytab_text(
    p_kvno: Option<i64>,
    issued: Option<(i64, String, Option<String>)>,
    keycloak: bool,
) -> String {
    let kvno = p_kvno.map(|k| format!(" (key {k})")).unwrap_or_default();
    match (keycloak, issued) {
        (true, _) => format!("Keycloak: server file{kvno}"),
        (false, Some((issued, _, _))) if p_kvno.is_some_and(|k| k > issued) => {
            "keys changed outside this page".to_owned()
        }
        (false, Some((issued, at, by))) => {
            let by = by.map(|by| format!(" by {by}")).unwrap_or_default();
            format!("issued here {at}{by} (key {issued})")
        }
        (false, None) => format!("made outside this page{kvno}"),
    }
}

fn principal_keytab(p: &Principal) -> String {
    if p.class != PrincipalClass::DEVICE {
        return String::new();
    }
    let issued = p.issued_kvno.map(|kvno| {
        let at = p
            .issued_at
            .map(|at| at.naive_local().date().to_string())
            .unwrap_or_default();
        (kvno, at, p.issued_by.clone())
    });
    keytab_text(p.kvno, issued, p.keycloak)
}

pub struct KerberosDevices {
    common: CommonComponentParts<Self>,
    principals: Option<Vec<Principal>>,
    realm: String,
    ready: bool,
    cause: Option<String>,
    disabled: bool,
    show: String,
    search_field: String,
    search_term: String,
    bulk_selection: TableBulkSelection<String>,
}

pub enum Msg {
    List(Result<list_kerberos_principals::ResponseData>),
    Show(String),
    SearchField(String),
    SearchTerm(String),
    Toggle(String),
    ToggleAll,
    Deleted(String),
    OnError(Error),
}

impl KerberosDevices {
    fn fetch(&mut self, ctx: &Context<Self>) {
        self.common.call_graphql::<ListKerberosPrincipals, _>(
            ctx,
            list_kerberos_principals::Variables {
                class: class_of(&self.show),
            },
            Msg::List,
            "Error trying to fetch the principals",
        );
    }

    fn filtered(&self) -> Vec<Principal> {
        let term = self.search_term.to_lowercase();
        let mut rows = self.principals.clone().unwrap_or_default();
        rows.retain(|p| p.names.first().is_none_or(|first| *first == p.name));
        if !term.is_empty() {
            rows.retain(|p| {
                let text = match self.search_field.as_str() {
                    "Kind" => kind(p),
                    "Status" => status(p).to_owned(),
                    "Keytab" => principal_keytab(p),
                    "Changed" => p.modified_date.naive_local().date().to_string(),
                    _ => p.names.join(" "),
                };
                text.to_lowercase().contains(&term)
            });
        }
        rows
    }

    fn selectable(rows: &[Principal]) -> Vec<String> {
        rows.iter()
            .filter(|p| p.class == PrincipalClass::DEVICE)
            .map(|p| p.name.clone())
            .collect()
    }
}

impl CommonComponent<KerberosDevices> for KerberosDevices {
    fn handle_msg(&mut self, ctx: &Context<Self>, msg: Msg) -> Result<bool> {
        match msg {
            Msg::List(response) => {
                let data = response?;
                self.realm = data.kerberos_info.realm;
                self.ready = data.kerberos_info.state == "ready";
                self.disabled = data.kerberos_info.state == "disabled";
                self.cause = data.kerberos_info.cause.clone();
                self.principals = Some(data.kerberos_principals);
            }
            Msg::Show(show) => {
                self.show = show;
                self.principals = None;
                self.bulk_selection.clear();
                self.fetch(ctx);
            }
            Msg::SearchField(field) => self.search_field = field,
            Msg::SearchTerm(term) => self.search_term = term,
            Msg::Toggle(name) => self.bulk_selection.toggle(name),
            Msg::ToggleAll => {
                let names = Self::selectable(&self.filtered());
                self.bulk_selection.toggle_all(&names);
            }
            Msg::Deleted(name) => {
                if let Some(principals) = &mut self.principals {
                    principals.retain(|p| p.name != name);
                }
                self.bulk_selection.clear();
            }
            Msg::OnError(e) => return Err(e),
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for KerberosDevices {
    type Message = Msg;
    type Properties = ();

    fn create(ctx: &Context<Self>) -> Self {
        let mut table = Self {
            common: CommonComponentParts::<Self>::create(),
            principals: None,
            realm: String::new(),
            ready: false,
            cause: None,
            disabled: false,
            show: SHOW[0].to_owned(),
            search_field: FIELDS[0].to_owned(),
            search_term: String::new(),
            bulk_selection: TableBulkSelection::default(),
        };
        table.fetch(ctx);
        table
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        if self.disabled {
            return html! {
              <div>
                <KerberosHeading tab={KerberosTab::Devices} />
                <p>{DISABLED}</p>
              </div>
            };
        }
        let rows = self.filtered();
        let keycloak: Vec<String> = rows
            .iter()
            .filter(|p| p.keycloak)
            .map(|p| p.name.clone())
            .collect();
        html! {
          <div>
            <KerberosHeading tab={KerberosTab::Devices} />
            { if self.ready || self.principals.is_none() { html! {} } else { html! {
              {not_ready(self.cause.as_deref())}
            }}}
            <TableActionBar
              create_route={AppRoute::CreateKerberosDevice}
              create_label={"Add device".to_string()}
              create_icon={"bi-plus-circle me-2".to_string()}
              create_disabled={!self.ready}
              search_field={self.search_field.clone()}
              search_term={self.search_term.clone()}
              search_fields={FIELDS.map(str::to_owned).to_vec()}
              on_search_field_changed={link.callback(Msg::SearchField)}
              on_search_term_changed={link.callback(Msg::SearchTerm)}>
              <div class="input-group">
                <span class="input-group-text">{"Show"}</span>
                <select class="form-select" id="kerberos-show"
                  onchange={link.callback(|e: Event| Msg::Show(select_value(&e)))}>
                  { for SHOW.iter().map(|s| html! {
                    <option value={*s} selected={self.show == *s}>{*s}</option>
                  })}
                </select>
              </div>
            </TableActionBar>
            {self.view_table(ctx, &rows)}
            <div class="row justify-content-start mt-3">
                <div class="col-auto">
                  <DeleteDevice
                    selected={self.bulk_selection.selected.clone()}
                    keycloak={keycloak}
                    realm={self.realm.clone()}
                    disabled={!self.ready}
                  hide_button={rows.is_empty()}
                    on_deleted={link.callback(Msg::Deleted)}
                    on_error={link.callback(Msg::OnError)} />
                </div>
              </div>
            { match &self.common.error {
                Some(e) => html! { <div class="alert alert-danger">{"Error: "}{e.to_string()}</div> },
                None => html! {},
            }}
          </div>
        }
    }
}

impl KerberosDevices {
    fn view_table(&self, ctx: &Context<Self>, rows: &[Principal]) -> Html {
        let all = self.bulk_selection.all_selected(&Self::selectable(rows));
        let empty = match (&self.principals, self.show.as_str()) {
            (None, _) => Some("Loading..."),
            (Some(_), _) if !rows.is_empty() => None,
            (Some(all), "Devices") if all.is_empty() => Some(
                "No devices yet. A device is a host or a service that signs in to Kerberos with a keytab.",
            ),
            (Some(_), _) => Some("No principal matches."),
        };
        html! {
          <div class="table-responsive">
            <table class="table table-hover">
              <thead>
                <tr>
                  <th>
                    <input type="checkbox" checked={all}
                      onclick={ctx.link().callback(|_| Msg::ToggleAll)} />
                  </th>
                  <th class="fw-bold fs-8">{"Name"}</th>
                  <th class="fw-bold fs-8">{"Kind"}</th>
                  <th class="fw-bold fs-8">{"Status"}</th>
                  <th class="fw-bold fs-8">{"Keytab"}</th>
                  <th class="fw-bold fs-8">{"Changed"}</th>
                </tr>
              </thead>
              <tbody>
                { match empty {
                    Some(text) => html! { <tr key="EmptyRow"><td colspan="6">{text}</td></tr> },
                    None => html! { for rows.iter().map(|p| self.view_row(ctx, p)) },
                }}
              </tbody>
            </table>
          </div>
        }
    }

    fn view_row(&self, ctx: &Context<Self>, p: &Principal) -> Html {
        let device = p.class == PrincipalClass::DEVICE;
        let name = p.name.clone();
        let check = match device {
            true => html! {
              <input type="checkbox" checked={self.bulk_selection.is_selected(&p.name)}
                onclick={ctx.link().callback(move |_| Msg::Toggle(name.clone()))} />
            },
            false => html! {},
        };
        let named = match (&p.class, &p.service, &p.host, &p.user_id) {
            (PrincipalClass::DEVICE, Some(service), Some(host), _) => html! {
              <>
                <Link to={AppRoute::KerberosDevice { service: service.clone(), host: host.clone() }}>{&p.name}</Link>
                { match p.names.get(1..).filter(|others| !others.is_empty()) {
                    Some(others) => html! { <span class="text-muted">{format!(" (also {})", others.join(", "))}</span> },
                    None => html! {},
                }}
              </>
            },
            (PrincipalClass::USER, _, _, Some(user)) => html! {
              <Link to={AppRoute::UserDetails { user_id: user.clone() }}>{&p.name}</Link>
            },
            _ => html! { {&p.name} },
        };
        let suspended = p.disabled == Some(true);
        html! {
          <tr key={p.name.clone()} class={classes!(suspended.then_some("text-muted"))}>
            <td>{check}</td>
            <td>
              { if suspended { html! { <span class="text-danger">{"✖️ "}</span> } } else { html! {} } }
              {named}
            </td>
            <td>{kind(p)}</td>
            <td>{status(p)}</td>
            <td>{principal_keytab(p)}</td>
            <td>{p.modified_date.naive_local().date()}</td>
          </tr>
        }
    }
}

/// The typed name confirms the device: exactly, case included, with or without `@REALM`.
pub fn confirms_device(typed: &str, name: &str, realm: &str) -> bool {
    let suffix = format!("@{realm}");
    let local = |text: &str| text.strip_suffix(&suffix).unwrap_or(text).to_owned();
    !name.is_empty() && local(typed.trim()) == local(name)
}

#[derive(Properties, Clone, PartialEq)]
pub struct DeleteDeviceProps {
    pub selected: Vec<String>,
    #[prop_or_default]
    pub keycloak: Vec<String>,
    pub realm: String,
    #[prop_or_default]
    pub disabled: bool,
    /// The dialog stays mounted; only the button is not drawn.
    #[prop_or_default]
    pub hide_button: bool,
    pub on_deleted: Callback<String>,
    pub on_error: Callback<Error>,
}

/// Removes each selected device, asked for by name one at a time, as the user delete does.
pub struct DeleteDevice {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
    asking: Vec<String>,
    typed: String,
}

pub enum DeleteMsg {
    Clicked,
    Typed(String),
    Confirm,
    Keep,
    Dismiss,
    Response(Result<delete_kerberos_device::ResponseData>, String),
}

impl DeleteDevice {
    fn next_or_hide(&mut self) {
        self.typed.clear();
        if self.asking.is_empty() {
            self.modal.hide();
        }
    }
}

impl CommonComponent<DeleteDevice> for DeleteDevice {
    fn handle_msg(&mut self, ctx: &Context<Self>, msg: DeleteMsg) -> Result<bool> {
        match msg {
            DeleteMsg::Clicked => {
                self.asking = ctx.props().selected.clone();
                self.typed.clear();
                if !self.asking.is_empty() {
                    self.modal.show();
                }
            }
            DeleteMsg::Typed(typed) => self.typed = typed,
            DeleteMsg::Confirm => {
                let Some(name) = self.asking.first().cloned() else {
                    return Ok(true);
                };
                if confirms_device(&self.typed, &name, &ctx.props().realm) {
                    let confirm_name = self.typed.trim().to_owned();
                    let deleted = name.clone();
                    self.common.call_graphql::<DeleteKerberosDevice, _>(
                        ctx,
                        delete_kerberos_device::Variables { name, confirm_name },
                        move |response| DeleteMsg::Response(response, deleted.clone()),
                        "Error trying to remove the device",
                    );
                    self.asking.remove(0);
                    self.next_or_hide();
                }
            }
            DeleteMsg::Keep => {
                if !self.asking.is_empty() {
                    self.asking.remove(0);
                }
                self.next_or_hide();
            }
            DeleteMsg::Dismiss => {
                self.asking.clear();
                self.modal.hide();
            }
            DeleteMsg::Response(response, name) => match response {
                Ok(_) => ctx.props().on_deleted.emit(name),
                Err(e) => ctx.props().on_error.emit(e),
            },
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for DeleteDevice {
    type Message = DeleteMsg;
    type Properties = DeleteDeviceProps;

    fn create(_: &Context<Self>) -> Self {
        Self {
            common: CommonComponentParts::<Self>::create(),
            modal: ModalHandle::new(),
            asking: Vec::new(),
            typed: String::new(),
        }
    }

    fn rendered(&mut self, _: &Context<Self>, first_render: bool) {
        self.modal.init_on_first_render(first_render);
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update_and_report_error(
            self,
            ctx,
            msg,
            ctx.props().on_error.clone(),
        )
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let (link, props) = (ctx.link(), ctx.props());
        let count = props.selected.len();
        let label = match count {
            0 | 1 => "Remove device".to_owned(),
            n => format!("Remove {n} devices"),
        };
        let name = self.asking.first().cloned().unwrap_or_default();
        let keycloak = props.keycloak.contains(&name);
        html! {
          <>
            { if props.hide_button { html! {} } else { html! {
              <button class="btn btn-danger"
              disabled={self.common.is_task_running() || count == 0 || props.disabled}
              onclick={link.callback(|_| DeleteMsg::Clicked)}>
              <i class="bi-x-circle-fill me-2" aria-label="Remove the selected devices" />
              {label}
            </button>
            }}}
            <div class="modal fade" id="deleteDevicesModal" tabindex="-1"
              aria-labelledby="deleteDevicesModalLabel" aria-hidden="true"
              ref={self.modal.node_ref()}>
              <div class="modal-dialog">
                <div class="modal-content">
                  <div class="modal-header">
                    <h5 class="modal-title" id="deleteDevicesModalLabel">{format!("Remove {name}?")}</h5>
                    <button type="button" class="btn-close" aria-label="Close"
                      onclick={link.callback(|_| DeleteMsg::Dismiss)} />
                  </div>
                  <div class="modal-body">
                    <p>
                      {"The principal is deleted with its keys. Tickets already issued for it run out \
                        on their own; delete the keytab on the device."}
                    </p>
                    { if keycloak { html! {
                      <div class="alert alert-warning">
                        {"This is the Keycloak principal: Keycloak's Kerberos sign-in stops until a \
                          keytab is exported again on the Federation page."}
                      </div>
                    }} else { html! {} }}
                    <label for="deleteDeviceName" class="form-label">{"Type the device's name to confirm"}</label>
                    <input id="deleteDeviceName" class="form-control" type="text" autocomplete="off"
                      value={self.typed.clone()}
                      oninput={link.callback(|e: InputEvent| {
                          let input: HtmlInputElement = e.target_unchecked_into();
                          DeleteMsg::Typed(input.value())
                      })} />
                  </div>
                  <div class="modal-footer">
                    <button type="button" class="btn btn-secondary"
                      onclick={link.callback(|_| DeleteMsg::Keep)}>{"Keep this device"}</button>
                    <button type="button" class="btn btn-danger"
                      disabled={!confirms_device(&self.typed, &name, &props.realm)}
                      onclick={link.callback(|_| DeleteMsg::Confirm)}>
                      <i class="bi-check-circle me-2"></i>
                      {format!("Remove {name}")}
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </>
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a_device_is_confirmed_by_its_exact_name() {
        for (typed, confirmed) in [
            ("nfs/nas.example.com", true),
            (" nfs/nas.example.com ", true),
            ("nfs/nas.example.com@EXAMPLE.COM", true),
            ("NFS/nas.example.com", false),
            ("nfs/nas.example.com@example.com", false),
            ("nfs/nas", false),
        ] {
            assert_eq!(
                confirms_device(typed, "nfs/nas.example.com", "EXAMPLE.COM"),
                confirmed,
                "{typed:?}"
            );
        }
    }

    #[test]
    fn test_what_the_keytab_column_says() {
        let issued = |kvno| Some((kvno, "2026-11-30".to_owned(), Some("phil".to_owned())));
        assert_eq!(
            [
                keytab_text(Some(2), issued(2), false),
                keytab_text(Some(3), issued(2), false),
                keytab_text(Some(1), None, false),
                keytab_text(Some(4), issued(4), true),
            ],
            [
                "issued here 2026-11-30 by phil (key 2)",
                "keys changed outside this page",
                "made outside this page (key 1)",
                "Keycloak: server file (key 4)",
            ]
            .map(str::to_owned)
        );
    }
}
