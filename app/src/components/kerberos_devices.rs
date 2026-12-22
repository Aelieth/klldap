use crate::components::{
    kerberos_page::{DISABLED, KerberosHeading, KerberosTab, ShowQuery, not_ready},
    modal_dialog::ModalDialog,
    router::{AppRoute, Link},
    search::SearchControls,
    table_bulk_selection::TableBulkSelection,
    table_columns::{ColAction, ColSpec, SELECT_COL_WIDTH, STATUS_COL_WIDTH, TableColumns},
    table_pager::{PageAction, Pager},
    table_sort::{Sort, compare_text, status_header},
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
use yew_router::{history::Location, scope_ext::RouterScopeExt};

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

const SHOW: [&str; 5] = ["All", "Devices", "Users", "Admin names", "Realm"];
const FIELDS: [&str; 7] = [
    "Name",
    "Type",
    "Status",
    "Keytab issuer",
    "Keytab date",
    "Keytab key",
    "Changed",
];

const DEVICE_COLS: [ColSpec; 8] = [
    ColSpec::fixed(SELECT_COL_WIDTH),
    ColSpec::fixed(STATUS_COL_WIDTH),
    ColSpec::flex("name", 204, 140),
    ColSpec::resizable("type", 118, 80),
    ColSpec::resizable("issuer", 168, 100),
    ColSpec::resizable("date", 168, 115),
    ColSpec::resizable("key", 144, 95),
    ColSpec::resizable("changed", 248, 120),
];

/// The columns the table sorts by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    Name,
    Type,
    Issuer,
    Date,
    Key,
    Changed,
}

fn class_of(show: &str) -> Option<PrincipalClass> {
    match show {
        "Users" => Some(PrincipalClass::USER),
        "Admin names" => Some(PrincipalClass::ADMIN_NAME),
        "Realm" => Some(PrincipalClass::REALM),
        "Devices" => Some(PrincipalClass::DEVICE),
        _ => None,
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

const NONE: &str = "—";

/// The three keytab columns: who issued it, when, and the key version the device holds. The
/// same cases as `keytab_text`, in the same order.
pub fn keytab_columns(
    p_kvno: Option<i64>,
    issued: Option<(i64, String, Option<String>)>,
    keycloak: bool,
) -> [String; 3] {
    let known = |text: Option<String>| text.filter(|t| !t.is_empty());
    let or_none = |text: Option<String>| known(text).unwrap_or_else(|| NONE.to_owned());
    let key = |kvno: Option<i64>| or_none(kvno.map(|k| k.to_string()));
    match (keycloak, issued) {
        (true, issued) => [
            "Keycloak".to_owned(),
            or_none(issued.map(|(_, at, _)| at)),
            key(p_kvno),
        ],
        (false, Some((issued, _, _))) if p_kvno.is_some_and(|k| k > issued) => {
            ["Rekeyed".to_owned(), NONE.to_owned(), key(p_kvno)]
        }
        (false, Some((issued, at, by))) => [or_none(by), or_none(Some(at)), key(Some(issued))],
        (false, None) => ["External".to_owned(), NONE.to_owned(), key(p_kvno)],
    }
}

/// A device's keytab columns; a principal that is no device has none.
fn principal_keytab(p: &Principal) -> [String; 3] {
    if p.class != PrincipalClass::DEVICE {
        return Default::default();
    }
    let issued = p.issued_kvno.map(|kvno| {
        let at = p
            .issued_at
            .map(|at| at.naive_local().date().to_string())
            .unwrap_or_default();
        (kvno, at, p.issued_by.clone())
    });
    keytab_columns(p.kvno, issued, p.keycloak)
}

fn changed(p: &Principal) -> String {
    p.modified_date.naive_local().date().to_string()
}

fn column_text(p: &Principal, column: Column) -> String {
    let [issuer, date, key] = principal_keytab(p);
    match column {
        Column::Name => p.name.clone(),
        Column::Type => kind(p),
        Column::Issuer => issuer,
        Column::Date => date,
        Column::Key => key,
        Column::Changed => changed(p),
    }
}

/// The Show filter a link asked for in the address, if it names one.
fn asked_show(asked: Option<ShowQuery>) -> &'static str {
    let asked = asked.map(|query| query.show);
    let known = SHOW.iter().find(|show| Some(**show) == asked.as_deref());
    known.copied().unwrap_or(SHOW[0])
}

pub struct KerberosDevices {
    common: CommonComponentParts<Self>,
    principals: Option<Vec<Principal>>,
    realm: String,
    heading: Option<(String, String)>,
    ready: bool,
    cause: Option<String>,
    disabled: bool,
    show: String,
    search_field: String,
    search_term: String,
    sort: Sort<Column>,
    bulk_selection: TableBulkSelection<String>,
    pager: Pager,
    columns: TableColumns,
}

pub enum Msg {
    List(Result<list_kerberos_principals::ResponseData>),
    Show(String),
    SearchField(String),
    SearchTerm(String),
    Sort(Column),
    Page(PageAction),
    Columns(ColAction),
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
                    "Type" => kind(p),
                    "Status" => status(p).to_owned(),
                    "Keytab issuer" => column_text(p, Column::Issuer),
                    "Keytab date" => column_text(p, Column::Date),
                    "Keytab key" => column_text(p, Column::Key),
                    "Changed" => changed(p),
                    _ => p.names.join(" "),
                };
                text.to_lowercase().contains(&term)
            });
        }
        let sort = self.sort;
        rows.sort_by(|a, b| {
            let by_column = compare_text(&column_text(a, sort.key), &column_text(b, sort.key));
            sort.directed(by_column)
                .then_with(|| compare_text(&a.name, &b.name))
        });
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
                self.heading = Some((self.realm.clone(), data.kerberos_info.state));
                self.cause = data.kerberos_info.cause.clone();
                self.principals = Some(data.kerberos_principals);
            }
            Msg::Show(show) => {
                self.show = show;
                self.principals = None;
                self.bulk_selection.clear();
                self.pager.reset();
                self.fetch(ctx);
            }
            Msg::SearchField(field) => {
                self.search_field = field;
                self.pager.reset();
            }
            Msg::SearchTerm(term) => {
                self.search_term = term;
                self.pager.reset();
            }
            Msg::Sort(column) => {
                self.sort = self.sort.clicked(column);
                self.pager.reset();
            }
            Msg::Page(action) => {
                let total = self.filtered().len();
                self.pager.apply(action, total);
            }
            Msg::Columns(action) => return Ok(self.columns.apply(action)),
            Msg::Toggle(name) => self.bulk_selection.toggle(name),
            Msg::ToggleAll => {
                let filtered = self.filtered();
                let names = Self::selectable(self.pager.slice(&filtered));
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
        let location = ctx.link().location();
        let asked = location.and_then(|location| location.query::<ShowQuery>().ok());
        let mut table = Self {
            common: CommonComponentParts::<Self>::create(),
            principals: None,
            realm: String::new(),
            heading: None,
            ready: false,
            cause: None,
            disabled: false,
            show: asked_show(asked).to_owned(),
            search_field: FIELDS[0].to_owned(),
            search_term: String::new(),
            sort: Sort::ascending(Column::Name),
            bulk_selection: TableBulkSelection::default(),
            pager: Pager::default(),
            columns: TableColumns::load("kerberos-devices"),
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
                <KerberosHeading tab={KerberosTab::Devices} info={self.heading.clone()} />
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
            <KerberosHeading tab={KerberosTab::Devices} info={self.heading.clone()}>
              <div class="col-auto">
                <Link
                  classes={classes!("btn", "btn-primary", (!self.ready).then_some("disabled"))}
                  to={AppRoute::CreateKerberosDevice}
                  disabled={!self.ready}>
                  <i class="bi-plus-circle me-2" aria-hidden="true"></i>
                  {"Add device"}
                </Link>
              </div>
              <div class="col-auto">
                <select class="form-select" id="kerberos-show" aria-label="Show"
                  onchange={link.callback(|e: Event| Msg::Show(select_value(&e)))}>
                  { for SHOW.iter().map(|s| html! {
                    <option value={*s} selected={self.show == *s}>{*s}</option>
                  })}
                </select>
              </div>
              <SearchControls
                after_lead=true
                search_field={self.search_field.clone()}
                search_term={self.search_term.clone()}
                search_fields={FIELDS.map(str::to_owned).to_vec()}
                on_search_field_changed={link.callback(Msg::SearchField)}
                on_search_term_changed={link.callback(Msg::SearchTerm)} />
            </KerberosHeading>
            { if self.ready || self.principals.is_none() { html! {} } else { html! {
              {not_ready(self.cause.as_deref())}
            }}}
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
                Some(e) => html! { <div class="alert alert-danger mt-3">{"Error: "}{e.to_string()}</div> },
                None => html! {},
            }}
          </div>
        }
    }
}

impl KerberosDevices {
    fn view_table(&self, ctx: &Context<Self>, rows: &[Principal]) -> Html {
        let total = rows.len();
        let visible = self.pager.slice(rows);
        let all = self.bulk_selection.all_selected(&Self::selectable(visible));
        let empty = match (&self.principals, self.show.as_str()) {
            (None, _) => Some(("Loading...", None)),
            (Some(_), _) if !rows.is_empty() => None,
            (Some(all), "Devices") if all.is_empty() => Some((
                "No devices yet.",
                Some("A device is a host or a service that signs in to Kerberos with a keytab."),
            )),
            (Some(_), _) => Some(("No principal matches.", None)),
        };
        let on_sort = ctx.link().callback(Msg::Sort);
        let on_col = ctx.link().callback(Msg::Columns);
        let head = |spec, label, words, column| {
            self.columns.sort_header(
                spec,
                (label, words, column),
                self.sort,
                &on_sort,
                &on_col,
                "",
            )
        };
        let pager = match &self.principals {
            Some(_) => self.pager.view(total, &ctx.link().callback(Msg::Page)),
            None => html! {},
        };
        html! {
          <>
            <div class="table-responsive">
              <table
                class="table table-hover tbl-cols"
                style={self.columns.table_style(&DEVICE_COLS)}>
                {self.columns.colgroup(&DEVICE_COLS)}
                <thead>
                  <tr>
                    <th class="select-col">
                      <input type="checkbox" aria-label="Select all" checked={all}
                        onclick={ctx.link().callback(|_| Msg::ToggleAll)} />
                    </th>
                    {status_header()}
                    {head(DEVICE_COLS[2], "Name", None, Column::Name)}
                    {head(DEVICE_COLS[3], "Type", None, Column::Type)}
                    {head(DEVICE_COLS[4], "Keytab issuer", None, Column::Issuer)}
                    {head(DEVICE_COLS[5], "Keytab date", None, Column::Date)}
                    {head(
                        DEVICE_COLS[6],
                        "Keytab key",
                        Some("keytab key version (kvno)"),
                        Column::Key,
                    )}
                    {head(DEVICE_COLS[7], "Changed", None, Column::Changed)}
                  </tr>
                </thead>
                <tbody>
                  { match empty {
                      Some((text, tip)) => html! { <tr><td colspan="8" class="text-muted" title={tip}>{text}</td></tr> },
                      None => html! { for visible.iter().map(|p| self.view_row(ctx, p)) },
                  }}
                </tbody>
              </table>
            </div>
            {pager}
          </>
        }
    }

    /// The rows carry no key: Yew 0.19 misplaces keyed rows when a sort reorders them.
    fn view_row(&self, ctx: &Context<Self>, p: &Principal) -> Html {
        let device = p.class == PrincipalClass::DEVICE;
        let name = p.name.clone();
        let check = match device {
            true => html! {
              <input type="checkbox" aria-label={format!("Select {}", p.name)}
                checked={self.bulk_selection.is_selected(&p.name)}
                onclick={ctx.link().callback(move |_| Msg::Toggle(name.clone()))} />
            },
            false => html! {},
        };
        let extra_names = p
            .names
            .get(1..)
            .filter(|others| !others.is_empty())
            .map(|others| format!(" (also {})", others.join(", ")));
        let full_name = match &extra_names {
            Some(extra) => format!("{}{extra}", p.name),
            None => p.name.clone(),
        };
        let named = match (&p.class, &p.service, &p.host, &p.user_id) {
            (PrincipalClass::DEVICE, Some(service), Some(host), _) => html! {
              <>
                <Link to={AppRoute::KerberosDevice { service: service.clone(), host: host.clone() }}>{&p.name}</Link>
                { match &extra_names {
                    Some(extra) => html! { <span class="text-muted">{extra}</span> },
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
        let type_label = kind(p);
        let [issuer, date, key] = principal_keytab(p);
        let changed_at = changed(p);
        html! {
          <tr class={classes!(suspended.then_some("text-muted"))}>
            <td class="select-col">{check}</td>
            <td class="status-col">
              { if suspended { html! {
                <i class="bi-x-lg text-secondary" role="img" aria-label="Suspended" title="Suspended"></i>
              }} else { html! {} } }
            </td>
            <td title={full_name}>{named}</td>
            <td title={type_label.clone()}>{type_label}</td>
            <td title={issuer.clone()}>{issuer}</td>
            <td title={date.clone()}>{date}</td>
            <td title={key.clone()}>{key}</td>
            <td title={changed_at.clone()}>{changed_at}</td>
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
              <i class="bi-x-circle-fill me-2" aria-hidden="true"></i>
              {label}
            </button>
            }}}
            <ModalDialog
              id="deleteDevicesModal"
              node_ref={self.modal.node_ref()}
              title={format!("Remove {name}?")}
              on_close={link.callback(|_| DeleteMsg::Dismiss)}
              footer={Some(html! {
                <>
                  <button type="button" class="btn btn-secondary"
                    onclick={link.callback(|_| DeleteMsg::Keep)}>
                    <i class="bi-x-circle me-2" aria-hidden="true"></i>
                    {"Keep this device"}
                  </button>
                  <button type="button" class="btn btn-danger"
                    disabled={!confirms_device(&self.typed, &name, &props.realm)}
                    onclick={link.callback(|_| DeleteMsg::Confirm)}>
                    <i class="bi-check-circle me-2" aria-hidden="true"></i>
                    {format!("Remove {name}")}
                  </button>
                </>
              })}>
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
            </ModalDialog>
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

    #[test]
    fn test_what_the_three_keytab_columns_say() {
        let issued =
            |kvno, by: Option<&str>| Some((kvno, "2026-11-30".to_owned(), by.map(str::to_owned)));
        let columns = |kvno, issued, keycloak| keytab_columns(kvno, issued, keycloak).join(" | ");
        for (said, expected, case) in [
            (
                columns(Some(2), issued(2, Some("phil")), false),
                "phil | 2026-11-30 | 2",
                "issued here",
            ),
            (
                columns(Some(2), issued(2, None), false),
                "— | 2026-11-30 | 2",
                "issued here, by no one known",
            ),
            (
                columns(Some(3), issued(2, Some("phil")), false),
                "Rekeyed | — | 3",
                "keys changed elsewhere",
            ),
            (
                columns(Some(1), None, false),
                "External | — | 1",
                "never issued here",
            ),
            (
                columns(None, None, false),
                "External | — | —",
                "never issued here, no key known",
            ),
            (
                columns(Some(4), issued(4, Some("admin")), true),
                "Keycloak | 2026-11-30 | 4",
                "Keycloak's",
            ),
            (
                columns(Some(4), None, true),
                "Keycloak | — | 4",
                "Keycloak's, not exported yet",
            ),
        ] {
            assert_eq!(said, expected, "{case}");
        }
    }

    #[test]
    fn test_a_link_may_ask_for_a_show_filter() {
        let asked = |show: &str| {
            asked_show(Some(ShowQuery {
                show: show.to_owned(),
            }))
        };
        assert_eq!(
            [
                asked("Users"),
                asked("Admin names"),
                asked("users"),
                asked_show(None)
            ],
            ["Users", "Admin names", "All", "All"]
        );
        assert_eq!(
            SHOW.map(class_of),
            [
                None,
                Some(PrincipalClass::DEVICE),
                Some(PrincipalClass::USER),
                Some(PrincipalClass::ADMIN_NAME),
                Some(PrincipalClass::REALM),
            ]
        );
    }
}
