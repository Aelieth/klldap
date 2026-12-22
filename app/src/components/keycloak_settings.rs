use crate::components::{info_tip::InfoTip, modal_dialog::ModalDialog};
use crate::infra::{
    common_component::{CommonComponent, CommonComponentParts},
    form_utils::input_value,
    modal::ModalHandle,
};
use anyhow::Result;
use graphql_client::GraphQLQuery;
use yew::events::InputEvent;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/export_keytab.graphql",
    response_derives = "Debug"
)]
pub struct ExportKeytabForKeycloak;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/keycloak_suggested_config.graphql",
    response_derives = "Debug"
)]
pub struct KeycloakSuggestedConfig;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/keycloak_config.graphql",
    response_derives = "Debug"
)]
pub struct KeycloakConfig;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/test_keycloak_connection.graphql",
    response_derives = "Debug"
)]
pub struct TestKeycloakConnection;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/save_keycloak_config.graphql",
    response_derives = "Debug"
)]
pub struct SaveKeycloakConfig;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/push_realm_to_keycloak.graphql",
    response_derives = "Debug"
)]
pub struct PushRealmToKeycloak;

/// Whether the connection settings on the page have been tested, and how it went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Connection {
    NotTested,
    Testing,
    Connected,
    Failed,
}

const NOT_TESTED: &str =
    "Not tested yet. Test Settings checks the URL, the realm and the admin sign-in.";

impl Connection {
    /// The badge in the card's header: its colour and its word.
    pub fn badge(self) -> (&'static str, &'static str) {
        match self {
            Connection::NotTested => ("bg-secondary", "Not tested"),
            Connection::Testing => ("bg-info", "Testing..."),
            Connection::Connected => ("bg-success", "Connected"),
            Connection::Failed => ("bg-danger", "Failed"),
        }
    }
}

/// What one action last said, in its own place on the page; an error is drawn as one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Note {
    pub text: String,
    pub error: bool,
}

impl Note {
    fn said(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            error: false,
        }
    }

    fn failed(text: impl std::fmt::Display) -> Self {
        Self {
            text: format!("❌ {text}"),
            error: true,
        }
    }

    fn view(&self, class: &'static str) -> Html {
        match self.text.is_empty() {
            true => html! {},
            false => html! {
              <div class={classes!(class, self.error.then_some("text-danger"))}>{&self.text}</div>
            },
        }
    }
}

/// The server answers a check with one sentence; a list of changes in it reads better as a
/// list. The words before the list, then its items; a sentence without a list has no items.
pub fn dry_run_lines(message: &str) -> (String, Vec<String>) {
    const LIST: &str = "a push would change: ";
    match message.split_once(LIST) {
        Some((before, changes)) => (
            format!("{before}{}", LIST.trim_end()),
            changes.split("; ").map(str::to_owned).collect(),
        ),
        None => (message.to_owned(), Vec::new()),
    }
}

fn parse_hosts(raw: &str) -> Vec<String> {
    raw.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|host| !host.is_empty())
        .map(|host| host.to_ascii_lowercase())
        .collect()
}

/// Why the push is refused, said after what it does.
pub fn push_tip(realm: &str, tested: bool, has_sync_password: bool, hosts_unsaved: bool) -> String {
    let does = format!("Creates the realm {realm} in Keycloak and sets it up against KLLDAP.");
    match (tested, hosts_unsaved, has_sync_password) {
        (false, _, _) => format!("{does} Test the connection first."),
        (true, true, _) => format!("{does} Save Host Names first."),
        (true, false, false) => format!("{does} Needs the sync password."),
        (true, false, true) => does,
    }
}

pub struct KeycloakSettings {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
    keycloak_url: String,
    realm: String,
    admin_username: String,
    admin_password: String,
    hosts: String,
    saved_hosts: Vec<String>,
    saving_hosts: Option<Vec<String>>,
    version: i64,
    loaded_from_toml: bool,
    connection: Connection,
    /// The server's answer to the last test, for the badge's tooltip.
    connection_message: String,
    save_note: Note,
    keytab_note: Note,
    push_note: Note,
    dry_run_result: Option<String>,

    new_realm_name: String,
    lldap_url: String,
    sync_username: String,
    sync_password: String,
    enable_hsts: bool,
    enable_brute_force: bool,
    web_client: bool,
}

pub enum Msg {
    LoadConfigs,
    TestConnection,
    SaveSettings,
    UpdateKeycloakUrl(String),
    UpdateRealm(String),
    UpdateAdminUsername(String),
    UpdateAdminPassword(String),
    UpdateHosts(String),
    UpdateNewRealmName(String),
    UpdateLldapUrl(String),
    UpdateSyncUsername(String),
    UpdateSyncPassword(String),
    ToggleHsts,
    ToggleBruteForce,
    ToggleWebClient,
    ExportKeytab,
    AskPush,
    CancelPush,
    PushRealmToKeycloak { dry_run: bool },
    ConfigResponse(Result<keycloak_config::ResponseData>),
    SuggestedResponse(Result<keycloak_suggested_config::ResponseData>),
    TestResponse(Result<test_keycloak_connection::ResponseData>),
    SaveResponse(Result<save_keycloak_config::ResponseData>),
    ExportResponse(Result<export_keytab_for_keycloak::ResponseData>),
    PushResponse(Result<push_realm_to_keycloak::ResponseData>, bool),
}

impl KeycloakSettings {
    fn tested(&self) -> bool {
        self.connection == Connection::Connected
    }

    fn hosts_unsaved(&self) -> bool {
        self.loaded_from_toml && parse_hosts(&self.hosts) != self.saved_hosts
    }

    fn push_enabled(&self) -> bool {
        self.tested() && !self.sync_password.is_empty() && !self.hosts_unsaved()
    }

    /// A check answers for the fields as they stood: any change takes its answer away.
    fn field_changed(&mut self) {
        self.dry_run_result = None;
    }

    /// The test answered for these settings as they stood: changed, they are not tested, and
    /// the new realm locks again.
    fn connection_changed(&mut self) {
        self.field_changed();
        self.connection = Connection::NotTested;
        self.connection_message.clear();
    }

    fn connection_failed(&mut self, error: impl std::fmt::Display) {
        self.connection = Connection::Failed;
        self.connection_message = error.to_string();
    }
}

impl CommonComponent<KeycloakSettings> for KeycloakSettings {
    fn handle_msg(&mut self, ctx: &Context<Self>, msg: Self::Message) -> Result<bool> {
        match msg {
            Msg::LoadConfigs => {
                let vars = keycloak_config::Variables {};
                self.common.call_graphql::<KeycloakConfig, _>(
                    ctx,
                    vars,
                    Msg::ConfigResponse,
                    "Failed to load saved config",
                );
                let vars2 = keycloak_suggested_config::Variables {};
                self.common.call_graphql::<KeycloakSuggestedConfig, _>(
                    ctx,
                    vars2,
                    Msg::SuggestedResponse,
                    "Failed to load suggested config",
                );
                self.connection = Connection::NotTested;
            }
            Msg::TestConnection => {
                let variables = test_keycloak_connection::Variables {
                    input: test_keycloak_connection::TestKeycloakConnectionInput {
                        url: self.keycloak_url.clone(),
                        realm: self.realm.clone(),
                        admin_user: self.admin_username.clone(),
                        admin_pass: self.admin_password.clone(),
                    },
                };
                self.common.call_graphql::<TestKeycloakConnection, _>(
                    ctx,
                    variables,
                    Msg::TestResponse,
                    "Error testing connection",
                );
                self.connection = Connection::Testing;
                self.connection_message.clear();
            }
            Msg::SaveSettings => {
                let hosts = parse_hosts(&self.hosts);
                self.saving_hosts = Some(hosts.clone());
                let variables = save_keycloak_config::Variables {
                    input: save_keycloak_config::SaveKeycloakConfigInput {
                        url: self.keycloak_url.clone(),
                        realm: self.realm.clone(),
                        admin_user: self.admin_username.clone(),
                        hosts,
                        expected_version: self.version,
                    },
                };
                self.common.call_graphql::<SaveKeycloakConfig, _>(
                    ctx,
                    variables,
                    Msg::SaveResponse,
                    "Error saving config",
                );
                self.save_note = Note::said("Saving...");
            }
            Msg::UpdateKeycloakUrl(s) => {
                self.keycloak_url = s;
                self.loaded_from_toml = true;
                self.connection_changed();
            }
            Msg::UpdateRealm(s) => {
                self.realm = s;
                self.loaded_from_toml = true;
                self.connection_changed();
            }
            Msg::UpdateAdminUsername(s) => {
                self.admin_username = s;
                self.loaded_from_toml = true;
                self.connection_changed();
            }
            Msg::UpdateAdminPassword(s) => {
                self.admin_password = s;
                self.connection_changed();
            }
            Msg::UpdateHosts(s) => {
                self.hosts = s;
                self.loaded_from_toml = true;
                self.field_changed();
            }
            Msg::UpdateNewRealmName(s) => {
                self.new_realm_name = s;
                self.field_changed();
            }
            Msg::UpdateLldapUrl(s) => {
                self.lldap_url = s;
                self.field_changed();
            }
            Msg::UpdateSyncUsername(s) => {
                self.sync_username = s;
                self.field_changed();
            }
            Msg::UpdateSyncPassword(s) => {
                self.sync_password = s;
                self.field_changed();
            }
            Msg::ToggleHsts => {
                self.enable_hsts = !self.enable_hsts;
                self.field_changed();
            }
            Msg::ToggleBruteForce => {
                self.enable_brute_force = !self.enable_brute_force;
                self.field_changed();
            }
            Msg::ToggleWebClient => {
                self.web_client = !self.web_client;
                self.field_changed();
            }
            Msg::ExportKeytab => {
                if !self.tested() || self.hosts_unsaved() {
                    return Ok(false);
                }
                let variables = export_keytab_for_keycloak::Variables {};
                self.common.call_graphql::<ExportKeytabForKeycloak, _>(
                    ctx,
                    variables,
                    Msg::ExportResponse,
                    "Error exporting keytab",
                );
                self.keytab_note = Note::said("Exporting keytab...");
            }
            Msg::AskPush => {
                if !self.push_enabled() {
                    return Ok(false);
                }
                self.modal.show();
            }
            Msg::CancelPush => self.modal.hide(),
            Msg::PushRealmToKeycloak { dry_run } => {
                if !dry_run {
                    self.modal.hide();
                }
                if !self.push_enabled() {
                    return Ok(true);
                }
                let variables = push_realm_to_keycloak::Variables {
                    input: push_realm_to_keycloak::PushRealmToKeycloakInput {
                        url: self.keycloak_url.clone(),
                        realm: self.new_realm_name.clone(),
                        admin_user: self.admin_username.clone(),
                        admin_pass: self.admin_password.clone(),
                        lldap_url: self.lldap_url.clone(),
                        sync_username: self.sync_username.clone(),
                        sync_password: self.sync_password.clone(),
                        enable_hsts: self.enable_hsts,
                        enable_brute_force: self.enable_brute_force,
                        web_client: Some(self.web_client),
                        dry_run: Some(dry_run),
                    },
                };
                self.common.call_graphql::<PushRealmToKeycloak, _>(
                    ctx,
                    variables,
                    move |response| Msg::PushResponse(response, dry_run),
                    "Error pushing realm",
                );
                self.push_note = Note::said(if dry_run {
                    "Checking the realm in Keycloak..."
                } else {
                    "Pushing realm to Keycloak..."
                });
            }
            Msg::ConfigResponse(Ok(data)) => {
                let cfg = data.keycloak_config;
                self.version = cfg.version;
                self.saved_hosts = cfg
                    .hosts
                    .iter()
                    .map(|host| host.to_ascii_lowercase())
                    .collect();
                if !self.loaded_from_toml {
                    self.keycloak_url = cfg.url;
                    self.realm = cfg.realm;
                    self.admin_username = cfg.admin_user;
                    self.hosts = cfg.hosts.join(" ");
                    self.loaded_from_toml = true;
                }
            }
            Msg::SuggestedResponse(Ok(data)) => {
                let s = data.keycloak_suggested_config;
                if self.new_realm_name.is_empty() {
                    self.new_realm_name = s.realm;
                }
                if self.lldap_url.is_empty() {
                    self.lldap_url = "ldap://lldap:3890".to_string();
                }
                if self.sync_username.is_empty() {
                    self.sync_username = "keycloak".to_string();
                }
            }
            // An answer to settings that have changed since says nothing of the ones shown.
            Msg::TestResponse(_) if self.connection != Connection::Testing => return Ok(false),
            Msg::TestResponse(Ok(data)) => {
                let answer = data.test_keycloak_connection;
                self.connection = match answer.ok {
                    true => Connection::Connected,
                    false => Connection::Failed,
                };
                self.connection_message = answer.message;
            }
            Msg::TestResponse(Err(e))
            | Msg::SuggestedResponse(Err(e))
            | Msg::ConfigResponse(Err(e)) => self.connection_failed(e),
            Msg::SaveResponse(Ok(data)) => {
                let answer = data.save_keycloak_config;
                if answer.ok {
                    self.version = answer.version;
                    if let Some(hosts) = self.saving_hosts.take() {
                        self.saved_hosts = hosts;
                    }
                } else {
                    self.saving_hosts = None;
                }
                self.save_note = Note::said(answer.message);
            }
            Msg::SaveResponse(Err(e)) => {
                self.saving_hosts = None;
                self.save_note = Note::failed(e);
            }
            Msg::PushResponse(Ok(data), dry_run) => {
                let answer = data.push_realm_to_keycloak;
                match (answer.ok, dry_run) {
                    (false, _) => self.push_note = Note::failed(answer.message),
                    (true, true) => {
                        self.push_note = Note::default();
                        self.dry_run_result = Some(answer.message);
                    }
                    (true, false) => {
                        self.push_note = Note::said(answer.message);
                        self.dry_run_result = None;
                    }
                }
            }
            Msg::PushResponse(Err(e), _) => self.push_note = Note::failed(e),
            Msg::ExportResponse(Ok(data)) => {
                let resp = data.export_keytab_for_keycloak;
                self.keytab_note = match resp.ok {
                    true => Note::said(format!("Keytab saved to {}", resp.path)),
                    false => Note::failed(resp.error_msg),
                };
            }
            Msg::ExportResponse(Err(e)) => self.keytab_note = Note::failed(e),
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for KeycloakSettings {
    type Message = Msg;
    type Properties = ();

    fn create(ctx: &Context<Self>) -> Self {
        ctx.link().send_message(Msg::LoadConfigs);
        Self {
            common: CommonComponentParts::<Self>::create(),
            modal: ModalHandle::new(),
            keycloak_url: "".to_string(),
            realm: "".to_string(),
            admin_username: "admin".to_string(),
            admin_password: "".to_string(),
            hosts: "".to_string(),
            saved_hosts: Vec::new(),
            saving_hosts: None,
            version: 0,
            loaded_from_toml: false,
            connection: Connection::NotTested,
            connection_message: String::new(),
            save_note: Note::default(),
            keytab_note: Note::default(),
            push_note: Note::default(),
            dry_run_result: None,

            new_realm_name: "".to_string(),
            lldap_url: "ldap://lldap:3890".to_string(),
            sync_username: "keycloak".to_string(),
            sync_password: "".to_string(),
            enable_hsts: false,
            enable_brute_force: false,
            web_client: false,
        }
    }

    fn rendered(&mut self, _: &Context<Self>, first_render: bool) {
        self.modal.init_on_first_render(first_render);
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        self.handle_msg(ctx, msg).unwrap_or(false)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let no_submit = Callback::from(|e: web_sys::FocusEvent| e.prevent_default());
        html! {
          <>
            <div class="row g-4 mb-4">
              <div class="col-lg-6">
                <form class="card h-100" onsubmit={no_submit.clone()}>
                  {self.view_connection(ctx)}
                </form>
              </div>
              <div class="col-lg-6">
                <form class="card h-100" onsubmit={no_submit}>
                  {self.view_new_realm(ctx)}
                </form>
              </div>
            </div>
            {self.view_confirm_push(ctx)}
          </>
        }
    }
}

/// One labelled field of a card: the label with its info icon, then the input.
struct Field<'a> {
    id: &'static str,
    label: &'static str,
    kind: &'static str,
    value: &'a str,
    placeholder: &'static str,
    tip: &'static str,
    required: bool,
    disabled: bool,
}

impl Field<'_> {
    fn view(&self, on_input: Callback<InputEvent>) -> Html {
        html! {
          <div class="d-flex align-items-center mb-3">
            <label class="form-label mb-0 me-3 text-nowrap fed-label" for={self.id}>
              {self.label}
              { if self.required { html! { <>{" "}<span class="text-danger">{"*"}</span></> } } else { html! {} } }
              <InfoTip text={self.tip} />
            </label>
            <input type={self.kind} class="form-control flex-grow-1" style="min-width: 0"
              id={self.id} value={self.value.to_owned()} oninput={on_input}
              placeholder={self.placeholder} disabled={self.disabled} />
          </div>
        }
    }
}

impl KeycloakSettings {
    fn view_connection(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let (badge, word) = self.connection.badge();
        let said = match (self.connection, self.connection_message.is_empty()) {
            (Connection::NotTested, _) => NOT_TESTED.to_owned(),
            (_, true) => word.to_owned(),
            (_, false) => self.connection_message.clone(),
        };
        let field = |id, label, kind, value, placeholder, tip| Field {
            id,
            label,
            kind,
            value,
            placeholder,
            tip,
            required: false,
            disabled: false,
        };
        html! {
          <>
            <div class="card-header d-flex justify-content-between align-items-center">
              <h5>{ "Keycloak connection" }</h5>
              <span class="d-flex align-items-center gap-1">
                <span class={classes!("badge", badge)}>{ word }</span>
                <InfoTip text={said} />
              </span>
            </div>
            <div class="card-body pb-0">
              { field("kc-url", "Keycloak URL", "url", &self.keycloak_url, "",
                  "Where this server reaches Keycloak's admin API.")
                  .view(link.callback(|e: InputEvent| Msg::UpdateKeycloakUrl(input_value(&e)))) }
              { field("kc-realm", "Realm", "text", &self.realm, "",
                  "The realm the admin user signs in to. Test Settings tests against it; usually master.")
                  .view(link.callback(|e: InputEvent| Msg::UpdateRealm(input_value(&e)))) }
              { field("kc-admin-user", "Admin Username", "text", &self.admin_username, "",
                  "A Keycloak user allowed to create realms.")
                  .view(link.callback(|e: InputEvent| Msg::UpdateAdminUsername(input_value(&e)))) }
              { field("kc-admin-pass", "Admin Password", "password", &self.admin_password,
                  "LLDAP_KEYCLOAK_OPTIONS__ADMIN_PASS",
                  "Not saved. Leave empty to use LLDAP_KEYCLOAK_OPTIONS__ADMIN_PASS from the server configuration.")
                  .view(link.callback(|e: InputEvent| Msg::UpdateAdminPassword(input_value(&e)))) }
              { field("kc-hosts", "Host Names", "text", &self.hosts, "sso.example.com kc2.example.com",
                  "The names browsers reach Keycloak at, separated by spaces or commas. Export keytab makes HTTP/<name> for each saved one.")
                  .view(link.callback(|e: InputEvent| Msg::UpdateHosts(input_value(&e)))) }
            </div>
            <div class="card-footer d-flex flex-wrap justify-content-end align-items-center gap-2">
              <span class={classes!("small", "me-auto", if self.save_note.error { "text-danger" } else { "text-muted" })}>
                { &self.save_note.text }
              </span>
              <button type="button" onclick={link.callback(|_| Msg::TestConnection)} class="btn btn-primary">{ "Test Settings" }</button>
              <button type="button" onclick={link.callback(|_| Msg::SaveSettings)} class="btn btn-success">{ "Save Changes" }</button>
            </div>
          </>
        }
    }

    fn view_new_realm(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let locked = !self.tested();
        let push_off = !self.push_enabled();
        let field = |id, label, kind, value, placeholder, tip, required| Field {
            id,
            label,
            kind,
            value,
            placeholder,
            tip,
            required,
            disabled: locked,
        };
        let option = |id: &'static str,
                      label: &'static str,
                      tip: &'static str,
                      on: bool,
                      toggle: Callback<Event>| {
            html! {
              <div class="form-check mb-0">
                <input type="checkbox" class="form-check-input" id={id} checked={on}
                  onchange={toggle} disabled={locked} />
                <label class="form-check-label" for={id}>{label}</label>
                <InfoTip text={tip} />
              </div>
            }
        };
        let dry_run = match &self.dry_run_result {
            None => html! {},
            Some(message) => {
                let (said, changes) = dry_run_lines(message);
                html! {
                  <div class="alert alert-info py-2 small mb-3">
                    <strong>{said}</strong>
                    { if changes.is_empty() { html! { <br /> } } else { html! {
                      <ul class="mb-1 ps-3">
                        { for changes.iter().map(|change| html! { <li>{change}</li> }) }
                      </ul>
                    }}}
                    {"Nothing has been changed."}
                  </div>
                }
            }
        };
        html! {
          <>
            <div class="card-header d-flex justify-content-between align-items-center">
              <h5>{ "New realm" }</h5>
              { if locked { html! {
                <span class="d-flex align-items-center gap-1">
                  <span class="badge bg-secondary"><i class="bi-lock-fill me-1" aria-hidden="true"></i>{ "Locked" }</span>
                  <InfoTip text="These settings are sent to Keycloak. They unlock once Test Settings succeeds." />
                </span>
              }} else { html! {} }}
            </div>
            <div class="position-relative d-flex flex-column flex-grow-1">
              <div class={classes!("d-flex", "flex-column", "flex-grow-1", locked.then_some("opacity-25"), locked.then_some("pe-none"))}>
                <div class="card-body pb-0 flex-grow-1">
                  { field("kc-new-realm", "Realm Name", "text", &self.new_realm_name, "",
                      "The realm a push creates in Keycloak.", false)
                      .view(link.callback(|e: InputEvent| Msg::UpdateNewRealmName(input_value(&e)))) }
                  { field("kc-lldap-url", "KLLDAP URL", "text", &self.lldap_url, "",
                      "How Keycloak reaches this server's LDAP port.", false)
                      .view(link.callback(|e: InputEvent| Msg::UpdateLldapUrl(input_value(&e)))) }
                  { field("kc-sync-user", "Sync Username", "text", &self.sync_username, "",
                      "The dedicated user Keycloak binds as; a member of lldap_strict_readonly.", false)
                      .view(link.callback(|e: InputEvent| Msg::UpdateSyncUsername(input_value(&e)))) }
                  { field("kc-sync-pass", "Sync Password", "password", &self.sync_password,
                      "REQUIRED - used for bind DN",
                      "Required for a check or a push. Used for the bind DN.", true)
                      .view(link.callback(|e: InputEvent| Msg::UpdateSyncPassword(input_value(&e)))) }
                  <div class="d-flex flex-wrap mb-3" style="gap: 0.25rem 1.5rem">
                    { option("kc-hsts", "Enable HSTS",
                        "Tells browsers to reach the realm over HTTPS only.",
                        self.enable_hsts, link.callback(|_| Msg::ToggleHsts)) }
                    { option("kc-brute", "Enable Brute Force Protection",
                        "Keycloak locks an account for a while after repeated failed sign-ins.",
                        self.enable_brute_force, link.callback(|_| Msg::ToggleBruteForce)) }
                    { option("kc-web-client", "Create a web client (lldap-web)",
                        "For your own applications.",
                        self.web_client, link.callback(|_| Msg::ToggleWebClient)) }
                  </div>
                  { if !locked && self.hosts_unsaved() { html! {
                    <div class="alert alert-warning py-2 small mb-2">
                      { "Host Names has unsaved edits. Save Changes before exporting the keytab or pushing the realm." }
                    </div>
                  }} else { html! {} }}
                  { self.keytab_note.view(if self.keytab_note.error { "small mb-2" } else { "small text-muted mb-2" }) }
                  { self.push_note.view("small mb-2") }
                  { dry_run }
                </div>
                <div class="card-footer d-flex flex-wrap align-items-center gap-2">
                  <span class="d-flex align-items-center gap-1">
                    <button type="button" onclick={link.callback(|_| Msg::ExportKeytab)} class="btn btn-primary" disabled={locked || self.hosts_unsaved()}>{ "Export keytab" }</button>
                    <InfoTip text="Writes HTTP/<host> for each saved host name into one keytab on this server. Mount its directory read-only into Keycloak." />
                  </span>
                  <span class="d-flex align-items-center gap-1">
                    <button type="button" onclick={link.callback(|_| Msg::PushRealmToKeycloak { dry_run: true })} class="btn btn-outline-secondary" disabled={push_off}>{ "Dry run" }</button>
                    <InfoTip text="Checks what a push would change. Nothing is changed in Keycloak." />
                  </span>
                  <span class="d-flex align-items-center gap-1 ms-auto ps-3 push-divider">
                    <InfoTip text={push_tip(&self.new_realm_name, self.tested(), !self.sync_password.is_empty(), self.hosts_unsaved())} />
                    <button type="button" onclick={link.callback(|_| Msg::AskPush)} class="btn btn-danger ms-1" disabled={push_off}>{ "Push To Keycloak" }</button>
                  </span>
                </div>
              </div>
              { if locked { html! {
                <div class="lock-overlay">
                  <div class="card shadow">
                    <div class="card-body text-center py-3">
                      <div class="mb-2"><i class="bi-lock-fill me-2" aria-hidden="true"></i>{ "Locked until the connection is tested" }</div>
                      <button type="button" class="btn btn-primary btn-sm"
                        disabled={self.connection == Connection::Testing}
                        onclick={link.callback(|_| Msg::TestConnection)}>{ "Test Settings" }</button>
                    </div>
                  </div>
                </div>
              }} else { html! {} }}
            </div>
          </>
        }
    }

    fn view_confirm_push(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let realm = &self.new_realm_name;
        let checked = match &self.dry_run_result {
            Some(message) => {
                let (said, changes) = dry_run_lines(message);
                html! {
                  <div class="small">
                    {said}
                    <ul class="mb-0">
                      { for changes.iter().map(|change| html! { <li>{change}</li> }) }
                    </ul>
                  </div>
                }
            }
            None => html! {
              <div class="alert alert-warning py-2 small mb-0">
                { "You have not checked what this push would change. Cancel and run the check to see the list first." }
              </div>
            },
        };
        html! {
          <ModalDialog
            id="pushRealmModal"
            node_ref={self.modal.node_ref()}
            title={format!("Push realm {realm} to Keycloak?")}
            on_close={link.callback(|_| Msg::CancelPush)}
            confirm_label="Push To Keycloak"
            on_confirm={link.callback(|_| Msg::PushRealmToKeycloak { dry_run: false })}>
            <p>{ format!(
                "This creates the realm {realm} in Keycloak at {} and sets it up against KLLDAP (LDAP and Kerberos SPNEGO).",
                self.keycloak_url
            ) }</p>
            { checked }
          </ModalDialog>
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a_check_that_lists_changes_reads_as_a_list() {
        assert_eq!(
            [
                dry_run_lines(
                    "Realm 'home' exists; a push would change: sslRequired: none -> external; mapper uid: missing, a push creates it"
                ),
                dry_run_lines("Realm 'home' does not exist yet: a push creates it"),
                dry_run_lines("✅ Realm 'home' already matches what KLLDAP sets"),
            ],
            [
                (
                    "Realm 'home' exists; a push would change:".to_owned(),
                    vec![
                        "sslRequired: none -> external".to_owned(),
                        "mapper uid: missing, a push creates it".to_owned(),
                    ],
                ),
                (
                    "Realm 'home' does not exist yet: a push creates it".to_owned(),
                    vec![]
                ),
                (
                    "✅ Realm 'home' already matches what KLLDAP sets".to_owned(),
                    vec![]
                ),
            ]
        );
    }

    #[test]
    fn test_the_push_says_why_it_waits() {
        assert_eq!(
            [
                push_tip("home", false, false, false),
                push_tip("home", true, true, true),
                push_tip("home", true, false, false),
                push_tip("home", true, true, false),
            ],
            [
                "Creates the realm home in Keycloak and sets it up against KLLDAP. Test the connection first.",
                "Creates the realm home in Keycloak and sets it up against KLLDAP. Save Host Names first.",
                "Creates the realm home in Keycloak and sets it up against KLLDAP. Needs the sync password.",
                "Creates the realm home in Keycloak and sets it up against KLLDAP.",
            ]
        );
        assert_eq!(
            [
                Connection::NotTested,
                Connection::Testing,
                Connection::Connected,
                Connection::Failed
            ]
            .map(Connection::badge),
            [
                ("bg-secondary", "Not tested"),
                ("bg-info", "Testing..."),
                ("bg-success", "Connected"),
                ("bg-danger", "Failed")
            ]
        );
    }
}
