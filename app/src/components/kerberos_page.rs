use crate::components::{
    form::static_value::StaticValue,
    router::{AppRoute, Link},
};
use crate::infra::functional::{LoadableResult, use_graphql_call};
use graphql_client::GraphQLQuery;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_kerberos_heading.graphql",
    response_derives = "Debug,Clone,PartialEq",
    variables_derives = "Clone,PartialEq",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct GetKerberosHeading;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/kerberos_overview.graphql",
    response_derives = "Debug,Clone,PartialEq",
    variables_derives = "Clone,PartialEq",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct KerberosOverviewQuery;

pub const NOT_READY: &str = "The realm is not ready: devices are added, changed and removed only \
    on the server that holds the realm, while it is ready.";
pub const DISABLED: &str = "Kerberos is disabled in this server's configuration \
    (kerberos_options.enabled is false). Set it to true and restart the server to run the realm.";
pub const NOT_HTTPS: &str = "This page is not served over HTTPS. A keytab is a secret and would \
    cross the network in the clear.";

/// The not-ready sentence, then what the server gives admins as the cause.
pub fn not_ready(cause: Option<&str>) -> Html {
    html! {
      <div class="alert alert-warning">
        {NOT_READY}
        { match cause {
            Some(cause) => html! { <><br />{cause}</> },
            None => html! {},
        }}
      </div>
    }
}

/// HTTPS or loopback: the browser's own test of a secure context.
pub fn secure_transport() -> bool {
    web_sys::window().is_some_and(|window| window.is_secure_context())
}

pub fn not_https_warning() -> Html {
    match secure_transport() {
        true => html! {},
        false => html! { <div class="alert alert-warning">{"⚠ "}{NOT_HTTPS}</div> },
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KerberosTab {
    Overview,
    Devices,
    AdminRights,
}

#[derive(Properties, PartialEq)]
pub struct HeadingProps {
    pub tab: KerberosTab,
}

/// The title with the realm and its state, then the tabs: the top of every Kerberos page.
#[function_component(KerberosHeading)]
pub fn kerberos_heading(props: &HeadingProps) -> Html {
    let info = use_graphql_call::<GetKerberosHeading>(Some(get_kerberos_heading::Variables {}));
    let realm = match &*info {
        LoadableResult::Loaded(Ok(data)) => {
            let state = &data.kerberos_info.state;
            let class = match state.as_str() {
                "ready" => "text-success",
                "disabled" => "text-muted",
                _ => "text-warning",
            };
            html! {
              <span class="text-muted">
                {format!("Realm {}  ", data.kerberos_info.realm)}
                <span class={class}>{"● "}{state}</span>
              </span>
            }
        }
        _ => html! {},
    };
    let tab = |tab: KerberosTab, route: AppRoute, label: &'static str| {
        html! {
          <li class="nav-item">
            <Link classes={classes!("nav-link", (props.tab == tab).then_some("active"))} to={route}>
              {label}
            </Link>
          </li>
        }
    };
    html! {
      <>
        <div class="d-flex justify-content-between align-items-baseline mb-2">
          <h3>{"Kerberos"}</h3>
          {realm}
        </div>
        <ul class="nav nav-tabs mb-3">
          {tab(KerberosTab::Overview, AppRoute::Kerberos, "Overview")}
          {tab(KerberosTab::Devices, AppRoute::KerberosDevices, "Devices")}
          {tab(KerberosTab::AdminRights, AppRoute::KerberosAdminRights, "Admin rights")}
        </ul>
      </>
    }
}

pub fn hours(seconds: f64) -> String {
    let hours = seconds / 3600.0;
    match hours >= 48.0 && hours % 24.0 == 0.0 {
        true => format!("{} d", hours / 24.0),
        false => format!("{hours} h"),
    }
}

fn recent_kinds() -> kerberos_overview_query::LogFilter {
    use kerberos_overview_query::LogKind;
    kerberos_overview_query::LogFilter {
        actor: None,
        target: None,
        kinds: Some(vec![
            LogKind::COMPUTER_CREATE,
            LogKind::COMPUTER_UPDATE,
            LogKind::COMPUTER_DELETE,
            LogKind::KEYTAB_ROTATE,
            LogKind::KEYTAB_EXPORT,
        ]),
        success: None,
        protocol: None,
        peer: None,
        since: None,
        until: None,
        member_of: None,
        member_of_id: None,
    }
}

#[function_component(KerberosOverview)]
pub fn kerberos_overview() -> Html {
    let overview =
        use_graphql_call::<KerberosOverviewQuery>(Some(kerberos_overview_query::Variables {
            recent: recent_kinds(),
        }));
    let body = match &*overview {
        LoadableResult::Loading => html! { {"Loading..."} },
        LoadableResult::Loaded(Err(e)) => {
            html! { <div class="alert alert-danger">{"Error: "}{e.to_string()}</div> }
        }
        LoadableResult::Loaded(Ok(data)) => view_overview(data),
    };
    html! {
      <div>
        <KerberosHeading tab={KerberosTab::Overview} />
        {body}
      </div>
    }
}

fn view_overview(data: &kerberos_overview_query::ResponseData) -> Html {
    let o = &data.kerberos_overview;
    if !o.enabled {
        return html! { <p>{DISABLED}</p> };
    }
    let state = match (o.state.as_str(), o.holds_realm) {
        ("ready", true) => "ready (this server holds the realm)".to_owned(),
        (state, _) => state.to_owned(),
    };
    let rights = match (
        o.admin_rights_version,
        &o.admin_rights_saved_by,
        &o.admin_rights_saved_at,
    ) {
        (version, Some(by), Some(at)) if version > 0 => format!(
            "the built-in admin line and version {version}, saved {} by {by}",
            at.naive_local().format("%Y-%m-%d %H:%M")
        ),
        _ if o.admin_rights_file => {
            "the built-in admin line and the configured file (kerberos_options.kadmin_acl)"
                .to_owned()
        }
        _ => "the built-in admin line only".to_owned(),
    };
    html! {
      <>
        { match &o.cause {
            Some(cause) => html! { <div class="alert alert-warning">{cause}</div> },
            None => html! {},
        }}
        { if o.holds_realm { html! {} } else { html! {
            <p class="text-muted">{"Another server holds the realm, or none does now: changes to devices are made on the server that holds it."}</p>
        }}}
        <StaticValue label="Realm" id="kerberos-realm">{&o.realm}</StaticValue>
        <StaticValue label="State" id="kerberos-state">{state}</StaticValue>
        <StaticValue label="KDC listens" id="kerberos-kdc">{o.kdc_listen.join(", ")}</StaticValue>
        <StaticValue label="kadmin listens" id="kerberos-kadmin">{o.kadmin_listen.join(", ")}</StaticValue>
        <StaticValue label="Key types" id="kerberos-enctypes">{o.enctypes.join(" ")}</StaticValue>
        <StaticValue label="Tickets" id="kerberos-tickets">
          {format!("{}, renewable {}", hours(o.ticket_lifetime_seconds), hours(o.renew_lifetime_seconds))}
        </StaticValue>
        <StaticValue label="Principals" id="kerberos-principals">
          {format!(
              "{} users · {} devices · {} admin names · {} realm · {} other",
              o.users, o.devices, o.admin_names, o.realm_principals, o.others
          )}
          {" "}
          <Link classes="btn btn-sm btn-outline-secondary ms-2" to={AppRoute::KerberosDevices}>{"Open Devices"}</Link>
        </StaticValue>
        <StaticValue label="Admin rights" id="kerberos-rights">{rights}</StaticValue>
        <StaticValue label="Last changes" id="kerberos-recent">
          { if data.logs.is_empty() { html! { {"None yet."} } } else { html! {
            <ul class="list-unstyled mb-0">
              { for data.logs.iter().enumerate().map(|(at, row)| html! {
                <li key={at}>
                  {format!(
                      "{} · {} · {} · {}{}",
                      row.timestamp.naive_local().format("%Y-%m-%d %H:%M"),
                      format!("{:?}", row.kind).to_lowercase(),
                      row.target.as_deref().unwrap_or("-"),
                      row.actor.as_deref().unwrap_or("-"),
                      if row.success { "" } else { " (refused)" },
                  )}
                </li>
              })}
            </ul>
          }}}
        </StaticValue>
      </>
    }
}
