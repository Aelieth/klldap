//! The edit of the saved Kerberos settings, on Overview's Realm and Tickets cards.

use crate::{
    components::kerberos_page::kerberos_overview_query::KerberosSettingsFields,
    infra::{
        common_component::{CommonComponent, CommonComponentParts},
        form_utils::{input_checked, input_value, select_value},
    },
};
use anyhow::Result;
use graphql_client::GraphQLQuery;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/save_kerberos_settings.graphql",
    response_derives = "Debug,Clone,PartialEq",
    variables_derives = "Clone,PartialEq",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct SaveKerberosSettings;

use save_kerberos_settings::{KerberosSettingsInput, SettingLineFields};

/// Phil's words for the restart a save needs (D 13:06), character for character.
pub const RESTART: &str = "Restart required: Saved settings replace the config file and environment's at the realm's next startup.";
/// Added on a server that runs the realm while another server holds it (D 13:04, point 1).
pub const NOT_HOLDER: &str = "This server does not hold the realm: saved settings apply when the \
    server that holds it next starts.";
/// The key of the line a save answers when another admin saved first.
const MOVED: &str = "expectedVersion";
const MOVED_WORDS: &str = "Another admin saved the settings meanwhile, so this save was refused. \
    Your values stay here.";
/// The keys of the values the Tickets card edits; the Realm card edits the others.
const TICKET_KEYS: [&str; 4] = [
    "ticketLifetimeSeconds",
    "renewLifetimeSeconds",
    "forwardable",
    "keyTypes",
];

/// A lifetime's units, largest first. Seconds is offered only for a value no other divides.
const UNITS: [(&str, i64); 4] = [
    ("days", 86_400),
    ("hours", 3_600),
    ("minutes", 60),
    ("seconds", 1),
];

/// A lifetime in the largest unit that divides it evenly.
pub fn in_unit(seconds: i64) -> (i64, &'static str) {
    let (unit, size) = UNITS
        .into_iter()
        .find(|(_, size)| seconds % size == 0)
        .unwrap_or(UNITS[3]);
    (seconds / size, unit)
}

/// A count of `unit`, in seconds. Text that is not a whole number reads as 0, which the save
/// refuses by its field.
pub fn in_seconds(count: &str, unit: &str) -> i64 {
    let size = UNITS
        .into_iter()
        .find(|(name, _)| *name == unit)
        .map_or(1, |(_, size)| size);
    count
        .trim()
        .parse::<i64>()
        .map_or(0, |count| count.saturating_mul(size))
}

/// What Overview says of the saved settings: why the newest was refused at the start, else that
/// a restart still owes them. `held_elsewhere`: the realm runs here, but another server holds it.
pub fn settings_notice(
    version: i64,
    laid: Option<i64>,
    problem: Option<&str>,
    held_elsewhere: bool,
) -> Option<String> {
    match problem {
        Some(problem) => Some(problem.to_owned()),
        None if version > 0 && laid != Some(version) => {
            let said = if held_elsewhere { NOT_HOLDER } else { RESTART };
            Some(said.to_owned())
        }
        None => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Realm,
    Tickets,
}

/// How an edit ends: closed after a save or a cancel, or asking Overview to reload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    Saved,
    Cancelled,
    Reload,
}

#[derive(Properties, PartialEq)]
pub struct Props {
    pub part: Part,
    /// The saved values, else the ones in effect.
    pub values: KerberosSettingsFields,
    pub version: i64,
    pub key_type_choices: Vec<String>,
    /// The realm runs here, but another server holds it.
    pub held_elsewhere: bool,
    pub on_done: Callback<Done>,
}

/// The fields typed into, each with the key the save names it by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Lifetime,
    Renew,
    KdcHost,
    KdcPort,
    KadminHost,
    KadminPort,
    KpasswdHost,
    KpasswdPort,
}

impl Field {
    const fn key(self) -> &'static str {
        match self {
            Self::Lifetime => "ticketLifetimeSeconds",
            Self::Renew => "renewLifetimeSeconds",
            Self::KdcHost => "kdcHost",
            Self::KdcPort => "kdcPort",
            Self::KadminHost => "kadminHost",
            Self::KadminPort => "kadminPort",
            Self::KpasswdHost => "kpasswdHost",
            Self::KpasswdPort => "kpasswdPort",
        }
    }
}

/// The form as typed, read only when it is sent.
#[derive(Clone, Debug, Default, PartialEq)]
struct Form {
    lifetime: (String, &'static str),
    renew: (String, &'static str),
    forwardable: bool,
    key_types: Vec<String>,
    kdc: (String, String),
    kadmin: (String, String),
    kpasswd_enabled: bool,
    kpasswd: (String, String),
}

impl Form {
    fn of(values: &KerberosSettingsFields) -> Self {
        let lifetime = |seconds: i64| {
            let (count, unit) = in_unit(seconds);
            (count.to_string(), unit)
        };
        let address = |host: &str, port: i64| (host.to_owned(), port.to_string());
        Self {
            lifetime: lifetime(values.ticket_lifetime_seconds),
            renew: lifetime(values.renew_lifetime_seconds),
            forwardable: values.forwardable,
            key_types: values.key_types.clone(),
            kdc: address(&values.kdc_host, values.kdc_port),
            kadmin: address(&values.kadmin_host, values.kadmin_port),
            kpasswd_enabled: values.kpasswd_enabled,
            kpasswd: address(&values.kpasswd_host, values.kpasswd_port),
        }
    }

    fn text(&mut self, field: Field) -> &mut String {
        match field {
            Field::Lifetime => &mut self.lifetime.0,
            Field::Renew => &mut self.renew.0,
            Field::KdcHost => &mut self.kdc.0,
            Field::KdcPort => &mut self.kdc.1,
            Field::KadminHost => &mut self.kadmin.0,
            Field::KadminPort => &mut self.kadmin.1,
            Field::KpasswdHost => &mut self.kpasswd.0,
            Field::KpasswdPort => &mut self.kpasswd.1,
        }
    }

    /// What the save is sent. A port outside 1..=65535 reads as 0, which the save refuses by its
    /// field; a lifetime above GraphQL `Int` is refused here by its field before sending.
    fn input(&self) -> Result<KerberosSettingsInput, Vec<SettingLineFields>> {
        let ticket_lifetime_seconds = in_seconds(&self.lifetime.0, self.lifetime.1);
        let renew_lifetime_seconds = in_seconds(&self.renew.0, self.renew.1);
        let most = i64::from(i32::MAX);
        let line = |field: Field, message| SettingLineFields {
            key: field.key().to_owned(),
            message,
        };
        let mut errors = Vec::new();
        if ticket_lifetime_seconds > most {
            errors.push(line(Field::Lifetime, format!("set at most {most} seconds")));
        }
        if renew_lifetime_seconds > most {
            errors.push(line(Field::Renew, format!("set from 1 to {most} seconds")));
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let port = |text: &str| text.trim().parse::<u16>().map_or(0, i64::from);
        Ok(KerberosSettingsInput {
            ticket_lifetime_seconds,
            renew_lifetime_seconds,
            forwardable: self.forwardable,
            key_types: self.key_types.clone(),
            kdc_host: self.kdc.0.clone(),
            kdc_port: port(&self.kdc.1),
            kadmin_host: self.kadmin.0.clone(),
            kadmin_port: port(&self.kadmin.1),
            kpasswd_enabled: self.kpasswd_enabled,
            kpasswd_host: self.kpasswd.0.clone(),
            kpasswd_port: port(&self.kpasswd.1),
        })
    }
}

pub enum Msg {
    Text(Field, String),
    Unit(Field, String),
    Forwardable(bool),
    KeyType(String, bool),
    Kpasswd(bool),
    Save,
    Tick(usize, bool),
    Confirm,
    /// The answer to a check alone (`true`) or to a save.
    Answered(Result<save_kerberos_settings::ResponseData>, bool),
    Cancel,
    Reload,
}

pub struct KerberosSettingsEdit {
    common: CommonComponentParts<Self>,
    form: Form,
    /// The version the form was opened on, or reloaded to.
    version: i64,
    errors: Vec<SettingLineFields>,
    /// What the last check asks to confirm; any change to the form clears it.
    warnings: Vec<SettingLineFields>,
    ticked: Vec<usize>,
}

impl KerberosSettingsEdit {
    /// Both lifetimes above zero and a key type ticked, as drawn, and no call on its way.
    fn ready(&self) -> bool {
        let above_zero = |text: &str| text.trim().parse::<i64>().is_ok_and(|n| n > 0);
        !self.common.is_task_running()
            && above_zero(&self.form.lifetime.0)
            && above_zero(&self.form.renew.0)
            && !self.form.key_types.is_empty()
    }

    /// The form changed: what was asked to confirm of the old values no longer stands.
    fn edited(&mut self) {
        self.warnings.clear();
        self.ticked.clear();
    }

    fn send(&mut self, ctx: &Context<Self>, check_only: bool) {
        let input = match self.form.input() {
            Ok(input) => input,
            Err(errors) => {
                self.errors = errors;
                self.common.error = None;
                return;
            }
        };
        let variables = save_kerberos_settings::Variables {
            input,
            expected_version: self.version,
            check_only,
        };
        self.common.call_graphql::<SaveKerberosSettings, _>(
            ctx,
            variables,
            move |response| Msg::Answered(response, check_only),
            "Error trying to save the Kerberos settings",
        );
    }

    /// What the save said of `key`, under its field.
    fn said(&self, key: &str) -> Html {
        let lines = self.errors.iter().filter(|line| line.key == key);
        html! { for lines.map(|line| html! { <div class="text-danger">{&line.message}</div> }) }
    }

    fn lifetime_row(&self, ctx: &Context<Self>, label: &'static str, field: Field) -> Html {
        let (count, unit) = match field {
            Field::Renew => &self.form.renew,
            _ => &self.form.lifetime,
        };
        let unit = *unit;
        let offered = UNITS
            .into_iter()
            .rev()
            .filter(|(name, _)| *name != "seconds" || unit == "seconds");
        let link = ctx.link();
        let control = html! {
          <span class="d-flex gap-1">
            <input type="number" min="1" class="form-control form-control-sm" style="width: 70px"
              aria-label={label} value={count.clone()}
              oninput={link.callback(move |e: InputEvent| Msg::Text(field, input_value(&e)))} />
            <select class="form-select form-select-sm" style="width: 105px"
              aria-label={format!("{label}: unit")}
              onchange={link.callback(move |e: Event| Msg::Unit(field, select_value(&e)))}>
              { for offered.map(|(name, _)| html! {
                  <option value={name} selected={name == unit}>{name}</option>
              })}
            </select>
          </span>
        };
        row(label, control, self.said(field.key()))
    }

    fn address_row(
        &self,
        ctx: &Context<Self>,
        label: &'static str,
        (host, port): (Field, Field),
    ) -> Html {
        let (host_text, port_text) = match host {
            Field::KdcHost => &self.form.kdc,
            Field::KadminHost => &self.form.kadmin,
            _ => &self.form.kpasswd,
        };
        let link = ctx.link();
        let control = html! {
          <span class="d-flex gap-1">
            <input type="text" class="form-control form-control-sm" style="width: 130px"
              aria-label={format!("{label}: host")} value={host_text.clone()}
              oninput={link.callback(move |e: InputEvent| Msg::Text(host, input_value(&e)))} />
            <input type="number" min="1" max="65535" class="form-control form-control-sm"
              style="width: 80px" aria-label={format!("{label}: port")} value={port_text.clone()}
              oninput={link.callback(move |e: InputEvent| Msg::Text(port, input_value(&e)))} />
          </span>
        };
        let said = html! { <>{self.said(host.key())}{self.said(port.key())}</> };
        row(label, control, said)
    }

    fn view_tickets(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let choices = &ctx.props().key_type_choices;
        let forwardable = html! {
          <input class="form-check-input" type="checkbox" aria-label="Forwardable"
            checked={self.form.forwardable}
            onchange={link.callback(|e: Event| Msg::Forwardable(input_checked(&e)))} />
        };
        let key_types = html! {
          <span class="text-end">
            { for choices.iter().map(|choice| {
                let name = choice.clone();
                html! {
                  <label class="d-block">
                    <code>{choice}</code>
                    <input class="form-check-input ms-2" type="checkbox"
                      checked={self.form.key_types.contains(choice)}
                      onchange={link.callback(move |e: Event| {
                          Msg::KeyType(name.clone(), input_checked(&e))
                      })} />
                  </label>
                }
            })}
          </span>
        };
        html! {
          <>
            {self.lifetime_row(ctx, "Lifetime", Field::Lifetime)}
            {self.lifetime_row(ctx, "Renewable", Field::Renew)}
            {row("Forwardable", forwardable, self.said("forwardable"))}
            {row("Key types", key_types, self.said("keyTypes"))}
          </>
        }
    }

    fn view_realm(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let kpasswd_on = html! {
          <input class="form-check-input" type="checkbox" aria-label="kpasswd on"
            checked={self.form.kpasswd_enabled}
            onchange={link.callback(|e: Event| Msg::Kpasswd(input_checked(&e)))} />
        };
        let kpasswd = match self.form.kpasswd_enabled {
            true => self.address_row(
                ctx,
                "kpasswd listens",
                (Field::KpasswdHost, Field::KpasswdPort),
            ),
            false => html! {},
        };
        html! {
          <>
            {self.address_row(ctx, "KDC listens", (Field::KdcHost, Field::KdcPort))}
            {self.address_row(ctx, "kadmin listens", (Field::KadminHost, Field::KadminPort))}
            {row("kpasswd", kpasswd_on, self.said("kpasswdEnabled"))}
            {kpasswd}
          </>
        }
    }
}

/// A row of a card: the label, the control, and what the save said of it.
fn row(label: &'static str, control: Html, said: Html) -> Html {
    html! {
      <div class="small py-1 border-top">
        <div class="d-flex justify-content-between align-items-center gap-2">
          <span class="text-muted">{label}</span>
          {control}
        </div>
        {said}
      </div>
    }
}

impl CommonComponent<KerberosSettingsEdit> for KerberosSettingsEdit {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::Text(field, text) => {
                *self.form.text(field) = text;
                self.edited();
            }
            Msg::Unit(field, unit) => {
                let unit = UNITS
                    .into_iter()
                    .find(|(name, _)| *name == unit)
                    .map_or("seconds", |(name, _)| name);
                match field {
                    Field::Renew => self.form.renew.1 = unit,
                    _ => self.form.lifetime.1 = unit,
                }
                self.edited();
            }
            Msg::Forwardable(on) => {
                self.form.forwardable = on;
                self.edited();
            }
            Msg::KeyType(name, on) => {
                let had = std::mem::take(&mut self.form.key_types);
                let kept = |choice: &&String| match **choice == name {
                    true => on,
                    false => had.contains(*choice),
                };
                let choices = ctx.props().key_type_choices.iter();
                self.form.key_types = choices.filter(kept).cloned().collect();
                self.edited();
            }
            Msg::Kpasswd(on) => {
                self.form.kpasswd_enabled = on;
                self.edited();
            }
            Msg::Save => {
                if !self.ready() {
                    return Ok(false);
                }
                self.edited();
                self.send(ctx, true);
            }
            Msg::Tick(at, on) => {
                self.ticked.retain(|t| *t != at);
                if on {
                    self.ticked.push(at);
                }
            }
            Msg::Confirm => {
                if self.ticked.len() < self.warnings.len() || !self.ready() {
                    return Ok(false);
                }
                self.send(ctx, false);
            }
            Msg::Answered(response, check_only) => {
                let answer = response?.save_kerberos_settings;
                if answer.saved {
                    ctx.props().on_done.emit(Done::Saved);
                    return Ok(false);
                }
                self.errors = answer.errors;
                if check_only && self.errors.is_empty() {
                    match answer.warnings.is_empty() {
                        true => self.send(ctx, false),
                        false => self.warnings = answer.warnings,
                    }
                }
            }
            Msg::Cancel => ctx.props().on_done.emit(Done::Cancelled),
            Msg::Reload => ctx.props().on_done.emit(Done::Reload),
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for KerberosSettingsEdit {
    type Message = Msg;
    type Properties = Props;

    fn create(ctx: &Context<Self>) -> Self {
        Self {
            common: CommonComponentParts::<Self>::create(),
            form: Form::of(&ctx.props().values),
            version: ctx.props().version,
            errors: Vec::new(),
            warnings: Vec::new(),
            ticked: Vec::new(),
        }
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    /// A reload after another admin's save brings their settings and version, in place of what
    /// was typed, so nothing is saved over a change the admin has not seen.
    fn changed(&mut self, ctx: &Context<Self>) -> bool {
        let props = ctx.props();
        if props.version != self.version {
            self.version = props.version;
            self.form = Form::of(&props.values);
            self.errors.clear();
            self.warnings.clear();
            self.ticked.clear();
        }
        true
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let props = ctx.props();
        let fields = match props.part {
            Part::Tickets => self.view_tickets(ctx),
            Part::Realm => self.view_realm(ctx),
        };
        let on_this_card = |key: &str| TICKET_KEYS.contains(&key) == (props.part == Part::Tickets);
        let elsewhere = self
            .errors
            .iter()
            .filter(|line| line.key != MOVED && !on_this_card(line.key.as_str()));
        let moved = self.errors.iter().any(|line| line.key == MOVED);
        let confirmed = self.ticked.len() == self.warnings.len();
        let warnings = self.warnings.iter().enumerate().map(|(at, line)| {
            let id = format!("settings-tick-{at}");
            html! {
              <div class="form-check small mt-2">
                <input class="form-check-input" type="checkbox" id={id.clone()}
                  checked={self.ticked.contains(&at)}
                  onchange={link.callback(move |e: Event| Msg::Tick(at, input_checked(&e)))} />
                <label class="form-check-label" for={id}>{&line.message}</label>
              </div>
            }
        });
        let save = match self.warnings.is_empty() {
            true => html! {
              <button type="button" class="btn btn-sm btn-primary" disabled={!self.ready()}
                onclick={link.callback(|_| Msg::Save)}>{"Save"}</button>
            },
            false => html! {
              <button type="button" class="btn btn-sm btn-primary"
                disabled={!confirmed || !self.ready()}
                onclick={link.callback(|_| Msg::Confirm)}>{"Confirm and save"}</button>
            },
        };
        html! {
          <div id="kerberos-settings-edit">
            {fields}
            { for elsewhere.map(|line| html! {
                <div class="text-danger small mt-2">{format!("{}: {}", line.key, line.message)}</div>
            })}
            { for warnings }
            { if moved { html! {
                <div class="alert alert-warning small mt-2 mb-0">
                  {MOVED_WORDS}
                  <button type="button" class="btn btn-sm btn-outline-secondary ms-2"
                    onclick={link.callback(|_| Msg::Reload)}>{"Reload the saved settings"}</button>
                </div>
            }} else { html! {} } }
            { match &self.common.error {
                Some(e) => html! { <div class="alert alert-danger small mt-2 mb-0">{e.to_string()}</div> },
                None => html! {},
            }}
            <p class="text-muted small mt-2 mb-2">
              {RESTART}
              { if props.held_elsewhere { html! { <><br />{NOT_HOLDER}</> } } else { html! {} } }
            </p>
            <div class="d-flex justify-content-end gap-2">
              <button type="button" class="btn btn-sm btn-secondary"
                onclick={link.callback(|_| Msg::Cancel)}>{"Cancel"}</button>
              {save}
            </div>
          </div>
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a_lifetime_shows_in_its_largest_whole_unit_and_reads_back() {
        let rows = [
            (604_800, (7, "days")),
            (36_000, (10, "hours")),
            (5_400, (90, "minutes")),
            (90_061, (90_061, "seconds")),
        ];
        for (seconds, shown) in rows {
            assert_eq!(in_unit(seconds), shown);
            assert_eq!(in_seconds(&shown.0.to_string(), shown.1), seconds);
        }
        assert_eq!(in_seconds(" 2 ", "hours"), 7_200);
        assert_eq!(in_seconds("two", "hours"), 0);
        let mut form = Form {
            lifetime: ("30000".into(), "days"),
            kdc: (String::new(), "3000000000".into()),
            ..Default::default()
        };
        assert_eq!(form.input().err().unwrap()[0].key, "ticketLifetimeSeconds");
        form.lifetime.0 = "1".into();
        assert_eq!(form.input().unwrap().kdc_port, 0);
    }

    #[test]
    fn test_what_overview_says_of_the_saved_settings() {
        let refused = "version 3 was not used";
        let rows = [
            // Never saved; then the realm opened on the newest save.
            ((0, None, None, false), None),
            ((4, Some(4), None, false), None),
            // Saved since the start, here or on a closed realm; the first save too.
            ((4, Some(3), None, false), Some(RESTART)),
            ((4, None, None, false), Some(RESTART)),
            // The realm runs here, and another server holds it.
            ((4, Some(3), None, true), Some(NOT_HOLDER)),
            // The newest save was refused at the start.
            ((3, None, Some(refused), false), Some(refused)),
        ];
        for ((version, laid, problem, elsewhere), said) in rows {
            let notice = settings_notice(version, laid, problem, elsewhere);
            assert_eq!(notice.as_deref(), said, "{version} {laid:?} {elsewhere}");
        }
    }
}
