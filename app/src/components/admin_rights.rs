use crate::components::kerberos_page::{DISABLED, KerberosHeading, KerberosTab};
use crate::infra::{
    common_component::{CommonComponent, CommonComponentParts},
    form_utils::{input_checked, input_value, select_value},
    modal::ModalHandle,
};
use anyhow::Result;
use graphql_client::GraphQLQuery;
use web_sys::HtmlTextAreaElement;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/get_kerberos_admin_rights.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct GetKerberosAdminRights;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/check_kerberos_admin_rights.graphql",
    response_derives = "Debug,Clone",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct CheckKerberosAdminRights;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/who_may_do_what.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct WhoMayDoWhat;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/save_kerberos_admin_rights.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct SaveKerberosAdminRights;

type Checked = check_kerberos_admin_rights::CheckKerberosAdminRightsCheckKerberosAdminRights;
use check_kerberos_admin_rights::RightsOperation as Right;
type Rights = get_kerberos_admin_rights::GetKerberosAdminRightsKerberosAdminRights;
use who_may_do_what::RightsOperation;

/// Each right's letter and its meaning in MIT's words; `x` and `*` grant all of them but `e`.
pub const RIGHTS: [(char, &str); 9] = [
    ('a', "add principals"),
    ('d', "delete principals"),
    ('m', "modify principals"),
    ('c', "change passwords"),
    ('i', "look up principals"),
    ('l', "list principals"),
    ('p', "propagate the database"),
    ('s', "set keys"),
    ('e', "take keys out"),
];

const TRY_WORDS: [&str; 9] = [
    "change the password of",
    "look up",
    "list",
    "add",
    "delete",
    "modify",
    "set the keys of",
    "take the keys of",
    "propagate the database",
];

fn try_op(at: usize) -> RightsOperation {
    match at {
        0 => RightsOperation::CHANGE_PASSWORD,
        1 => RightsOperation::INQUIRE,
        2 => RightsOperation::LIST,
        3 => RightsOperation::CREATE,
        4 => RightsOperation::DELETE,
        5 => RightsOperation::MODIFY,
        6 => RightsOperation::SET_KEY,
        7 => RightsOperation::EXTRACT,
        _ => RightsOperation::PROPAGATE,
    }
}

/// The server's refusal when another admin saved first (`VERSION_MOVED`).
const MOVED: &str = "another admin saved the rights meanwhile";

const DIRECTORY_NOTE: &str = "The directory's own rules still apply: on a directory user's \
    principal, a kadmin client may change the password and unlock, nothing else.";
const TRY_NOTES: [&str; 5] = [
    "A principal may always change its own password and look itself up, whatever the ACL says.",
    "A principal with lockdown_keys refuses key changes and taking its keys out to everyone.",
    DIRECTORY_NOTE,
    "A kadmin ktadd needs c and i; with -norandkey it takes the keys out, which needs e.",
    "kadmin's getprivs answers every right whatever the ACL says: it is never a check.",
];

/// A right's letter, for the page's own order of rights.
fn letter(right: &Right) -> Option<char> {
    Some(match right {
        Right::CREATE => 'a',
        Right::DELETE => 'd',
        Right::MODIFY => 'm',
        Right::CHANGE_PASSWORD => 'c',
        Right::INQUIRE => 'i',
        Right::LIST => 'l',
        Right::PROPAGATE => 'p',
        Right::SET_KEY => 's',
        Right::EXTRACT => 'e',
        Right::Other(_) => return None,
    })
}

/// One line in plain words: what kerber-rust reads it to grant, and to whom.
pub fn sentence(
    client: &str,
    grants: &[Right],
    target: Option<&str>,
    restrictions: &str,
) -> String {
    let who = match client {
        "*" => "Everyone".to_owned(),
        c if c.contains('*') => format!("Anyone whose name matches {c}"),
        c => c.to_owned(),
    };
    let granted: Vec<char> = grants.iter().filter_map(letter).collect();
    let eight = RIGHTS
        .iter()
        .filter(|(l, _)| *l != 'e')
        .all(|(l, _)| granted.contains(l));
    let named: Vec<&str> = RIGHTS
        .iter()
        .filter(|(letter, _)| granted.contains(letter))
        .map(|(_, words)| *words)
        .collect();
    let may = match (eight, granted.contains(&'e'), named.is_empty()) {
        (true, false, _) => "do everything except take keys out".to_owned(),
        (true, true, _) => "do everything, taking keys out too".to_owned(),
        (_, _, true) => "do nothing".to_owned(),
        _ => named.join(", "),
    };
    let whom = match target {
        None | Some("*") => "every principal".to_owned(),
        Some(t) if t.contains('*') => format!("any principal matching {t}"),
        Some(t) => t.to_owned(),
    };
    let mut text = format!("{who} may {may}, for {whom}.");
    if !restrictions.is_empty() {
        text.push_str(&format!(" Limits: {restrictions}."));
    }
    text
}

/// Whether the saved version serves: here at once, from the holder within about 30 seconds, or
/// at the holder's next start when kadmind cannot take rights while it runs.
pub fn effect(version: i64, in_effect: Option<i64>, holds: bool, live: bool) -> String {
    let serving = in_effect
        .map(|v| format!(" (version {v} is in effect)"))
        .unwrap_or_default();
    match (version, holds, live) {
        (0, _, _) => String::new(),
        (_, true, _) if in_effect == Some(version) => " · ● in effect".to_owned(),
        (_, _, false) => {
            format!(" · serves from the next start of the server that holds the realm{serving}")
        }
        (_, true, true) => format!(" · not in effect yet{serving}"),
        (_, false, true) => {
            " · the server that holds the realm applies it within about 30 seconds".to_owned()
        }
    }
}

/// What the review says a save will do: the same three cases as `saved_words` (L1).
pub fn review_words(holds: bool, live: bool) -> &'static str {
    match (holds, live) {
        (_, false) => "A save serves from the next start of the server that holds the realm.",
        (true, true) => "A save applies now, on this server, which holds the realm.",
        (false, true) => "The server that holds the realm applies a save within about 30 seconds.",
    }
}

/// The errors of the whole text (line 0), which no line of the Explained view carries (L2).
fn whole_text_errors<'a>(errors: impl IntoIterator<Item = (i64, &'a str)>) -> Vec<&'a str> {
    let whole = errors.into_iter().filter(|(line, _)| *line == 0);
    whole.map(|(_, message)| message).collect()
}

pub fn saved_words(version: i64, holds: bool, live: bool) -> String {
    let when = match (holds, live) {
        (_, false) => "It serves from the next start of the server that holds the realm.",
        (true, true) => "It applies now; the line above says when it is in effect.",
        (false, true) => "The server that holds the realm applies it within about 30 seconds.",
    };
    format!("Saved as version {version}. {when}")
}

/// The line the editor builds: client, letters, target if any, restrictions if any.
pub fn line_text(client: &str, letters: &str, target: &str, restrictions: &str) -> String {
    let target = match (target.trim(), restrictions.trim()) {
        ("", limits) if !limits.is_empty() => "*",
        (target, _) => target,
    };
    [client.trim(), letters, target, restrictions.trim()]
        .into_iter()
        .filter(|field| !field.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Explained,
    Text,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Editing {
    pub at: Option<usize>,
    pub client: String,
    pub letters: String,
    pub target: String,
    pub restrictions: String,
}

pub struct AdminRights {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
    rights: Option<Rights>,
    enabled: bool,
    draft: String,
    mode: Mode,
    checked: Option<Checked>,
    checked_for: String,
    editing: Option<Editing>,
    ticked: Vec<usize>,
    saved: Option<i64>,
    try_actor: String,
    try_op: usize,
    try_target: String,
    tried: Option<(bool, Option<i64>)>,
    /// Another admin saved first: the page offers to reload and keeps the text.
    moved: bool,
    keep_draft: bool,
}

pub enum Msg {
    Loaded(Box<Result<get_kerberos_admin_rights::ResponseData>>),
    Checked(Result<check_kerberos_admin_rights::ResponseData>, String),
    Mode(Mode),
    Text(String),
    Check,
    Edit(Option<usize>),
    EditField(&'static str, String),
    EditLetter(char, bool),
    EditDone,
    Move(usize, bool),
    Remove(usize),
    Review,
    Tick(usize, bool),
    Save,
    Saved(Result<save_kerberos_admin_rights::ResponseData>),
    Reload,
    Dismiss,
    TryField(&'static str, String),
    Try,
    Tried(Result<who_may_do_what::ResponseData>),
}

/// The lines with `new` added last, before a trailing line end if the text has one.
pub fn added(mut lines: Vec<String>, new: String) -> Vec<String> {
    let trailing = lines.len() > 1 && lines.last().is_some_and(|line| line.is_empty());
    match (lines.len(), trailing) {
        (1, _) if lines[0].trim().is_empty() => lines = vec![new],
        (n, true) => lines.insert(n - 1, new),
        _ => lines.push(new),
    }
    lines
}

/// Line `at` moved one up or down; none past either end, a trailing line end staying last.
pub fn moved(mut lines: Vec<String>, at: usize, up: bool) -> Option<Vec<String>> {
    let trailing = lines.len() > 1 && lines.last().is_some_and(|line| line.is_empty());
    let movable = lines.len() - usize::from(trailing);
    let other = if up { at.checked_sub(1)? } else { at + 1 };
    (at < movable && other < movable).then(|| {
        lines.swap(at, other);
        lines
    })
}

impl AdminRights {
    /// The last check was of the text as it stands, and found no error.
    fn reviewable(&self) -> bool {
        let checked = self
            .checked
            .as_ref()
            .filter(|_| self.checked_for == self.draft);
        checked.is_some_and(|checked| checked.errors.is_empty())
    }

    fn all_ticked(&self) -> bool {
        let warnings = self.checked.as_ref().map_or(0, |c| c.warnings.len());
        (0..warnings).all(|at| self.ticked.contains(&at))
    }

    fn lines(&self) -> Vec<String> {
        self.draft.split('\n').map(str::to_owned).collect()
    }

    fn set_lines(&mut self, lines: Vec<String>) {
        self.draft = lines.join("\n");
        self.checked = None;
    }

    fn check(&mut self, ctx: &Context<Self>) {
        let text = self.draft.clone();
        self.common.call_graphql::<CheckKerberosAdminRights, _>(
            ctx,
            check_kerberos_admin_rights::Variables {
                text: self.draft.clone(),
            },
            move |response| Msg::Checked(response, text.clone()),
            "Error trying to check the admin rights",
        );
    }

    fn load(&mut self, ctx: &Context<Self>) {
        self.common.call_graphql::<GetKerberosAdminRights, _>(
            ctx,
            get_kerberos_admin_rights::Variables {},
            |response| Msg::Loaded(Box::new(response)),
            "Error trying to fetch the admin rights",
        );
    }
}

impl CommonComponent<AdminRights> for AdminRights {
    fn handle_msg(&mut self, ctx: &Context<Self>, msg: Msg) -> Result<bool> {
        match msg {
            Msg::Loaded(response) => {
                let data = (*response)?;
                self.enabled = data.kerberos_info.enabled;
                if !std::mem::take(&mut self.keep_draft) {
                    self.draft = data.kerberos_admin_rights.text.clone();
                }
                self.moved = false;
                if data.kerberos_admin_rights.start_problem.is_some() {
                    self.mode = Mode::Text;
                }
                self.rights = Some(data.kerberos_admin_rights);
                self.check(ctx);
            }
            Msg::Checked(response, text) => {
                let checked = response?.check_kerberos_admin_rights;
                if text == self.draft {
                    (self.checked, self.checked_for) = (Some(checked), text);
                }
            }
            Msg::Mode(mode) => self.mode = mode,
            Msg::Text(text) => {
                self.draft = text;
                self.checked = None;
                self.saved = None;
            }
            Msg::Check => self.check(ctx),
            Msg::Edit(at) => {
                let wanted = at.and_then(|at| i64::try_from(at + 1).ok());
                let view = self.checked.as_ref().and_then(|checked| {
                    let wanted = wanted?;
                    checked
                        .lines
                        .iter()
                        .find(|view| view.line == wanted)
                        .cloned()
                });
                self.editing = Some(match view {
                    Some(view) => Editing {
                        at,
                        client: view.client,
                        letters: view.letters,
                        target: view.target.unwrap_or_default(),
                        restrictions: view.restrictions,
                    },
                    None => Editing::default(),
                });
            }
            Msg::EditField(field, value) => {
                if let Some(editing) = &mut self.editing {
                    match field {
                        "client" => editing.client = value,
                        "target" => editing.target = value,
                        _ => editing.restrictions = value,
                    }
                }
            }
            Msg::EditLetter(letter, on) => {
                if let Some(editing) = &mut self.editing {
                    editing.letters.retain(|c| c != letter);
                    if on {
                        editing.letters.push(letter);
                    }
                }
            }
            Msg::EditDone => {
                if let Some(editing) = self.editing.take() {
                    let new = line_text(
                        &editing.client,
                        &editing.letters,
                        &editing.target,
                        &editing.restrictions,
                    );
                    let mut lines = self.lines();
                    match editing.at {
                        Some(at) if at < lines.len() => lines[at] = new,
                        _ => lines = added(lines, new),
                    }
                    self.set_lines(lines);
                    self.check(ctx);
                }
            }
            Msg::Move(at, up) => {
                if let Some(lines) = moved(self.lines(), at, up) {
                    self.set_lines(lines);
                    self.check(ctx);
                }
            }
            Msg::Remove(at) => {
                let mut lines = self.lines();
                if at < lines.len() {
                    lines.remove(at);
                    self.set_lines(lines);
                    self.check(ctx);
                }
            }
            Msg::Review => {
                if !self.reviewable() {
                    return Ok(false);
                }
                self.ticked.clear();
                self.modal.show();
            }
            Msg::Tick(at, on) => {
                self.ticked.retain(|t| *t != at);
                if on {
                    self.ticked.push(at);
                }
            }
            Msg::Save => {
                if !self.reviewable() || !self.all_ticked() {
                    return Ok(false);
                }
                let expected = self.rights.as_ref().map_or(0, |r| r.version);
                self.common.call_graphql::<SaveKerberosAdminRights, _>(
                    ctx,
                    save_kerberos_admin_rights::Variables {
                        text: self.draft.clone(),
                        expected_version: expected,
                    },
                    Msg::Saved,
                    "Error trying to save the admin rights",
                );
                self.modal.hide();
            }
            Msg::Saved(Err(e)) if format!("{e:#}").contains(MOVED) => self.moved = true,
            Msg::Saved(response) => {
                self.saved = Some(response?.save_kerberos_admin_rights.version);
                self.load(ctx);
            }
            Msg::Reload => {
                self.keep_draft = true;
                self.load(ctx);
            }
            Msg::Dismiss => self.modal.hide(),
            Msg::TryField(field, value) => match field {
                "actor" => self.try_actor = value,
                "op" => self.try_op = value.parse().unwrap_or(0),
                _ => self.try_target = value,
            },
            Msg::Try => {
                let target = Some(self.try_target.trim().to_owned()).filter(|t| !t.is_empty());
                self.common.call_graphql::<WhoMayDoWhat, _>(
                    ctx,
                    who_may_do_what::Variables {
                        actor: self.try_actor.trim().to_owned(),
                        operation: try_op(self.try_op),
                        target,
                        text: Some(self.draft.clone()),
                    },
                    Msg::Tried,
                    "Error trying to ask the admin rights",
                );
            }
            Msg::Tried(response) => {
                let answer = response?.who_may_do_what;
                self.tried = Some((answer.allowed, answer.line));
            }
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for AdminRights {
    type Message = Msg;
    type Properties = ();

    fn create(ctx: &Context<Self>) -> Self {
        let mut page = Self {
            common: CommonComponentParts::<Self>::create(),
            modal: ModalHandle::new(),
            rights: None,
            enabled: true,
            draft: String::new(),
            mode: Mode::Explained,
            checked: None,
            checked_for: String::new(),
            editing: None,
            ticked: Vec::new(),
            saved: None,
            try_actor: String::new(),
            try_op: 0,
            try_target: String::new(),
            tried: None,
            moved: false,
            keep_draft: false,
        };
        page.load(ctx);
        page
    }

    fn rendered(&mut self, _: &Context<Self>, _: bool) {
        self.modal.init_once();
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let body = match (&self.rights, self.enabled) {
            (_, false) => html! { <p>{DISABLED}</p> },
            (None, _) => html! { {"Loading..."} },
            (Some(rights), true) => self.view_rights(ctx, rights),
        };
        html! {
          <div>
            <KerberosHeading tab={KerberosTab::AdminRights} />
            {body}
            { match &self.common.error {
                Some(e) => html! { <div class="alert alert-danger">{"Error: "}{e.to_string()}</div> },
                None => html! {},
            }}
          </div>
        }
    }
}

impl AdminRights {
    fn view_rights(&self, ctx: &Context<Self>, rights: &Rights) -> Html {
        let link = ctx.link();
        let head = match (rights.source.as_str(), rights.history.first()) {
            ("database", Some(newest)) => format!(
                "Saved {} by {} · version {}",
                newest.saved_at.naive_local().format("%Y-%m-%d %H:%M"),
                newest.saved_by,
                newest.version
            ),
            ("file", _) => {
                "Set by the configuration file (kerberos_options.kadmin_acl). Saving here \
                stores the rights in the database; the file is then no longer read."
                    .to_owned()
            }
            _ => "Only the built-in line: nothing is saved and no file is configured.".to_owned(),
        };
        let effect = effect(
            rights.version,
            rights.in_effect_version,
            rights.holds_realm,
            rights.applies_live,
        );
        let tab = |mode: Mode, label: &'static str| {
            html! {
              <button type="button"
                class={classes!("btn", "btn-sm", if self.mode == mode { "btn-secondary" } else { "btn-outline-secondary" })}
                onclick={link.callback(move |_| Msg::Mode(mode))}>{label}</button>
            }
        };
        html! {
          <>
            <h5 class="fw-bold">{"Who may administer Kerberos with kadmin"}</h5>
            <p class="text-muted">{head}{effect}</p>
            { match &self.saved {
                Some(v) => html! { <div class="alert alert-success">
                  {saved_words(*v, rights.holds_realm, rights.applies_live)}
                </div> },
                None => html! {},
            }}
            { match &rights.start_problem {
                Some(problem) => html! { <div class="alert alert-danger">{problem}</div> },
                None => html! {},
            }}
            { if self.moved { html! {
                <div class="alert alert-warning">
                  {"Another admin saved the rights meanwhile, so this save was refused. Your text stays here; it is checked again against what they saved."}
                  <button type="button" class="btn btn-sm btn-outline-secondary ms-2"
                    onclick={link.callback(|_| Msg::Reload)}>{"Reload the saved rights"}</button>
                </div>
            }} else { html! {} } }
            <div class="d-flex justify-content-between mb-2">
              <div class="btn-group">{tab(Mode::Explained, "Explained")}{tab(Mode::Text, "Text")}</div>
              <div>
                <button type="button" class="btn btn-sm btn-outline-primary me-2"
                  onclick={link.callback(|_| Msg::Check)}>{"Check"}</button>
                <button type="button" class="btn btn-sm btn-primary"
                  disabled={!self.reviewable() || self.common.is_task_running()}
                  onclick={link.callback(|_| Msg::Review)}>{"Review and save"}</button>
              </div>
            </div>
            { match self.mode {
                Mode::Explained => self.view_explained(ctx, rights),
                Mode::Text => self.view_text(ctx),
            }}
            {self.view_editor(ctx)}
            {self.view_try(ctx)}
            {self.view_review(ctx)}
          </>
        }
    }

    fn problems_at(&self, line: i64) -> Html {
        let Some(checked) = &self.checked else {
            return html! {};
        };
        let errors = checked.errors.iter().filter(|e| e.line == line);
        let warnings = checked.warnings.iter().filter(|w| w.line == line);
        html! {
          <>
            { for errors.map(|e| html! { <div class="text-danger small">{"✖ "}{&e.message}</div> }) }
            { for warnings.map(|w| html! { <div class="text-warning small">{"⚠ "}{&w.message}</div> }) }
          </>
        }
    }

    fn view_explained(&self, ctx: &Context<Self>, rights: &Rights) -> Html {
        let link = ctx.link();
        let lines = self.lines();
        let views = self
            .checked
            .as_ref()
            .map(|c| c.lines.clone())
            .unwrap_or_default();
        let has_errors = self.checked.as_ref().is_some_and(|c| !c.errors.is_empty());
        let whole = self
            .checked
            .as_ref()
            .map(|c| whole_text_errors(c.errors.iter().map(|e| (e.line, e.message.as_str()))));
        html! {
          <div class="table-responsive">
            { for whole.unwrap_or_default().into_iter().map(|m| html! { <div class="text-danger small mb-2">{"✖ "}{m}</div> }) }
            <table class="table table-hover">
              <tbody>
                <tr key="built-in">
                  <td>{"—"}</td>
                  <td>
                    {"🔒 "}{ match self.checked.as_ref().and_then(|c| c.built_in.as_ref()) {
                        Some(b) => sentence(&b.client, b.grants.as_deref().unwrap_or_default(), b.target.as_deref(), &b.restrictions),
                        None => rights.built_in_line.clone(),
                    }}
                    <div class="text-muted small"><code>{&rights.built_in_line}</code>{" (built in)"}</div>
                  </td>
                  <td></td>
                </tr>
                { for views.iter().enumerate().map(|(at, view)| {
                    let raw = lines.get(at).cloned().unwrap_or_default();
                    let said = match view.kind.as_str() {
                        "rule" if has_errors => raw.clone(),
                        "rule" => match &view.grants {
                            Some(grants) => sentence(&view.client, grants, view.target.as_deref(), &view.restrictions),
                            None => raw.clone(),
                        },
                        "comment" => raw.clone(),
                        _ => String::new(),
                    };
                    html! {
                      <tr key={at}>
                        <td>{at + 1}</td>
                        <td>
                          {said}
                          { if view.kind == "rule" { html! { <div class="text-muted small"><code>{raw}</code></div> } } else { html! {} } }
                          {self.problems_at(view.line)}
                        </td>
                        <td class="text-nowrap">
                          { if view.kind == "rule" { html! {
                            <button type="button" class="btn btn-link btn-sm" onclick={link.callback(move |_| Msg::Edit(Some(at)))}>{"Edit"}</button>
                          }} else { html! {} }}
                          <button type="button" class="btn btn-link btn-sm" onclick={link.callback(move |_| Msg::Move(at, true))}>{"↑"}</button>
                          <button type="button" class="btn btn-link btn-sm" onclick={link.callback(move |_| Msg::Move(at, false))}>{"↓"}</button>
                          <button type="button" class="btn btn-link btn-sm text-danger" onclick={link.callback(move |_| Msg::Remove(at))}>{"Remove"}</button>
                        </td>
                      </tr>
                    }
                })}
              </tbody>
            </table>
            <p class="text-muted small">{DIRECTORY_NOTE}{" The first line that matches decides; the built-in line comes first and cannot change."}</p>
            <button type="button" class="btn btn-outline-secondary btn-sm"
              onclick={link.callback(|_| Msg::Edit(None))}>{"Add a line"}</button>
          </div>
        }
    }

    fn view_text(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let errors = self
            .checked
            .as_ref()
            .map(|c| c.errors.clone())
            .unwrap_or_default();
        html! {
          <>
            <textarea class="form-control font-monospace" rows="12" id="admin-rights-text"
              value={self.draft.clone()}
              oninput={link.callback(|e: InputEvent| {
                  let area: HtmlTextAreaElement = e.target_unchecked_into();
                  Msg::Text(area.value())
              })} />
            <p class="text-muted small">{"The built-in line comes before these lines and cannot be removed. Press Check after editing."}</p>
            { for errors.iter().map(|e| html! { <div class="text-danger small">{format!("Line {}: {}", e.line, e.message)}</div> }) }
          </>
        }
    }

    fn view_editor(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let Some(editing) = &self.editing else {
            return html! {};
        };
        let field = |label: &'static str, name: &'static str, value: &str, hint: &'static str| {
            html! {
              <div class="row mb-2">
                <label class="col-3 col-form-label">{label}</label>
                <div class="col-9">
                  <input class="form-control" type="text" value={value.to_owned()} placeholder={hint}
                    oninput={link.callback(move |e: InputEvent| Msg::EditField(name, input_value(&e)))} />
                </div>
              </div>
            }
        };
        html! {
          <div class="card my-3">
            <div class="card-body">
              <h6>{if editing.at.is_some() { "Edit the line" } else { "Add a line" }}</h6>
              {field("Who", "client", &editing.client, "helpdesk, */admin, or * for everyone")}
              <div class="row mb-2">
                <label class="col-3 col-form-label">{"May"}</label>
                <div class="col-9">
                  { for RIGHTS.iter().map(|(letter, words)| {
                      let letter = *letter;
                      html! {
                        <div class="form-check form-check-inline">
                          <input class="form-check-input" type="checkbox" id={format!("right-{letter}")}
                            checked={editing.letters.contains(letter)}
                            onchange={link.callback(move |e: Event| Msg::EditLetter(letter, input_checked(&e)))} />
                          <label class="form-check-label" for={format!("right-{letter}")}>{*words}</label>
                        </div>
                      }
                  })}
                  <div class="form-text">{"Taking a right away (upper case) is written in the Text view."}</div>
                </div>
              </div>
              {field("To whom", "target", &editing.target, "empty for every principal, a name or a pattern")}
              {field("Limits", "restrictions", &editing.restrictions, "e.g. -maxlife 1h")}
              <button type="button" class="btn btn-primary btn-sm" onclick={link.callback(|_| Msg::EditDone)}>{"Done"}</button>
            </div>
          </div>
        }
    }

    fn view_try(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let answer = match &self.tried {
            None => html! {},
            Some((allowed, line)) => {
                let verdict = if *allowed { "allowed" } else { "refused" };
                let by = match line {
                    Some(0) => " by the built-in line".to_owned(),
                    Some(n) => format!(" by line {n}"),
                    None => ": no line matches".to_owned(),
                };
                html! { <p class="mt-2"><b>{format!("The ACL on this page, saved or not, says: {verdict}{by}.")}</b></p> }
            }
        };
        html! {
          <div class="card my-3">
            <div class="card-body">
              <h6>{"Try it"}</h6>
              <div class="row g-2 align-items-center">
                <div class="col-auto">
                  <input class="form-control" type="text" placeholder="who (a principal)"
                    value={self.try_actor.clone()}
                    oninput={link.callback(|e: InputEvent| Msg::TryField("actor", input_value(&e)))} />
                </div>
                <div class="col-auto">{"wants to"}</div>
                <div class="col-auto">
                  <select class="form-select" onchange={link.callback(|e: Event| Msg::TryField("op", select_value(&e)))}>
                    { for TRY_WORDS.iter().enumerate().map(|(at, words)| html! {
                      <option value={at.to_string()} selected={self.try_op == at}>{*words}</option>
                    })}
                  </select>
                </div>
                <div class="col-auto">
                  <input class="form-control" type="text" placeholder="whom (empty: none)"
                    value={self.try_target.clone()}
                    oninput={link.callback(|e: InputEvent| Msg::TryField("target", input_value(&e)))} />
                </div>
                <div class="col-auto">
                  <button type="button" class="btn btn-outline-primary" onclick={link.callback(|_| Msg::Try)}>{"Ask"}</button>
                </div>
              </div>
              {answer}
              <ul class="text-muted small mt-2 mb-0">
                { for TRY_NOTES.iter().map(|note| html! { <li>{*note}</li> }) }
              </ul>
            </div>
          </div>
        }
    }

    fn view_review(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let checked = self.checked.clone();
        let (diff, warnings) = checked.map(|c| (c.diff, c.warnings)).unwrap_or_default();
        let all_ticked = (0..warnings.len()).all(|at| self.ticked.contains(&at));
        let applies = self
            .rights
            .as_ref()
            .map_or("", |r| review_words(r.holds_realm, r.applies_live));
        html! {
          <div class="modal fade" id="reviewRightsModal" tabindex="-1" aria-labelledby="reviewRightsModalLabel"
            aria-hidden="true" ref={self.modal.node_ref()}>
            <div class="modal-dialog modal-lg">
              <div class="modal-content">
                <div class="modal-header">
                  <h5 class="modal-title" id="reviewRightsModalLabel">{"Review and save the admin rights"}</h5>
                  <button type="button" class="btn-close" aria-label="Close" onclick={link.callback(|_| Msg::Dismiss)} />
                </div>
                <div class="modal-body">
                  <pre class="small">
                    { for diff.iter().map(|d| {
                        let mark = match d.change.as_str() { "added" => "+ ", "removed" => "- ", _ => "  " };
                        let said = d.view.as_ref().map(|v| {
                            sentence(&v.client, v.grants.as_deref().unwrap_or_default(), v.target.as_deref(), &v.restrictions)
                        });
                        html! {
                          <div>
                            {format!("{mark}{}", d.text)}
                            { match said { Some(said) => html! { <div class="text-muted">{format!("  {said}")}</div> }, None => html! {} } }
                          </div>
                        }
                    })}
                  </pre>
                  { for warnings.iter().enumerate().map(|(at, w)| html! {
                    <div class="form-check">
                      <input class="form-check-input" type="checkbox" id={format!("tick-{at}")}
                        checked={self.ticked.contains(&at)}
                        onchange={link.callback(move |e: Event| Msg::Tick(at, input_checked(&e)))} />
                      <label class="form-check-label" for={format!("tick-{at}")}>
                        {format!("Line {}: {}", w.line, w.message)}
                      </label>
                    </div>
                  })}
                  <p class="text-muted small mt-2">{applies}</p>
                </div>
                <div class="modal-footer">
                  <button type="button" class="btn btn-secondary" onclick={link.callback(|_| Msg::Dismiss)}>{"Cancel"}</button>
                  <button type="button" class="btn btn-primary" disabled={!all_ticked || self.common.is_task_running()}
                    onclick={link.callback(|_| Msg::Save)}>{"Save"}</button>
                </div>
              </div>
            </div>
          </div>
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reads(letters: &str) -> Vec<Right> {
        let right = |letter| match letter {
            'a' => Right::CREATE,
            'd' => Right::DELETE,
            'm' => Right::MODIFY,
            'c' => Right::CHANGE_PASSWORD,
            'i' => Right::INQUIRE,
            'l' => Right::LIST,
            'p' => Right::PROPAGATE,
            's' => Right::SET_KEY,
            _ => Right::EXTRACT,
        };
        letters.chars().map(right).collect()
    }

    #[test]
    fn test_a_line_in_plain_words() {
        assert_eq!(
            [
                sentence("helpdesk", &reads("ci"), None, ""),
                sentence("*/admin@EXAMPLE.COM", &reads("admcilps"), None, ""),
                sentence("*", &reads("l"), Some("bob"), ""),
                sentence("ops", &reads("l"), Some("*"), "-maxlife 1h"),
                sentence("backup", &reads("e"), None, ""),
                sentence("a", &reads("acilmps"), None, ""),
                sentence("a", &[], None, ""),
            ],
            [
                "helpdesk may change passwords, look up principals, for every principal.",
                "Anyone whose name matches */admin@EXAMPLE.COM may do everything except take keys out, for every principal.",
                "Everyone may list principals, for bob.",
                "ops may list principals, for every principal. Limits: -maxlife 1h.",
                "backup may take keys out, for every principal.",
                "a may add principals, modify principals, change passwords, look up principals, list principals, propagate the database, set keys, for every principal.",
                "a may do nothing, for every principal.",
            ]
            .map(str::to_owned),
            "the rights the server reads, in the page's own order"
        );
        assert_eq!(line_text(" ops ", "li", "", " "), "ops li");
        assert_eq!(
            line_text("ops", "li", "bob/*", "-maxlife 1h"),
            "ops li bob/* -maxlife 1h"
        );
        assert_eq!(
            line_text("ops", "li", " ", "-maxlife 1h"),
            "ops li * -maxlife 1h",
            "limits with no target: the target is * so the limits keep their place"
        );
    }

    #[test]
    fn test_the_page_says_when_a_save_serves() {
        assert_eq!(
            [
                effect(0, None, true, true),
                effect(3, Some(3), true, true),
                effect(3, Some(2), true, true),
                effect(3, Some(2), false, true),
                effect(3, Some(2), true, false),
            ],
            [
                "",
                " · ● in effect",
                " · not in effect yet (version 2 is in effect)",
                " · the server that holds the realm applies it within about 30 seconds",
                " · serves from the next start of the server that holds the realm (version 2 is in effect)",
            ]
            .map(str::to_owned)
        );
        assert_eq!(
            [saved_words(4, true, true), saved_words(4, false, true), saved_words(4, true, false)],
            [
                "Saved as version 4. It applies now; the line above says when it is in effect.",
                "Saved as version 4. The server that holds the realm applies it within about 30 seconds.",
                "Saved as version 4. It serves from the next start of the server that holds the realm.",
            ]
            .map(str::to_owned)
        );
    }

    #[test]
    fn test_the_review_says_what_the_save_will_say() {
        assert_eq!(
            [
                review_words(true, true),
                review_words(false, true),
                review_words(true, false),
                review_words(false, false),
            ],
            [
                "A save applies now, on this server, which holds the realm.",
                "The server that holds the realm applies a save within about 30 seconds.",
                "A save serves from the next start of the server that holds the realm.",
                "A save serves from the next start of the server that holds the realm.",
            ]
        );
    }

    #[test]
    fn test_the_explained_view_shows_the_whole_texts_errors() {
        let errors = [
            (0, "the text is too long"),
            (3, "unknown letter"),
            (0, "no parser"),
        ];
        assert_eq!(
            whole_text_errors(errors),
            ["the text is too long", "no parser"]
        );
    }

    #[test]
    fn test_try_it_offers_every_right_the_editor_offers() {
        let offered: Vec<String> = (0..TRY_WORDS.len())
            .map(|at| serde_json::to_string(&try_op(at)).unwrap())
            .collect();
        let mut sorted = offered.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(
            (
                offered.len(),
                sorted.len(),
                offered.last().map(String::as_str)
            ),
            (9, 9, Some("\"PROPAGATE\""))
        );
    }

    #[test]
    fn test_add_and_move_keep_a_trailing_line_end_last() {
        let text = |t: &str| t.split('\n').map(str::to_owned).collect::<Vec<_>>();
        let join = |lines: Vec<String>| lines.join("\n");
        let new = || "c l".to_owned();
        assert_eq!(
            (
                join(added(text("a l\nb l\n"), new())),
                join(added(text("a l"), new())),
                join(added(text(""), new())),
                moved(text("a l\nb l\n"), 1, false).map(join),
                moved(text("a l\nb l\n"), 1, true).map(join),
                moved(text("a l\nb l"), 0, true).map(join),
            ),
            (
                "a l\nb l\nc l\n".to_owned(),
                "a l\nc l".to_owned(),
                "c l".to_owned(),
                None,
                Some("b l\na l\n".to_owned()),
                None,
            )
        );
    }
}
