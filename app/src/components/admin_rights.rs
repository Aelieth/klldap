use crate::components::{
    kerberos_devices::{ListKerberosPrincipals, list_kerberos_principals},
    kerberos_page::{DISABLED, KerberosHeading, KerberosTab},
    modal_dialog::ModalDialog,
    search::SearchControls,
    table_columns::{ColAction, ColSpec, TableColumns},
    table_pager::{PageAction, Pager},
    table_sort::{Sort, compare_text},
};
use crate::infra::{
    common_component::{CommonComponent, CommonComponentParts},
    form_utils::{input_checked, input_value, select_value},
    modal::ModalHandle,
};
use anyhow::Result;
use gloo_timers::callback::Timeout;
use graphql_client::GraphQLQuery;
use list_kerberos_principals::PrincipalClass;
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
type LineView = check_kerberos_admin_rights::CheckKerberosAdminRightsCheckKerberosAdminRightsLines;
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
const MOVED: &str = "Someone else saved these settings first; reload and try again.";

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

/// The errors of the whole text (line 0), which no line of the Rules view carries (L2).
fn whole_text_errors<'a>(errors: impl IntoIterator<Item = (i64, &'a str)>) -> Vec<&'a str> {
    let whole = errors.into_iter().filter(|(line, _)| *line == 0);
    whole.map(|(_, message)| message).collect()
}

pub fn warning_label(line: i64, message: &str) -> String {
    match line {
        0 => message.to_owned(),
        n => format!("Line {n}: {message}"),
    }
}

pub fn saved_words(version: i64, holds: bool, live: bool) -> String {
    let when = match (holds, live) {
        (_, false) => "It serves from the next start of the server that holds the realm.",
        (true, true) => "It applies now; the line below says when it is in effect.",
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
    /// The Rules view: the table that is edited by pointing and clicking.
    Explained,
    Text,
}

/// The rights in the table's column order, each with its short heading.
const COLUMNS: [(char, &str); 9] = [
    ('a', "Add"),
    ('d', "Delete"),
    ('m', "Modify"),
    ('c', "Password"),
    ('s', "Set key"),
    ('e', "Take key"),
    ('i', "Look up"),
    ('l', "List"),
    ('p', "Propagate"),
];

/// The order the editor writes a line's letters in.
const WRITTEN: &str = "admcilpse";

/// What a picker's "Other name or pattern…" entry is called in its select.
const OTHER: &str = "__other";

const WHO_FIXED: [(&str, &str); 2] = [("Everyone", "*"), ("Anyone with an /admin name", "*/admin")];
const FOR_FIXED: [(&str, &str); 4] = [
    ("every principal", ""),
    ("any host (host/*)", "host/*"),
    ("any NFS service (nfs/*)", "nfs/*"),
    ("any web service (HTTP/*)", "HTTP/*"),
];
const SEARCH_FIELDS: [&str; 3] = ["Name", "Rights", "For"];
const ACCESS_COLS: [ColSpec; 13] = [
    ColSpec::fixed(140),
    ColSpec::resizable("name", 132, 120),
    ColSpec::fixed(54),
    ColSpec::fixed(72),
    ColSpec::fixed(74),
    ColSpec::fixed(100),
    ColSpec::fixed(80),
    ColSpec::fixed(92),
    ColSpec::fixed(84),
    ColSpec::fixed(54),
    ColSpec::fixed(108),
    ColSpec::flex("for", 154, 120),
    ColSpec::fixed(150),
];
const FIRST_DECIDES: &str =
    "The first line that matches decides. The built-in line comes first and cannot change.";
const UPPER_CASE: &str = "Taking a right away (upper case) is written in the Text view.";
/// How long the Text view waits after the last keystroke before it asks for a check.
const CHECK_AFTER_MS: u32 = 600;

fn words_of(letter: char) -> &'static str {
    let right = RIGHTS.iter().find(|(l, _)| *l == letter);
    right.map(|(_, words)| *words).unwrap_or_default()
}

fn right_of(letter: char) -> Option<Right> {
    Some(match letter {
        'a' => Right::CREATE,
        'd' => Right::DELETE,
        'm' => Right::MODIFY,
        'c' => Right::CHANGE_PASSWORD,
        'i' => Right::INQUIRE,
        'l' => Right::LIST,
        'p' => Right::PROPAGATE,
        's' => Right::SET_KEY,
        'e' => Right::EXTRACT,
        _ => return None,
    })
}

/// The letters the editor writes for a set of rights: `*` for all eight but `e`, and each in
/// the editor's own order.
pub fn letters_of(granted: &[char]) -> String {
    let all_eight = WRITTEN
        .chars()
        .filter(|l| *l != 'e')
        .all(|l| granted.contains(&l));
    match (all_eight, granted.contains(&'e')) {
        (true, true) => "*e".to_owned(),
        (true, false) => "*".to_owned(),
        _ => WRITTEN.chars().filter(|l| granted.contains(l)).collect(),
    }
}

/// A comment line's words, without its `#`.
pub fn comment_text(raw: &str) -> String {
    let text = raw.trim_start().trim_start_matches('#');
    text.strip_prefix(' ').unwrap_or(text).to_owned()
}

fn comment_line(text: &str) -> String {
    format!("# {}", text.trim()).trim_end().to_owned()
}

/// Who a rule is for, as the table says it.
fn who_words(client: &str) -> String {
    match client {
        "*" => "Everyone".to_owned(),
        client => client.to_owned(),
    }
}

/// Whom a rule reaches, as the table says it.
fn for_words(target: Option<&str>) -> String {
    match target {
        None | Some("") | Some("*") => "every principal".to_owned(),
        Some(target) => target.to_owned(),
    }
}

/// The answer of Try it, before the sentence of the line that decided.
pub fn tried_words(allowed: bool, line: Option<i64>) -> String {
    let verdict = if allowed { "Allowed" } else { "Refused" };
    match line {
        Some(0) => format!("{verdict} by the built-in line."),
        Some(n) => format!("{verdict} by line {n}."),
        None => format!("{verdict}: no line matches."),
    }
}

/// The line under the table: which rights are saved, and whether they serve.
fn status_words(rights: &Rights) -> String {
    let effect = effect(
        rights.version,
        rights.in_effect_version,
        rights.holds_realm,
        rights.applies_live,
    );
    match (rights.source.as_str(), rights.history.first()) {
        ("database", Some(newest)) => format!(
            "v{} · saved {} by {}{effect}",
            newest.version,
            newest.saved_at.naive_local().format("%Y-%m-%d %H:%M"),
            newest.saved_by,
        ),
        ("file", _) => format!(
            "Set by the configuration file (kerberos_options.kadmin_acl). Saving here \
             stores the rights in the database; the file is then no longer read.{effect}"
        ),
        _ => format!("Only the built-in line: nothing is saved and no file is configured.{effect}"),
    }
}

/// The line being edited in its row. Nothing is written to the text until Done.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Editing {
    /// The line's place in the text; none for a line being added.
    pub at: Option<usize>,
    pub client: String,
    pub letters: String,
    pub target: String,
    pub restrictions: String,
    /// The rights the toggles show: what the server read the letters to grant.
    pub granted: Vec<char>,
    /// "Other name or pattern…" is picked: the name is typed.
    pub client_other: bool,
    pub target_other: bool,
    /// The words of a comment line; none for a rule.
    pub comment: Option<String>,
}

impl Editing {
    fn line(&self) -> String {
        match &self.comment {
            Some(text) => comment_line(text),
            None => line_text(
                &self.client,
                &self.letters,
                &self.target,
                &self.restrictions,
            ),
        }
    }

    /// A rule needs someone it is for; a comment may say anything.
    fn complete(&self) -> bool {
        self.comment.is_some() || !self.client.trim().is_empty()
    }

    fn sentence(&self) -> String {
        let grants: Vec<Right> = self.granted.iter().copied().filter_map(right_of).collect();
        let target = Some(self.target.trim()).filter(|target| !target.is_empty());
        sentence(
            self.client.trim(),
            &grants,
            target,
            self.restrictions.trim(),
        )
    }
}

/// The columns the rules sort by. The line number is the real order: the one that decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleColumn {
    Line,
    Who,
    For,
}

pub struct AdminRights {
    common: CommonComponentParts<Self>,
    modal: ModalHandle,
    rights: Option<Rights>,
    heading: Option<(String, String)>,
    enabled: bool,
    draft: String,
    mode: Mode,
    /// The server's last check, and the text it was of: fresh while that is still the draft.
    checked: Option<Checked>,
    checked_for: String,
    /// Held until the next keystroke replaces it: a timer that has fired asks for a check only
    /// if the text still has none.
    check_timer: Option<Timeout>,
    editing: Option<Editing>,
    ticked: Vec<usize>,
    saved: Option<i64>,
    /// The principals the pickers and Try it offer: users and admin names, then devices.
    who_names: Vec<String>,
    device_names: Vec<String>,
    search_field: String,
    search_term: String,
    sort: Sort<RuleColumn>,
    pager: Pager,
    columns: TableColumns,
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
    Principals(Result<list_kerberos_principals::ResponseData>),
    Checked(Result<check_kerberos_admin_rights::ResponseData>, String),
    Mode(Mode),
    Text(String),
    Check,
    Edit(Option<usize>),
    AddComment,
    EditField(&'static str, String),
    EditPick(&'static str, String),
    EditLetter(char, bool),
    EditDone,
    EditCancel,
    Move(usize, bool),
    Remove(usize),
    Discard,
    SearchField(String),
    SearchTerm(String),
    Sort(RuleColumn),
    Page(PageAction),
    Columns(ColAction),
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

/// The lines the table shows: every line of the text but the empty one after a last line end.
fn shown_lines(draft: &str) -> Vec<&str> {
    let mut lines: Vec<&str> = draft.split('\n').collect();
    if lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    lines
}

impl AdminRights {
    /// The last check, if it was of the text as it stands.
    fn fresh(&self) -> Option<&Checked> {
        self.checked
            .as_ref()
            .filter(|_| self.checked_for == self.draft)
    }

    /// The last check was of the text as it stands, and found no error.
    fn reviewable(&self) -> bool {
        self.fresh()
            .is_some_and(|checked| checked.errors.is_empty())
    }

    /// The text differs from what is saved; rights read from the file are saved by a first save.
    fn unsaved(&self) -> bool {
        self.rights
            .as_ref()
            .is_some_and(|rights| self.draft != rights.text)
    }

    fn worth_saving(&self) -> bool {
        let from_file = self.rights.as_ref().is_some_and(|r| r.source == "file");
        self.unsaved() || from_file
    }

    fn all_ticked(&self) -> bool {
        let warnings = self.fresh().map_or(0, |c| c.warnings.len());
        (0..warnings).all(|at| self.ticked.contains(&at))
    }

    fn lines(&self) -> Vec<String> {
        self.draft.split('\n').map(str::to_owned).collect()
    }

    /// The text changed: what was asked and answered of the old one no longer stands.
    fn set_draft(&mut self, draft: String) {
        self.draft = draft;
        self.saved = None;
        self.tried = None;
    }

    fn set_lines(&mut self, lines: Vec<String>) {
        self.set_draft(lines.join("\n"));
    }

    /// What the server read line `at` as. While a check of the new text is on its way, a line
    /// the last check read keeps that reading, wherever it has moved to.
    fn view_at(&self, at: usize, raw: &str) -> Option<&LineView> {
        let checked = self.checked.as_ref()?;
        if self.checked_for == self.draft {
            let wanted = i64::try_from(at + 1).ok()?;
            return checked.lines.iter().find(|view| view.line == wanted);
        }
        let was = self.checked_for.split('\n').position(|line| line == raw)?;
        let wanted = i64::try_from(was + 1).ok()?;
        checked.lines.iter().find(|view| view.line == wanted)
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

    /// Opens line `at` in its row, as the server read it.
    fn edit(&mut self, at: usize) {
        let lines = self.lines();
        let Some(raw) = lines.get(at) else {
            return;
        };
        let Some(view) = self.view_at(at, raw).cloned() else {
            return;
        };
        self.editing = Some(match view.kind.as_str() {
            "comment" => Editing {
                at: Some(at),
                comment: Some(comment_text(raw)),
                ..Editing::default()
            },
            _ => {
                let granted = match &view.grants {
                    Some(grants) => grants.iter().filter_map(letter).collect(),
                    None => WRITTEN
                        .chars()
                        .filter(|l| view.letters.contains(*l))
                        .collect(),
                };
                let target = view.target.filter(|t| t != "*").unwrap_or_default();
                Editing {
                    at: Some(at),
                    client_other: !self.who_options().iter().any(|(_, v)| *v == view.client),
                    target_other: !self.for_options().iter().any(|(_, v)| *v == target),
                    client: view.client,
                    letters: view.letters,
                    target,
                    restrictions: view.restrictions,
                    granted,
                    comment: None,
                }
            }
        });
    }

    /// Writes the line being edited into the text; one not worth keeping is dropped.
    fn finish_editing(&mut self) -> bool {
        let Some(editing) = self.editing.take().filter(Editing::complete) else {
            return false;
        };
        let new = editing.line();
        let mut lines = self.lines();
        match editing.at {
            Some(at) if at < lines.len() => lines[at] = new,
            _ => lines = added(lines, new),
        }
        let changed = lines.join("\n") != self.draft;
        if changed {
            self.set_lines(lines);
        }
        changed
    }

    fn who_options(&self) -> Vec<(String, String)> {
        let fixed = WHO_FIXED
            .iter()
            .map(|(l, v)| ((*l).to_owned(), (*v).to_owned()));
        let names = self.who_names.iter().map(|n| (n.clone(), n.clone()));
        fixed.chain(names).collect()
    }

    fn for_options(&self) -> Vec<(String, String)> {
        let fixed = FOR_FIXED
            .iter()
            .map(|(l, v)| ((*l).to_owned(), (*v).to_owned()));
        let names = self.device_names.iter().map(|n| (n.clone(), n.clone()));
        fixed.chain(names).collect()
    }

    /// Search and sort only change what the table shows: lines move by their real order alone.
    fn reordered(&self) -> bool {
        !self.search_term.trim().is_empty() || self.sort != Sort::ascending(RuleColumn::Line)
    }
}

impl CommonComponent<AdminRights> for AdminRights {
    fn handle_msg(&mut self, ctx: &Context<Self>, msg: Msg) -> Result<bool> {
        match msg {
            Msg::Loaded(response) => {
                let data = (*response)?;
                self.enabled = data.kerberos_info.enabled;
                self.heading = Some((data.kerberos_info.realm, data.kerberos_info.state));
                if !std::mem::take(&mut self.keep_draft) {
                    self.draft = data.kerberos_admin_rights.text.clone();
                    self.editing = None;
                }
                self.moved = false;
                if data.kerberos_admin_rights.start_problem.is_some() {
                    self.mode = Mode::Text;
                }
                self.rights = Some(data.kerberos_admin_rights);
                self.check(ctx);
            }
            // The pickers still offer their fixed entries and a typed name without the list.
            Msg::Principals(Err(_)) => return Ok(false),
            Msg::Principals(Ok(data)) => {
                let named = |classes: &[PrincipalClass]| {
                    let of_class = data
                        .kerberos_principals
                        .iter()
                        .filter(|p| classes.contains(&p.class));
                    let mut names: Vec<String> = of_class.map(|p| p.name.clone()).collect();
                    names.sort();
                    names.dedup();
                    names
                };
                self.who_names = named(&[PrincipalClass::ADMIN_NAME, PrincipalClass::USER]);
                self.device_names = named(&[PrincipalClass::DEVICE]);
            }
            Msg::Checked(response, text) => {
                let checked = response?.check_kerberos_admin_rights;
                if text == self.draft {
                    (self.checked, self.checked_for) = (Some(checked), text);
                }
            }
            Msg::Mode(mode) => {
                if mode == Mode::Text {
                    self.finish_editing();
                }
                self.mode = mode;
                self.pager.reset();
                if self.fresh().is_none() {
                    self.check(ctx);
                }
            }
            Msg::Text(text) => {
                self.set_draft(text);
                let link = ctx.link().clone();
                self.check_timer = Some(Timeout::new(CHECK_AFTER_MS, move || {
                    link.send_message(Msg::Check)
                }));
            }
            Msg::Check => {
                if self.fresh().is_none() {
                    self.check(ctx);
                }
            }
            Msg::Edit(at) => {
                let changed = self.finish_editing();
                match at {
                    Some(at) => self.edit(at),
                    None => self.editing = Some(Editing::default()),
                }
                if changed {
                    self.check(ctx);
                }
            }
            Msg::AddComment => {
                let changed = self.finish_editing();
                self.editing = Some(Editing {
                    comment: Some(String::new()),
                    ..Editing::default()
                });
                if changed {
                    self.check(ctx);
                }
            }
            Msg::EditField(field, value) => {
                if let Some(editing) = &mut self.editing {
                    match field {
                        "client" => editing.client = value,
                        "target" => editing.target = value,
                        "comment" => editing.comment = Some(value),
                        _ => editing.restrictions = value,
                    }
                }
            }
            Msg::EditPick(field, value) => {
                if let Some(editing) = &mut self.editing {
                    let other = value == OTHER;
                    match field {
                        "client" => {
                            editing.client_other = other;
                            if !other {
                                editing.client = value;
                            }
                        }
                        _ => {
                            editing.target_other = other;
                            if !other {
                                editing.target = value;
                            }
                        }
                    }
                }
            }
            Msg::EditLetter(letter, on) => {
                if let Some(editing) = &mut self.editing {
                    editing.granted.retain(|c| *c != letter);
                    if on {
                        editing.granted.push(letter);
                    }
                    editing.letters = letters_of(&editing.granted);
                }
            }
            Msg::EditDone => {
                if self.editing.as_ref().is_some_and(|e| !e.complete()) {
                    return Ok(false);
                }
                if self.finish_editing() {
                    self.check(ctx);
                }
            }
            Msg::EditCancel => self.editing = None,
            Msg::Move(at, up) => {
                if self.reordered() {
                    return Ok(false);
                }
                if let Some(lines) = moved(self.lines(), at, up) {
                    let other = if up { at.saturating_sub(1) } else { at + 1 };
                    if let Some(editing) = &mut self.editing {
                        editing.at = match editing.at {
                            Some(e) if e == at => Some(other),
                            Some(e) if e == other => Some(at),
                            e => e,
                        };
                    }
                    self.set_lines(lines);
                    self.check(ctx);
                }
            }
            Msg::Remove(at) => {
                let mut lines = self.lines();
                if at < lines.len() {
                    lines.remove(at);
                    self.editing = match self.editing.take() {
                        Some(editing) if editing.at == Some(at) => None,
                        Some(mut editing) => {
                            editing.at = editing.at.map(|e| if e > at { e - 1 } else { e });
                            Some(editing)
                        }
                        None => None,
                    };
                    self.set_lines(lines);
                    self.check(ctx);
                }
            }
            Msg::Discard => {
                let saved = self.rights.as_ref().map(|rights| rights.text.clone());
                self.editing = None;
                self.set_draft(saved.unwrap_or_default());
                self.check(ctx);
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
                let lines = shown_lines(&self.draft);
                let total = self.explained_rows(&lines).len();
                self.pager.apply(action, total);
            }
            Msg::Columns(action) => return Ok(self.columns.apply(action)),
            Msg::Review => {
                if !self.reviewable() || !self.worth_saving() || self.editing.is_some() {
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
            heading: None,
            enabled: true,
            draft: String::new(),
            mode: Mode::Explained,
            checked: None,
            checked_for: String::new(),
            check_timer: None,
            editing: None,
            ticked: Vec::new(),
            saved: None,
            who_names: Vec::new(),
            device_names: Vec::new(),
            search_field: SEARCH_FIELDS[0].to_owned(),
            search_term: String::new(),
            sort: Sort::ascending(RuleColumn::Line),
            pager: Pager::default(),
            columns: TableColumns::load("kerberos-access"),
            try_actor: String::new(),
            try_op: 0,
            try_target: String::new(),
            tried: None,
            moved: false,
            keep_draft: false,
        };
        page.load(ctx);
        page.common.call_graphql::<ListKerberosPrincipals, _>(
            ctx,
            list_kerberos_principals::Variables { class: None },
            Msg::Principals,
            "Error trying to fetch the principals",
        );
        page
    }

    fn rendered(&mut self, _: &Context<Self>, _: bool) {
        self.modal.init_once();
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let (controls, body) = match (&self.rights, self.enabled) {
            (_, false) => (html! {}, html! { <p>{DISABLED}</p> }),
            (None, _) => (html! {}, html! { {"Loading..."} }),
            (Some(rights), true) => (self.view_toolbar(ctx), self.view_rights(ctx, rights)),
        };
        html! {
          <div>
            <KerberosHeading tab={KerberosTab::AdminRights} info={self.heading.clone()}>{controls}</KerberosHeading>
            {body}
            { match &self.common.error {
                Some(e) => html! { <div class="alert alert-danger mt-3">{"Error: "}{e.to_string()}</div> },
                None => html! {},
            }}
          </div>
        }
    }
}

/// One line of the text as the table draws it.
struct Row<'a> {
    at: usize,
    raw: &'a str,
    view: Option<&'a LineView>,
}

impl Row<'_> {
    fn kind(&self) -> &str {
        match self.view {
            Some(view) => view.kind.as_str(),
            None if self.raw.trim().is_empty() => "",
            None if self.raw.trim_start().starts_with('#') => "comment",
            None => "rule",
        }
    }

    fn granted(&self) -> Vec<char> {
        let grants = self.view.and_then(|view| view.grants.as_ref());
        grants.map_or_else(Vec::new, |grants| {
            grants.iter().filter_map(letter).collect()
        })
    }

    fn who(&self) -> String {
        self.view
            .map_or_else(|| self.raw.to_owned(), |view| who_words(&view.client))
    }

    fn whom(&self) -> String {
        self.view
            .map_or_else(String::new, |view| for_words(view.target.as_deref()))
    }

    /// The text the search looks in, for the field it was asked to look at.
    fn searched(&self, field: &str) -> String {
        match (field, self.view) {
            ("Rights", _) => {
                let granted = self.granted();
                let named = COLUMNS.iter().filter(|(l, _)| granted.contains(l));
                let words: Vec<String> = named
                    .map(|(l, short)| format!("{short} {} {l}", words_of(*l)))
                    .collect();
                words.join(" ")
            }
            ("For", Some(view)) => {
                format!(
                    "{} {}",
                    self.whom(),
                    view.target.as_deref().unwrap_or_default()
                )
            }
            ("For", None) => String::new(),
            (_, Some(view)) => format!("{} {}", self.who(), view.client),
            (_, None) => self.raw.to_owned(),
        }
    }
}

impl AdminRights {
    fn view_toolbar(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let rules = self.mode == Mode::Explained;
        let tab = |mode: Mode, label: &'static str| {
            html! {
              <button type="button"
                class={classes!("btn", if self.mode == mode { "btn-secondary" } else { "btn-outline-secondary" })}
                aria-pressed={(self.mode == mode).to_string()}
                onclick={link.callback(move |_| Msg::Mode(mode))}>{label}</button>
            }
        };
        html! {
          <>
            { if rules { html! {
              <div class="col-auto">
                <button type="button" class="btn btn-primary" onclick={link.callback(|_| Msg::Edit(None))}>
                  <i class="bi-plus-circle me-2" aria-hidden="true"></i>
                  {"Add a rule"}
                </button>
              </div>
            }} else { html! {} }}
            <div class="col-auto">
              <div class="btn-group">{tab(Mode::Explained, "Rules")}{tab(Mode::Text, "Text")}</div>
            </div>
            { if rules { html! {
              <SearchControls
                after_lead=true
                search_field={self.search_field.clone()}
                search_term={self.search_term.clone()}
                search_fields={SEARCH_FIELDS.map(str::to_owned).to_vec()}
                on_search_field_changed={link.callback(Msg::SearchField)}
                on_search_term_changed={link.callback(Msg::SearchTerm)} />
            }} else { html! {} }}
          </>
        }
    }

    fn view_rights(&self, ctx: &Context<Self>, rights: &Rights) -> Html {
        let link = ctx.link();
        let errors = self.fresh().map_or(0, |checked| checked.errors.len());
        let whole = self
            .fresh()
            .map(|c| whole_text_errors(c.errors.iter().map(|e| (e.line, e.message.as_str()))));
        let whole_warnings = (self.mode == Mode::Explained).then(|| {
            self.fresh()
                .map(|c| whole_text_errors(c.warnings.iter().map(|w| (w.line, w.message.as_str()))))
                .unwrap_or_default()
        });
        let can_review = self.reviewable()
            && self.worth_saving()
            && self.editing.is_none()
            && !self.common.is_task_running();
        html! {
          <>
            { match &rights.start_problem {
                Some(problem) => html! { <div class="alert alert-danger">{problem}</div> },
                None => html! {},
            }}
            { for whole.unwrap_or_default().into_iter().map(|m| html! { <div class="text-danger small mb-2">{"✖ "}{m}</div> }) }
            { for whole_warnings.unwrap_or_default().into_iter().map(|m| html! { <div class="text-warning small mb-2">{"⚠ "}{m}</div> }) }
            { match self.mode {
                Mode::Explained => self.view_explained(ctx, rights),
                Mode::Text => self.view_text(ctx),
            }}
            { match &self.saved {
                Some(v) => html! { <div class="alert alert-success mt-3 mb-0">
                  {saved_words(*v, rights.holds_realm, rights.applies_live)}
                </div> },
                None => html! {},
            }}
            { if self.moved { html! {
                <div class="alert alert-warning mt-3 mb-0">
                  {"Another admin saved the rights meanwhile, so this save was refused. Your text stays here; it is checked again against what they saved."}
                  <button type="button" class="btn btn-sm btn-outline-secondary ms-2"
                    onclick={link.callback(|_| Msg::Reload)}>{"Reload the saved rights"}</button>
                </div>
            }} else { html! {} } }
            <div class="d-flex flex-wrap align-items-center gap-2 mt-3">
              <button type="button" class="btn btn-primary" disabled={!can_review}
                onclick={link.callback(|_| Msg::Review)}>
                <i class="bi-check-circle me-2" aria-hidden="true"></i>
                {"Review and save"}
              </button>
              // An open row is not in the text yet: Discard is also how it is given up.
              { if self.unsaved() || self.editing.is_some() { html! {
                <button type="button" class="btn btn-outline-secondary"
                  onclick={link.callback(|_| Msg::Discard)}>{"Discard"}</button>
              }} else { html! {} }}
              { if self.unsaved() { html! {
                <span class="badge bg-warning text-dark">{"Unsaved"}</span>
              }} else { html! {} }}
              { match errors {
                  0 => html! {},
                  1 => html! { <span class="badge bg-danger">{"1 problem"}</span> },
                  n => html! { <span class="badge bg-danger">{format!("{n} problems")}</span> },
              }}
              { if self.mode == Mode::Explained { html! {
                <button type="button" class="btn btn-outline-secondary ms-auto"
                  onclick={link.callback(|_| Msg::AddComment)}>
                  <i class="bi-chat-left-text me-2" aria-hidden="true"></i>
                  {"Add a comment"}
                </button>
              }} else { html! {} }}
            </div>
            <p class="text-muted small mt-3 mb-0">{status_words(rights)}<br />{FIRST_DECIDES}</p>
            {self.view_try(ctx)}
            {self.view_review(ctx)}
          </>
        }
    }

    /// The marks of a line's problems for the `#` cell, the messages in its title.
    fn problem_mark(&self, line: i64) -> Html {
        let Some(checked) = self.fresh() else {
            return html! {};
        };
        let said = |problems: Vec<&str>| problems.join("\n");
        let errors: Vec<&str> = checked
            .errors
            .iter()
            .filter(|e| e.line == line)
            .map(|e| e.message.as_str())
            .collect();
        let warnings: Vec<&str> = checked
            .warnings
            .iter()
            .filter(|w| w.line == line)
            .map(|w| w.message.as_str())
            .collect();
        match (errors.is_empty(), warnings.is_empty()) {
            (false, _) => html! { <span class="text-danger" title={said(errors)}>{"✖ "}</span> },
            (true, false) => {
                html! { <span class="text-warning" title={said(warnings)}>{"⚠ "}</span> }
            }
            (true, true) => html! {},
        }
    }

    fn problems_at(&self, line: i64) -> Html {
        let Some(checked) = self.fresh() else {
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

    fn decides(&self, line: i64) -> Html {
        match self.tried {
            Some((_, Some(decided))) if decided == line => {
                html! { <span class="badge bg-info text-dark">{"decides"}</span> }
            }
            _ => html! {},
        }
    }

    fn explained_rows<'a>(&'a self, lines: &[&'a str]) -> Vec<Row<'a>> {
        let editing_at = self.editing.as_ref().and_then(|editing| editing.at);
        let field = self.search_field.as_str();
        let needle = self.search_term.trim().to_lowercase();
        let mut rows: Vec<Row> = lines
            .iter()
            .enumerate()
            .map(|(at, raw)| Row {
                at,
                raw,
                view: self.view_at(at, raw),
            })
            .filter(|row| {
                let hit =
                    row.kind() == "rule" && row.searched(field).to_lowercase().contains(&needle);
                needle.is_empty() || Some(row.at) == editing_at || hit
            })
            .collect();
        let sort = self.sort;
        rows.sort_by(|a, b| {
            let in_order = a.at.cmp(&b.at);
            let rules_first = (a.kind() != "rule").cmp(&(b.kind() != "rule"));
            match sort.key {
                RuleColumn::Line => sort.directed(in_order),
                RuleColumn::Who => rules_first
                    .then_with(|| sort.directed(compare_text(&a.who(), &b.who())))
                    .then(in_order),
                RuleColumn::For => rules_first
                    .then_with(|| sort.directed(compare_text(&a.whom(), &b.whom())))
                    .then(in_order),
            }
        });
        rows
    }

    fn view_explained(&self, ctx: &Context<Self>, rights: &Rights) -> Html {
        let on_sort = ctx.link().callback(Msg::Sort);
        let on_col = ctx.link().callback(Msg::Columns);
        let lines = shown_lines(&self.draft);
        let rows = self.explained_rows(&lines);
        let total = rows.len();
        let page = self.pager.clamped_page(total);
        let visible = self.pager.slice(&rows);
        let sort = self.sort;
        let head = |spec, label, words, column, class| {
            self.columns
                .sort_header(spec, (label, words, column), sort, &on_sort, &on_col, class)
        };
        // With an error in the text the server's reading of the lines is not to be trusted:
        // each rule shows as it is written.
        let as_written = self.checked.as_ref().is_none_or(|c| !c.errors.is_empty());
        let adding = self.editing.as_ref().filter(|editing| editing.at.is_none());
        let nothing = rows.is_empty() && adding.is_none() && !lines.is_empty();
        html! {
          <>
            <div class="table-responsive">
              <table
                class="table table-hover align-middle tbl-cols"
                style={self.columns.table_style(&ACCESS_COLS)}>
                {self.columns.colgroup(&ACCESS_COLS)}
                <thead>
                  <tr>
                    {head(ACCESS_COLS[0], "#", Some("line number"), RuleColumn::Line, "")}
                    {head(ACCESS_COLS[1], "Name", None, RuleColumn::Who, "")}
                    { for COLUMNS.iter().map(|(l, short)| html! {
                      <th class="fw-bold fs-8 text-center px-1" title={words_of(*l)}>{*short}</th>
                    })}
                    {head(ACCESS_COLS[11], "For", None, RuleColumn::For, "ps-4")}
                    <th class="tbl-col-unclipped">
                      <span class="visually-hidden">{"Actions"}</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  { if page == 0 { self.view_built_in(rights) } else { html! {} } }
                  { if nothing { html! { <tr><td colspan="13" class="text-muted">{"No rule matches."}</td></tr> } } else { html! {} } }
                  { for visible.iter().map(|row| match &self.editing {
                      Some(editing) if editing.at == Some(row.at) => self.view_editing_row(ctx, editing, row.at),
                      _ => self.view_row(ctx, row, as_written),
                  })}
                  { match adding {
                      Some(editing) => self.view_editing_row(ctx, editing, lines.len()),
                      None => html! {},
                  }}
                </tbody>
              </table>
            </div>
            {self.pager.view(total, &ctx.link().callback(Msg::Page))}
            {self.view_edit_panel(ctx)}
          </>
        }
    }

    fn view_built_in(&self, rights: &Rights) -> Html {
        let built_in = self.checked.as_ref().and_then(|c| c.built_in.as_ref());
        let Some(built_in) = built_in else {
            return html! {
              <tr class="text-muted">
                <td><i class="bi-lock-fill" role="img" aria-label="Built in"></i></td>
                <td colspan="11" class="tbl-col-clip" title={rights.built_in_line.clone()}>
                  <code>{&rights.built_in_line}</code>{" "}
                  <span class="small">{"(built in)"}</span>
                </td>
                <td class="tbl-col-unclipped"></td>
              </tr>
            };
        };
        let granted: Vec<char> = built_in
            .grants
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter_map(letter)
            .collect();
        html! {
          <tr class="text-muted">
            <td class="text-nowrap">
              <i class="bi-lock-fill" role="img" aria-label="Built in"></i>
              {" "}{self.decides(0)}
            </td>
            // Its realm is this server's: the name alone keeps the column narrow.
            <td title={built_in.client.clone()}>
              {built_in.client.split('@').next().unwrap_or_default().to_owned()}
              {" "}<span class="small">{"(built in)"}</span>
            </td>
            {view_ticks(&granted)}
            { view_for_cell(&for_words(built_in.target.as_deref()), &built_in.restrictions) }
            <td class="tbl-col-unclipped"></td>
          </tr>
        }
    }

    /// A line that is not being edited: a rule, a comment, or an empty line. The rows carry no
    /// key: Yew 0.19 misplaces keyed rows when a sort reorders them.
    fn view_row(&self, ctx: &Context<Self>, row: &Row, as_written: bool) -> Html {
        let link = ctx.link();
        let at = row.at;
        let line = i64::try_from(at + 1).unwrap_or_default();
        let number = html! {
          <td class="text-nowrap">{at + 1}{" "}{self.problem_mark(line)}{self.decides(line)}</td>
        };
        let remove = html! {
          <button type="button" class="btn btn-link btn-sm px-1 text-danger" title="Remove" aria-label="Remove"
            onclick={link.callback(move |_| Msg::Remove(at))}><i class="bi-trash" aria-hidden="true"></i></button>
        };
        // A line the server has not read yet opens once it has.
        let edit = html! {
          <button type="button" class="btn btn-sm btn-outline-secondary me-1" disabled={row.view.is_none()}
            onclick={link.callback(move |_| Msg::Edit(Some(at)))}>
            <i class="bi-pencil me-1" aria-hidden="true"></i>{"Edit"}
          </button>
        };
        match (row.kind(), row.view) {
            ("rule", Some(view)) if !as_written && view.grants.is_some() => {
                let who = row.who();
                let whom = row.whom();
                html! {
                  <tr>
                    {number}
                    <td title={who.clone()}>{who}</td>
                    {view_ticks(&row.granted())}
                    {view_for_cell(&whom, &view.restrictions)}
                    <td class="text-nowrap text-end tbl-col-unclipped">{edit}{remove}</td>
                  </tr>
                }
            }
            ("rule", _) => html! {
              <tr>
                {number}
                <td colspan="11" class="tbl-col-clip" title={row.raw.to_owned()}>
                  <code>{row.raw}</code>
                </td>
                <td class="text-nowrap text-end tbl-col-unclipped">{edit}{remove}</td>
              </tr>
            },
            ("comment", _) => {
                let text = format!("# {}", comment_text(row.raw));
                html! {
                  <tr class="text-muted">
                    {number}
                    <td colspan="11" class="fst-italic tbl-col-clip" title={text.clone()}>
                      {text}
                    </td>
                    <td class="text-nowrap text-end tbl-col-unclipped">{edit}{remove}</td>
                  </tr>
                }
            }
            _ => html! {
              <tr class="text-muted">
                {number}
                <td colspan="11"></td>
                <td class="text-nowrap text-end tbl-col-unclipped">{remove}</td>
              </tr>
            },
        }
    }

    /// The line being edited, its controls in the row's own cells. `at` is where it stands, or
    /// will stand once added.
    fn view_editing_row(&self, ctx: &Context<Self>, editing: &Editing, at: usize) -> Html {
        let link = ctx.link();
        let line = i64::try_from(at + 1).unwrap_or_default();
        let existing = editing.at.is_some();
        let no_move = self.reordered() || !existing;
        let remove = match existing {
            true => link.callback(move |_| Msg::Remove(at)),
            false => link.callback(|_| Msg::EditCancel),
        };
        let actions = html! {
          <td class="text-nowrap text-end tbl-col-unclipped">
            <button type="button" class="btn btn-link btn-sm px-1" title="Move up" aria-label="Move up" disabled={no_move}
              onclick={link.callback(move |_| Msg::Move(at, true))}><i class="bi-arrow-up" aria-hidden="true"></i></button>
            <button type="button" class="btn btn-link btn-sm px-1" title="Move down" aria-label="Move down" disabled={no_move}
              onclick={link.callback(move |_| Msg::Move(at, false))}><i class="bi-arrow-down" aria-hidden="true"></i></button>
            <button type="button" class="btn btn-link btn-sm px-1 text-danger" title="Remove" aria-label="Remove"
              onclick={remove}><i class="bi-trash" aria-hidden="true"></i></button>
            <button type="button" class="btn btn-sm btn-primary ms-1" disabled={!editing.complete()}
              onclick={link.callback(|_| Msg::EditDone)}>{"Done"}</button>
          </td>
        };
        let number = html! {
          <td class="text-nowrap">
            {at + 1}{" "}
            { if existing { html! { <>{self.problem_mark(line)}{self.decides(line)}</> } } else { html! {} } }
          </td>
        };
        if let Some(text) = &editing.comment {
            return html! {
              <tr class="table-active">
                {number}
                <td colspan="11">
                  <input class="form-control form-control-sm fst-italic" type="text" placeholder="Comment"
                    aria-label="Comment" value={text.clone()}
                    oninput={link.callback(|e: InputEvent| Msg::EditField("comment", input_value(&e)))} />
                </td>
                {actions}
              </tr>
            };
        }
        // A select of the fixed entries and the known principals, then a name typed by hand.
        let picker = |name: &'static str,
                      label: &'static str,
                      choose: Option<&'static str>,
                      options: Vec<(String, String)>,
                      value: &str,
                      other: bool| {
            let known = options.iter().any(|(_, v)| v == value);
            let other = other || (!known && !value.is_empty());
            html! {
              <>
                <select class="form-select form-select-sm" aria-label={label}
                  onchange={link.callback(move |e: Event| Msg::EditPick(name, select_value(&e)))}>
                  { match choose {
                      Some(choose) => html! { <option value="" selected={!other && value.is_empty()}>{choose}</option> },
                      None => html! {},
                  }}
                  { for options.iter().map(|(label, v)| html! {
                    <option value={v.clone()} selected={!other && v == value}>{label}</option>
                  })}
                  <option value={OTHER} selected={other}>{"Other name or pattern…"}</option>
                </select>
                { if other { html! {
                  <input class="form-control form-control-sm mt-1" type="text" placeholder="name, or pattern with *"
                    aria-label={label} value={value.to_owned()}
                    oninput={link.callback(move |e: InputEvent| Msg::EditField(name, input_value(&e)))} />
                }} else { html! {} }}
              </>
            }
        };
        html! {
          <tr class="table-active">
            {number}
            <td class="tbl-col-unclipped">
              {picker("client", "Who", Some("Choose who…"), self.who_options(), &editing.client, editing.client_other)}
            </td>
            { for COLUMNS.iter().map(|(l, _)| {
                let (l, on) = (*l, editing.granted.contains(l));
                let colour = match (on, l) {
                    (true, 'e') => "btn-danger",
                    (true, _) => "btn-primary",
                    (false, _) => "btn-outline-secondary",
                };
                html! {
                  <td class="text-center tbl-col-unclipped">
                    <button type="button" class={classes!("btn", "btn-sm", "p-0", "right-toggle", colour)}
                      title={words_of(l)} aria-label={words_of(l)} aria-pressed={on.to_string()}
                      onclick={link.callback(move |_| Msg::EditLetter(l, !on))}>
                      <i class={classes!("bi-check-lg", (!on).then_some("invisible"))} aria-hidden="true"></i>
                    </button>
                  </td>
                }
            })}
            <td class="ps-4 tbl-col-unclipped">
              {picker("target", "For", None, self.for_options(), &editing.target, editing.target_other)}
            </td>
            {actions}
          </tr>
        }
    }

    /// Under the table while a rule is being edited: what the line reads as, and its limits.
    fn view_edit_panel(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let Some(editing) = self.editing.as_ref().filter(|e| e.comment.is_none()) else {
            return html! {};
        };
        let at = editing.at.unwrap_or_else(|| shown_lines(&self.draft).len());
        let line = i64::try_from(at + 1).unwrap_or_default();
        let unchanged = editing
            .at
            .is_some_and(|at| self.lines().get(at) == Some(&editing.line()));
        html! {
          <div class="d-flex flex-wrap align-items-center gap-3 p-3 mb-3 soft-panel">
            <div style="flex: 1 1 360px; min-width: 0">
              { match editing.complete() {
                  true => html! { <div><strong>{format!("Line {}", at + 1)}</strong>{" reads: "}{editing.sentence()}</div> },
                  false => html! { <div class="text-danger small">{"✖ Choose who this rule is for."}</div> },
              }}
              <div class="text-muted small"><code>{editing.line()}</code></div>
              { if unchanged { self.problems_at(line) } else { html! {} } }
              <div class="form-text">{UPPER_CASE}</div>
            </div>
            <div class="d-flex align-items-center gap-2">
              <label class="small text-muted" for="rule-limits">{"Limits"}</label>
              <input id="rule-limits" class="form-control form-control-sm" style="width: 190px" type="text"
                placeholder="e.g. -maxlife 1h" value={editing.restrictions.clone()}
                oninput={link.callback(|e: InputEvent| Msg::EditField("restrictions", input_value(&e)))} />
            </div>
          </div>
        }
    }

    fn view_text(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let problems = self.fresh().map(|checked| {
            let errors = checked.errors.iter().filter(|e| e.line != 0).map(|e| {
                html! { <div class="text-danger small">{format!("✖ Line {}: {}", e.line, e.message)}</div> }
            });
            let warnings = checked.warnings.iter().map(|w| {
                html! { <div class="text-warning small">{format!("⚠ {}", warning_label(w.line, &w.message))}</div> }
            });
            errors.chain(warnings).collect::<Html>()
        });
        html! {
          <>
            <textarea class="form-control font-monospace" rows="10" id="admin-rights-text"
              aria-label="The access rules as text"
              value={self.draft.clone()}
              oninput={link.callback(|e: InputEvent| {
                  let area: HtmlTextAreaElement = e.target_unchecked_into();
                  Msg::Text(area.value())
              })}
              onblur={link.callback(|_| Msg::Check)} />
            <p class="text-muted small mt-1">
              {"One line each: who, rights letters, then optionally a target and limits. Upper-case letters take a right away."}
            </p>
            {problems.unwrap_or_default()}
          </>
        }
    }

    fn view_try(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let answer = match &self.tried {
            None => html! {},
            Some((allowed, line)) => {
                let checked = self.fresh();
                let said = match line {
                    Some(0) => checked.and_then(|c| c.built_in.as_ref()).map(|b| {
                        sentence(
                            &b.client,
                            b.grants.as_deref().unwrap_or_default(),
                            b.target.as_deref(),
                            &b.restrictions,
                        )
                    }),
                    Some(n) => checked
                        .and_then(|c| c.lines.iter().find(|view| view.line == *n))
                        .and_then(|view| {
                            let grants = view.grants.as_ref()?;
                            Some(sentence(
                                &view.client,
                                grants,
                                view.target.as_deref(),
                                &view.restrictions,
                            ))
                        }),
                    None => None,
                };
                let class = if *allowed {
                    "alert-success"
                } else {
                    "alert-danger"
                };
                html! {
                  <div class={classes!("alert", class, "py-2", "mt-3", "mb-0")}>
                    <strong>{tried_words(*allowed, *line)}</strong>
                    {" "}{said.unwrap_or_default()}
                  </div>
                }
            }
        };
        let names = self.who_names.iter().chain(&self.device_names);
        html! {
          <div class="card my-4">
            <div class="card-body">
              <h6>{"Try it"}</h6>
              <div class="row g-2 align-items-center">
                <div class="col-auto">
                  <input class="form-control" type="text" list="kerberos-principals" placeholder="who (a principal)"
                    aria-label="Who" value={self.try_actor.clone()}
                    oninput={link.callback(|e: InputEvent| Msg::TryField("actor", input_value(&e)))} />
                </div>
                <div class="col-auto">{"wants to"}</div>
                <div class="col-auto">
                  <select class="form-select" aria-label="Operation"
                    onchange={link.callback(|e: Event| Msg::TryField("op", select_value(&e)))}>
                    { for TRY_WORDS.iter().enumerate().map(|(at, words)| html! {
                      <option value={at.to_string()} selected={self.try_op == at}>{*words}</option>
                    })}
                  </select>
                </div>
                <div class="col-auto">
                  <input class="form-control" type="text" list="kerberos-principals" placeholder="whom (empty: none)"
                    aria-label="Whom" value={self.try_target.clone()}
                    oninput={link.callback(|e: InputEvent| Msg::TryField("target", input_value(&e)))} />
                </div>
                <div class="col-auto">
                  <button type="button" class="btn btn-outline-primary" onclick={link.callback(|_| Msg::Try)}>{"Ask"}</button>
                </div>
              </div>
              <datalist id="kerberos-principals">
                { for names.map(|name| html! { <option value={name.clone()} /> }) }
              </datalist>
              {answer}
              <details class="mt-3 text-muted small">
                <summary>{"What these rules do not decide"}</summary>
                <ul class="mt-2 mb-0">
                  { for TRY_NOTES.iter().map(|note| html! { <li>{*note}</li> }) }
                </ul>
              </details>
            </div>
          </div>
        }
    }

    fn view_review(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        let checked = self.fresh().cloned();
        let (diff, warnings) = checked.map(|c| (c.diff, c.warnings)).unwrap_or_default();
        let all_ticked = (0..warnings.len()).all(|at| self.ticked.contains(&at));
        let applies = self
            .rights
            .as_ref()
            .map_or("", |r| review_words(r.holds_realm, r.applies_live));
        html! {
          <ModalDialog
            id="reviewRightsModal"
            dialog_class="modal-dialog modal-lg"
            node_ref={self.modal.node_ref()}
            title="Review and save the access rules"
            on_close={link.callback(|_| Msg::Dismiss)}
            confirm_label="Save"
            confirm_class="btn btn-primary"
            confirm_disabled={!all_ticked || self.common.is_task_running()}
            on_confirm={link.callback(|_| Msg::Save)}>
                  <pre class="small">
                    { for diff.iter().map(|d| {
                        let (mark, colour) = match d.change.as_str() {
                            "added" => ("+ ", Some("text-success")),
                            "removed" => ("- ", Some("text-danger")),
                            _ => ("  ", None),
                        };
                        let said = d.view.as_ref().map(|v| {
                            sentence(&v.client, v.grants.as_deref().unwrap_or_default(), v.target.as_deref(), &v.restrictions)
                        });
                        html! {
                          <div class={classes!(colour)}>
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
                        {warning_label(w.line, &w.message)}
                      </label>
                    </div>
                  })}
                  <p class="text-muted small mt-2">{applies}</p>
          </ModalDialog>
        }
    }
}

/// The target cell of a read-only rule row, with an optional truncated limits sub-line.
fn view_for_cell(whom: &str, restrictions: &str) -> Html {
    if restrictions.is_empty() {
        html! { <td class="ps-4" title={whom.to_owned()}>{whom}</td> }
    } else {
        let limits = format!("Limits: {restrictions}");
        html! {
          <td class="ps-4 tbl-col-multiline">
            <div class="text-truncate" title={whom.to_owned()}>{whom}</div>
            <div class="text-truncate text-muted small" title={limits.clone()}>{limits}</div>
          </td>
        }
    }
}

/// The nine rights cells of a line that is only read: a tick where the right is granted.
fn view_ticks(granted: &[char]) -> Html {
    COLUMNS
        .iter()
        .map(|(l, _)| {
            let tick = match (granted.contains(l), l) {
                (false, _) => html! {},
                (true, 'e') => html! { <i class="bi-check-lg text-danger" role="img" aria-label="granted"></i> },
                (true, _) => html! { <i class="bi-check-lg" role="img" aria-label="granted"></i> },
            };
            html! { <td class="text-center" title={words_of(*l)}>{tick}</td> }
        })
        .collect()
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
                "Saved as version 4. It applies now; the line below says when it is in effect.",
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
        assert_eq!(
            [
                warning_label(0, "lost access"),
                warning_label(3, "grants e")
            ],
            ["lost access".to_owned(), "Line 3: grants e".to_owned()]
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
    fn test_the_letters_the_toggles_write() {
        let written = |granted: &str| letters_of(&granted.chars().collect::<Vec<_>>());
        for (granted, letters, case) in [
            ("ic", "ci", "in the editor's own order"),
            ("spldmica", "*", "all eight but e"),
            ("espldmica", "*e", "all nine"),
            ("e", "e", "taking keys out alone"),
            ("", "", "nothing"),
            ("eadmcil", "admcile", "seven and e are spelled out"),
        ] {
            assert_eq!(written(granted), letters, "{case}");
        }
        assert_eq!(
            WRITTEN
                .chars()
                .filter_map(right_of)
                .filter_map(|r| letter(&r))
                .collect::<String>(),
            WRITTEN,
            "every letter the editor writes is a right the server reads"
        );
        let mut columns: Vec<char> = COLUMNS.iter().map(|(l, _)| *l).collect();
        let mut rights: Vec<char> = RIGHTS.iter().map(|(l, _)| *l).collect();
        columns.sort_unstable();
        rights.sort_unstable();
        assert_eq!(columns, rights, "the table has a column for each right");
    }

    #[test]
    fn test_a_line_edited_in_its_row() {
        let rule = Editing {
            client: " helpdesk ".to_owned(),
            letters: "xD".to_owned(),
            granted: "amcilps".chars().collect(),
            restrictions: "-maxlife 1h".to_owned(),
            ..Editing::default()
        };
        assert_eq!(
            (rule.complete(), rule.line(), rule.sentence()),
            (
                true,
                "helpdesk xD * -maxlife 1h".to_owned(),
                "helpdesk may add principals, modify principals, change passwords, look up principals, list principals, propagate the database, set keys, for every principal. Limits: -maxlife 1h.".to_owned(),
            ),
            "letters no toggle touched are written as they were, upper case included"
        );
        let nobody = Editing::default();
        let comment = |text: &str| Editing {
            comment: Some(text.to_owned()),
            ..Editing::default()
        };
        assert_eq!(
            (
                nobody.complete(),
                comment("").complete(),
                comment("").line(),
                comment(" Help desk ").line()
            ),
            (false, true, "#".to_owned(), "# Help desk".to_owned())
        );
        assert_eq!(
            ["# Help desk: resets", "#no space", "  #  two", "#"].map(comment_text),
            ["Help desk: resets", "no space", " two", ""]
        );
    }

    #[test]
    fn test_what_try_it_answers_and_what_the_table_shows() {
        assert_eq!(
            [
                tried_words(true, Some(2)),
                tried_words(false, Some(2)),
                tried_words(true, Some(0)),
                tried_words(false, None),
            ],
            [
                "Allowed by line 2.",
                "Refused by line 2.",
                "Allowed by the built-in line.",
                "Refused: no line matches.",
            ]
        );
        assert_eq!(
            [
                who_words("*"),
                who_words("*/admin"),
                for_words(None),
                for_words(Some("*")),
                for_words(Some("host/*"))
            ],
            [
                "Everyone",
                "*/admin",
                "every principal",
                "every principal",
                "host/*"
            ]
        );
        assert_eq!(
            [
                shown_lines("a l\nb l\n"),
                shown_lines("a l\n\nb l"),
                shown_lines("")
            ],
            [vec!["a l", "b l"], vec!["a l", "", "b l"], vec![]]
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
