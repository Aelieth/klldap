use lldap_auth::PASSWORD_LENGTH_UNIT;
use std::collections::{HashMap, HashSet};

pub const ROOT_OU: &str = "All";
pub const ROOT_OU_WIRE: &str = "";

pub fn ou_display_name(ou: &str, domain: Option<&str>) -> String {
    if ou == ROOT_OU || ou == ROOT_OU_WIRE {
        match domain {
            Some(d) if !d.is_empty() => d.to_uppercase(),
            _ => ROOT_OU.to_owned(),
        }
    } else {
        ou.to_owned()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OuNode {
    key: String,
    name: String,
    children: Vec<OuNode>,
}

fn build_ou_tree(ous: &[String]) -> Vec<OuNode> {
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    let mut primaries: Vec<String> = Vec::new();
    for ou in ous {
        let ou = ou.trim();
        if ou.is_empty() {
            continue;
        }
        match ou.split_once('\\') {
            Some((primary, secondary)) => {
                children
                    .entry(primary.to_owned())
                    .or_default()
                    .push(secondary.to_owned());
                if !primaries.iter().any(|p| p == primary) {
                    primaries.push(primary.to_owned());
                }
            }
            None => {
                if !primaries.iter().any(|p| p == ou) {
                    primaries.push(ou.to_owned());
                }
            }
        }
    }
    primaries.sort();
    primaries
        .into_iter()
        .map(|primary| {
            let mut secondaries = children.remove(&primary).unwrap_or_default();
            secondaries.sort();
            let kids = secondaries
                .into_iter()
                .map(|name| OuNode {
                    key: format!("{primary}\\{name}"),
                    name,
                    children: Vec::new(),
                })
                .collect();
            OuNode {
                name: primary.clone(),
                key: primary,
                children: kids,
            }
        })
        .collect()
}

fn ancestor_keys(ou: &str) -> Vec<String> {
    if ou.is_empty() {
        return Vec::new();
    }
    let mut parts: Vec<&str> = ou.split('\\').collect();
    let mut ancestors = Vec::new();
    while !parts.is_empty() {
        parts.pop();
        if parts.is_empty() {
            ancestors.push(String::new());
        } else {
            ancestors.push(parts.join("\\"));
        }
    }
    ancestors
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OuRow {
    pub key: String,
    pub prefix: String,
    pub leaf: String,
}

/// Root first, then primaries bare and secondaries prefixed `├── `/`└── ` — one source for `OuTree`.
pub fn flatten_ou_rows(ous: &[String]) -> Vec<OuRow> {
    let mut rows = vec![OuRow {
        key: ROOT_OU_WIRE.to_owned(),
        prefix: String::new(),
        leaf: ROOT_OU.to_owned(),
    }];
    for node in build_ou_tree(ous) {
        rows.push(OuRow {
            key: node.key,
            prefix: String::new(),
            leaf: node.name,
        });
        let last = node.children.len().saturating_sub(1);
        for (i, child) in node.children.into_iter().enumerate() {
            rows.push(OuRow {
                key: child.key,
                prefix: if i == last {
                    "└── "
                } else {
                    "├── "
                }
                .to_owned(),
                leaf: child.name,
            });
        }
    }
    rows
}

/// The nearest ancestor policy respecting inheritance blocks, as
/// (policy id, policy name, origin wire key). Consulted only for OUs without
/// their own policy: self-blocked → None; a blocked ancestor's own policy still
/// governs, nothing above it does.
pub fn governing_policy(
    ou_wire_key: &str,
    direct: &HashMap<String, (i64, String)>,
    blocked: &HashSet<String>,
) -> Option<(i64, String, String)> {
    if blocked.contains(ou_wire_key) {
        return None;
    }
    for ancestor in ancestor_keys(ou_wire_key) {
        if let Some((id, name)) = direct.get(&ancestor) {
            return Some((*id, name.clone(), ancestor));
        }
        if blocked.contains(&ancestor) {
            return None;
        }
    }
    None
}

pub struct CatalogText {
    pub label: &'static str,
    pub help: &'static str,
    pub placeholder: &'static str,
}

/// Human text for the v1 catalog keys; None → the page falls back to the raw
/// key and the server-supplied description.
pub fn catalog_text(key: &str) -> Option<CatalogText> {
    let (label, help, placeholder) = match key {
        "enable-mfa" => ("Require MFA", "Who must show a TOTP code to log in.", ""),
        "mfa-proof-window-seconds" => (
            "Kerberos after a code",
            "How long a password and code at a directory door let kinit through. 0: never.",
            "",
        ),
        "mfa-proof-address" => (
            "Kerberos from",
            "Whether that kinit must come from the address the code was given from.",
            "",
        ),
        "lockout-threshold" => (
            "Lock after",
            "Failed logins in a row before lockout. 0 turns lockout off.",
            "",
        ),
        "lockout-duration-seconds" => (
            "Lockout lasts",
            "How long a lockout lasts. 0 holds it until an admin unlocks.",
            "",
        ),
        "lockout-action" => (
            "At the limit",
            "Lock the account, or refuse only the address the failures came from.",
            "",
        ),
        "lockout-ceiling" => (
            "Lock after, any address",
            "When only the address is refused, the account itself still locks after this many failures in a row.",
            "",
        ),
        "password-min-length" => (
            "Minimum password length",
            "Fewest characters in a new password, 8 to 128.",
            "",
        ),
        "login-hours" => (
            "Login hours",
            "Allowed sign-in days and times. No windows means always.",
            "mon-fri 08:00-18:00",
        ),
        "allowed-networks" => (
            "Allowed networks",
            "CIDRs with a prefix, comma-separated. Empty: any.",
            "10.0.0.0/8, 2001:db8::/32",
        ),
        "inactivity-days" => (
            "Disable after idle",
            "Refuses sign-in after this many days without one; an admin re-enables the user. 0 turns it off.",
            "",
        ),
        _ => return None,
    };
    Some(CatalogText {
        label,
        help,
        placeholder,
    })
}

/// The card a rule stands in on the Policy Editor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleGroup {
    Mfa,
    Lockout,
    SignIn,
    /// A key this page has no words for: a newer server's.
    Other,
}

impl RuleGroup {
    pub const ALL: [Self; 4] = [Self::Mfa, Self::Lockout, Self::SignIn, Self::Other];

    pub fn title(self) -> &'static str {
        match self {
            Self::Mfa => "MFA",
            Self::Lockout => "Lockout",
            Self::SignIn => "Sign-in",
            Self::Other => "Other",
        }
    }
}

pub fn rule_group(key: &str) -> RuleGroup {
    match key {
        "enable-mfa" | "mfa-proof-window-seconds" | "mfa-proof-address" => RuleGroup::Mfa,
        "lockout-threshold" | "lockout-duration-seconds" | "lockout-action" | "lockout-ceiling" => {
            RuleGroup::Lockout
        }
        "password-min-length" | "login-hours" | "allowed-networks" | "inactivity-days" => {
            RuleGroup::SignIn
        }
        _ => RuleGroup::Other,
    }
}

/// How the page names one of a rule's fixed values. The value itself goes to the server as it is.
pub fn option_label(key: &str, token: &str) -> Option<&'static str> {
    Some(match (key, token) {
        ("enable-mfa", "off") => "Off",
        ("enable-mfa", "enabled") => "Enrolled users",
        ("enable-mfa", "always") => "Everyone",
        ("mfa-proof-address", "any-address") => "Any address",
        ("mfa-proof-address", "same-address") => "Same address as the code",
        ("lockout-action", "lock") => "Lock the account",
        ("lockout-action", "slow-source") => "Refuse that address",
        _ => return None,
    })
}

/// What a whole-number rule counts, as the page says it after the number.
pub fn value_suffix(key: &str) -> Option<&'static str> {
    match key {
        "lockout-threshold" | "lockout-ceiling" => Some("tries"),
        "password-min-length" => Some(PASSWORD_LENGTH_UNIT),
        "inactivity-days" => Some("days"),
        _ => None,
    }
}

/// Whether a rule's number is a length of time in seconds: the page then offers a unit for it.
pub fn is_duration(key: &str) -> bool {
    key.ends_with("-seconds")
}

/// The unit a length of time is typed in. The server only ever sees seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DurationUnit {
    Seconds,
    Minutes,
    Hours,
    Days,
}

impl DurationUnit {
    pub const ALL: [Self; 4] = [Self::Seconds, Self::Minutes, Self::Hours, Self::Days];

    pub fn seconds(self) -> i64 {
        match self {
            Self::Seconds => 1,
            Self::Minutes => 60,
            Self::Hours => 3600,
            Self::Days => 86400,
        }
    }

    /// The value of the unit's option.
    pub fn token(self) -> &'static str {
        match self {
            Self::Seconds => "s",
            Self::Minutes => "m",
            Self::Hours => "h",
            Self::Days => "d",
        }
    }

    pub fn words(self) -> &'static str {
        match self {
            Self::Seconds => "seconds",
            Self::Minutes => "minutes",
            Self::Hours => "hours",
            Self::Days => "days",
        }
    }

    pub fn from_token(token: &str) -> Self {
        let found = Self::ALL.into_iter().find(|unit| unit.token() == token);
        found.unwrap_or(Self::Seconds)
    }

    /// The largest unit that holds `seconds` with nothing left over.
    pub fn of(seconds: i64) -> Self {
        let fits = |unit: &Self| seconds >= unit.seconds() && seconds % unit.seconds() == 0;
        let found = Self::ALL.into_iter().rev().find(fits);
        found.unwrap_or(Self::Seconds)
    }
}

/// A length of time in its largest whole unit: "15 min", "2 h", "45 s".
pub fn span_words(seconds: i64) -> String {
    let unit = DurationUnit::of(seconds);
    let words = match unit {
        DurationUnit::Seconds => "s",
        DurationUnit::Minutes => "min",
        DurationUnit::Hours => "h",
        DurationUnit::Days => "d",
    };
    format!("{} {words}", seconds / unit.seconds())
}

pub fn zone_note(zone: Option<&str>) -> Option<String> {
    zone.map(str::trim)
        .filter(|zone| !zone.is_empty())
        .map(|zone| format!("judged in {zone}"))
}

pub const LOGIN_DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
pub const DEFAULT_LOGIN_HOURS: &str = "Mon-Fri 09:00-17:00";

/// One structured login-hours window (`DAY[-DAY] HH:MM-HH:MM`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginWindow {
    pub from_day: usize,
    pub to_day: usize,
    pub start: String,
    pub end: String,
}

impl Default for LoginWindow {
    fn default() -> Self {
        Self {
            from_day: 0,
            to_day: 4,
            start: "09:00".to_owned(),
            end: "17:00".to_owned(),
        }
    }
}

fn parse_login_day(name: &str) -> Option<usize> {
    LOGIN_DAYS
        .iter()
        .position(|day| day.eq_ignore_ascii_case(name))
}

fn valid_hhmm(value: &str, allow_24: bool) -> bool {
    if allow_24 && value == "24:00" {
        return true;
    }
    let Some((h, m)) = value.split_once(':') else {
        return false;
    };
    if h.len() != 2
        || m.len() != 2
        || !h.bytes().all(|b| b.is_ascii_digit())
        || !m.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    matches!((h.parse::<u8>(), m.parse::<u8>()), (Ok(0..=23), Ok(0..=59)))
}

/// Parses a `login-hours` string into dropdown rows, or `None` if malformed.
pub fn parse_login_windows(value: &str) -> Option<Vec<LoginWindow>> {
    if value.trim().is_empty() {
        return Some(Vec::new());
    }
    value
        .split(';')
        .map(|part| {
            let (days, times) = part.trim().rsplit_once(' ')?;
            let mut day_parts = days.split('-');
            let from_day = parse_login_day(day_parts.next()?)?;
            let to_day = match day_parts.next() {
                None => from_day,
                Some(last) => parse_login_day(last)?,
            };
            if day_parts.next().is_some() {
                return None;
            }
            let (start, end) = times.split_once('-')?;
            if !valid_hhmm(start, false) || !valid_hhmm(end, true) {
                return None;
            }
            Some(LoginWindow {
                from_day,
                to_day,
                start: start.to_owned(),
                end: end.to_owned(),
            })
        })
        .collect()
}

pub fn format_login_windows(windows: &[LoginWindow]) -> String {
    windows
        .iter()
        .map(|w| {
            let from = LOGIN_DAYS[w.from_day];
            let to = LOGIN_DAYS[w.to_day];
            if w.from_day == w.to_day {
                format!("{from} {}-{}", w.start, w.end)
            } else {
                format!("{from}-{to} {}-{}", w.start, w.end)
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Half-hour options for login-hours dropdowns, preserving any exact stored minute.
pub fn login_time_options(include_end: bool, current: &str) -> Vec<String> {
    let mut options: Vec<String> = (usize::from(include_end)..48)
        .map(|slot| format!("{:02}:{:02}", slot / 2, (slot % 2) * 30))
        .collect();
    if include_end {
        options.push("24:00".to_owned());
    }
    if !current.is_empty() && !options.iter().any(|t| t == current) {
        options.push(current.to_owned());
        options.sort();
    }
    options
}

pub fn seen_as_note(address: Option<&str>) -> String {
    format!("The server sees you as {}", address.unwrap_or("unknown"))
}

pub const SAVED_CLASS: &str = "alert alert-success mt-3";
pub const SAVE_WARNING_CLASS: &str = "alert alert-warning mt-3 wb-save-warning";

/// A warning does not undo the save: the success line stays, each warning follows it.
pub fn after_save(message: String, warnings: Vec<String>) -> Vec<(&'static str, String)> {
    std::iter::once((SAVED_CLASS, message))
        .chain(
            warnings
                .into_iter()
                .map(|warning| (SAVE_WARNING_CLASS, warning)),
        )
        .collect()
}

pub const REFUSED_CLASS: &str = "alert alert-warning mt-3 wb-save-refused";
pub const REFUSED_AFTER_WARNING: &str = "The server refused the next request: this session is outside the list now. The way back is on the host: lldap policy-unlink, as the warning above names it.";

/// A 401 right after a warned save is the warning come true: said in words, not as an error.
pub fn note_refusal(saved: &mut Vec<(&'static str, String)>, error: &str) -> bool {
    let warned = saved.iter().any(|(class, _)| *class == SAVE_WARNING_CLASS);
    if !warned || !error.contains("[401 ") {
        return false;
    }
    if !saved.iter().any(|(class, _)| *class == REFUSED_CLASS) {
        saved.push((REFUSED_CLASS, REFUSED_AFTER_WARNING.to_owned()));
    }
    true
}

pub fn kept_error<E>(shown: Option<E>, late: Option<E>) -> Option<E> {
    shown.or(late)
}

pub fn format_item_value(key: &str, value: &str) -> String {
    if let Some(words) = option_label(key, value) {
        return words.to_owned();
    }
    let zero = match key {
        "mfa-proof-window-seconds" => Some("never"),
        "lockout-threshold" | "inactivity-days" => Some("off"),
        "lockout-duration-seconds" => Some("until unlocked"),
        _ => None,
    };
    match (key, zero, value_suffix(key)) {
        ("login-hours", ..) if value.is_empty() => "always".to_owned(),
        ("allowed-networks", ..) if value.is_empty() => "any".to_owned(),
        (_, Some(zero), _) if value == "0" => zero.to_owned(),
        (_, _, Some(suffix)) => format!("{value} {suffix}"),
        _ if is_duration(key) => match value.parse() {
            Ok(seconds) => span_words(seconds),
            Err(_) => value.to_owned(),
        },
        _ => value.to_owned(),
    }
}

pub const POLICY_COLORS: [&str; 6] = [
    "#3b82c4", "#e07a2f", "#4a9d5f", "#8e5bb8", "#c94f7c", "#3aa6a6",
];

pub fn policy_color(id: i64) -> &'static str {
    POLICY_COLORS[(id - 1).rem_euclid(POLICY_COLORS.len() as i64) as usize]
}

pub struct DraftEntry {
    pub key: String,
    pub label: String,
    pub enabled: bool,
    pub value: String,
    pub int_range: Option<(i64, i64)>,
    /// The unit `value` is typed in, for a length of time: it is submitted in seconds.
    pub unit: Option<DurationUnit>,
}

/// Editor gate before submit: the trimmed name is 1..=64 characters, every
/// ticked int is whole and in its catalog range (normalized to `n.to_string()`,
/// matching the server; a length of time first turned into seconds), and at
/// least one rule is ticked. Ok = the (key, value)
/// items to submit; Err = the inline error line. Unticked rows are ignored.
pub fn validate_draft_items(
    name: &str,
    entries: &[DraftEntry],
) -> Result<Vec<(String, String)>, String> {
    let name_chars = name.trim().chars().count();
    if name_chars == 0 || name_chars > 64 {
        return Err("Policy name must be 1 to 64 characters".to_owned());
    }
    let mut items = Vec::new();
    for entry in entries.iter().filter(|e| e.enabled) {
        let value = entry.value.trim();
        if let Some((min, max)) = entry.int_range {
            let n: i64 = value
                .parse()
                .map_err(|_| format!("{}: must be a whole number", entry.label))?;
            let n = match entry.unit {
                Some(unit) => n.checked_mul(unit.seconds()).unwrap_or(i64::MAX),
                None => n,
            };
            if n < min || n > max {
                let (min, max) = match entry.unit {
                    Some(_) => (span_words(min), span_words(max)),
                    None => (min.to_string(), max.to_string()),
                };
                return Err(format!("{}: must be between {min} and {max}", entry.label));
            }
            items.push((entry.key.clone(), n.to_string()));
        } else {
            items.push((entry.key.clone(), value.to_owned()));
        }
    }
    if items.is_empty() {
        return Err("Tick at least one rule for this policy to set".to_owned());
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ou_display_name() {
        for (row, ou, domain, expected) in [
            ("root All", ROOT_OU, Some("example.com"), "EXAMPLE.COM"),
            (
                "root empty key",
                ROOT_OU_WIRE,
                Some("example.com"),
                "EXAMPLE.COM",
            ),
            ("empty domain", ROOT_OU, None, "All"),
            ("blank domain", ROOT_OU, Some(""), "All"),
            ("ordinary OU", "people", Some("example.com"), "people"),
            (
                "secondary OU",
                "people\\labs",
                Some("example.com"),
                "people\\labs",
            ),
        ] {
            assert_eq!(ou_display_name(ou, domain), expected, "{row}");
        }
    }

    fn row(key: &str, prefix: &str, leaf: &str) -> OuRow {
        OuRow {
            key: key.to_owned(),
            prefix: prefix.to_owned(),
            leaf: leaf.to_owned(),
        }
    }

    #[test]
    fn test_flatten_ou_rows() {
        let ous = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for (name, input, expected) in [
            (
                "empty input keeps the root",
                ous(&[]),
                vec![row("", "", "All")],
            ),
            (
                "primary alone has no prefix",
                ous(&["people"]),
                vec![row("", "", "All"), row("people", "", "people")],
            ),
            (
                "two secondaries get branch then corner",
                ous(&["people", "people\\labs", "people\\admin"]),
                vec![
                    row("", "", "All"),
                    row("people", "", "people"),
                    row("people\\admin", "├── ", "admin"),
                    row("people\\labs", "└── ", "labs"),
                ],
            ),
            (
                "single secondary gets the corner",
                ous(&["people\\labs"]),
                vec![
                    row("", "", "All"),
                    row("people", "", "people"),
                    row("people\\labs", "└── ", "labs"),
                ],
            ),
            (
                "primaries sort and blanks are skipped",
                ous(&["zoo", "  ", "alpha"]),
                vec![
                    row("", "", "All"),
                    row("alpha", "", "alpha"),
                    row("zoo", "", "zoo"),
                ],
            ),
        ] {
            assert_eq!(flatten_ou_rows(&input), expected, "{name}");
        }
    }

    #[test]
    fn test_governing_policy() {
        let mut direct = HashMap::new();
        direct.insert(String::new(), (1, "Base".to_owned()));
        direct.insert("people".to_owned(), (2, "Hours".to_owned()));
        let empty = HashSet::new();
        let block = |k: &str| HashSet::from([k.to_owned()]);

        for (name, ou, direct_map, blocked, expected) in [
            (
                "nearest ancestor wins",
                "people\\labs",
                &direct,
                &empty,
                Some((2, "Hours".to_owned(), "people".to_owned())),
            ),
            (
                "block on self → none",
                "people\\labs",
                &direct,
                &block("people\\labs"),
                None,
            ),
            (
                "blocked primary still governs with its own policy",
                "people\\labs",
                &direct,
                &block("people"),
                Some((2, "Hours".to_owned(), "people".to_owned())),
            ),
            ("root has no ancestors", ROOT_OU_WIRE, &direct, &empty, None),
        ] {
            assert_eq!(
                governing_policy(ou, direct_map, blocked),
                expected,
                "{name}"
            );
        }
        let mut root_only = HashMap::new();
        root_only.insert(String::new(), (1, "Base".to_owned()));
        assert_eq!(
            governing_policy("people\\labs", &root_only, &block("people")),
            None,
            "block on a bare primary cuts the root off"
        );
    }

    #[test]
    fn test_catalog_text() {
        assert_eq!(catalog_text("enable-mfa").unwrap().label, "Require MFA");
        assert_eq!(
            catalog_text("password-min-length").unwrap().label,
            "Minimum password length"
        );
        assert_eq!(
            catalog_text("login-hours").unwrap().placeholder,
            "mon-fri 08:00-18:00"
        );
        assert_eq!(
            catalog_text("mfa-proof-window-seconds").unwrap().label,
            "Kerberos after a code"
        );
        assert_eq!(rule_group("lockout-ceiling"), RuleGroup::Lockout);
        assert_eq!(rule_group("future-key"), RuleGroup::Other);
        assert_eq!(option_label("enable-mfa", "always"), Some("Everyone"));
        assert_eq!(option_label("enable-mfa", "future-token"), None);
        assert!(catalog_text("future-key").is_none(), "unknown key → None");
    }

    #[test]
    fn test_the_inactivity_item_is_worded_as_the_catalog_says() {
        let text = catalog_text("inactivity-days").unwrap();
        assert_eq!(
            (text.label, text.help, text.placeholder),
            (
                "Disable after idle",
                "Refuses sign-in after this many days without one; an admin re-enables the user. 0 turns it off.",
                "",
            )
        );
    }

    #[test]
    fn test_the_login_hours_field_names_the_servers_zone() {
        for (zone, expected) in [
            (Some("UTC"), Some("judged in UTC")),
            (Some("Europe/Berlin"), Some("judged in Europe/Berlin")),
            (Some(""), None),
            (Some("  "), None),
            (None, None),
        ] {
            assert_eq!(zone_note(zone).as_deref(), expected, "{zone:?}");
        }
        let parsed = parse_login_windows("mon-fri 08:15-18:00; sat 09:00-24:00").unwrap();
        assert_eq!(
            format_login_windows(&parsed),
            "Mon-Fri 08:15-18:00; Sat 09:00-24:00"
        );
        assert_eq!(parse_login_windows(""), Some(Vec::new()));
        assert_eq!(parse_login_windows("nope"), None);
        assert!(login_time_options(false, "08:15").contains(&"08:15".to_owned()));
        assert!(login_time_options(true, "24:00").last().map(String::as_str) == Some("24:00"));
    }

    #[test]
    fn test_the_page_says_which_address_the_server_sees() {
        for (address, expected) in [
            (Some("172.17.0.1"), "The server sees you as 172.17.0.1"),
            (Some("2001:db8::7"), "The server sees you as 2001:db8::7"),
            (None, "The server sees you as unknown"),
        ] {
            assert_eq!(seen_as_note(address), expected, "{address:?}");
        }
    }

    #[test]
    fn test_a_save_shows_its_warnings_after_the_success_line() {
        let warned = "allowed-networks: the list that now applies to you does not contain the address the server sees you as (172.17.0.1). The way back, on the host: lldap policy-unlink --config-file <config> 'people'";
        assert_eq!(
            after_save("Policy saved".to_owned(), vec![warned.to_owned()]),
            vec![
                ("alert alert-success mt-3", "Policy saved".to_owned()),
                (
                    "alert alert-warning mt-3 wb-save-warning",
                    warned.to_owned()
                ),
            ]
        );
        assert_eq!(
            after_save("Policy Desk set on people".to_owned(), Vec::new()),
            vec![(
                "alert alert-success mt-3",
                "Policy Desk set on people".to_owned()
            )]
        );
    }

    #[test]
    fn test_a_refusal_after_a_warned_save_is_said_with_the_way_back() {
        let warned = "allowed-networks: the list that now applies to you does not contain the address the server sees you as (unknown). The way back, on the host: lldap policy-unlink --config-file <config> '(root)'";
        let refused =
            "Error trying to fetch effective policy items[401 Unauthorized]: Access refused";
        let failed =
            "Error trying to fetch effective policy items[500 Internal Server Error]: down";
        let said = "The server refused the next request: this session is outside the list now. The way back is on the host: lldap policy-unlink, as the warning above names it.";
        let saved = || after_save("Policy saved".to_owned(), vec![warned.to_owned()]);
        let mut lines = saved();
        let first = note_refusal(&mut lines, refused);
        let again = note_refusal(&mut lines, refused);
        assert_eq!(
            (first, again, lines),
            (
                true,
                true,
                vec![
                    ("alert alert-success mt-3", "Policy saved".to_owned()),
                    (
                        "alert alert-warning mt-3 wb-save-warning",
                        warned.to_owned()
                    ),
                    ("alert alert-warning mt-3 wb-save-refused", said.to_owned()),
                ]
            ),
            "the warning stays, one line says the refusal and the way back"
        );
        let unwarned = after_save("Policy saved".to_owned(), Vec::new());
        for (label, mut lines, error) in [
            ("another failure after a warning", saved(), failed),
            ("a refusal after a save with no warning", unwarned, refused),
        ] {
            let before = lines.clone();
            assert_eq!(
                (note_refusal(&mut lines, error), lines),
                (false, before),
                "{label} stays an error"
            );
        }
    }

    #[test]
    fn test_a_late_answer_keeps_the_error_already_shown() {
        assert_eq!(
            [
                kept_error(Some("refused"), None),
                kept_error(Some("refused"), Some("late")),
                kept_error(None, Some("late")),
                kept_error(None, None),
            ],
            [Some("refused"), Some("refused"), Some("late"), None]
        );
    }

    #[test]
    fn test_format_item_value() {
        for (name, key, value, expected) in [
            ("mfa token by its name", "enable-mfa", "always", "Everyone"),
            ("an unknown token verbatim", "enable-mfa", "later", "later"),
            ("empty hours mean always", "login-hours", "", "always"),
            (
                "set hours verbatim",
                "login-hours",
                "mon 08:00-18:00",
                "mon 08:00-18:00",
            ),
            ("empty networks mean any", "allowed-networks", "", "any"),
            (
                "set networks verbatim",
                "allowed-networks",
                "10.0.0.0/8",
                "10.0.0.0/8",
            ),
            ("zero inactivity is off", "inactivity-days", "0", "off"),
            ("no window", "mfa-proof-window-seconds", "0", "never"),
            ("a window", "mfa-proof-window-seconds", "600", "10 min"),
            (
                "the tie by its name",
                "mfa-proof-address",
                "same-address",
                "Same address as the code",
            ),
            ("inactivity gets a unit", "inactivity-days", "90", "90 days"),
            ("zero threshold is off", "lockout-threshold", "0", "off"),
            ("threshold gets tries", "lockout-threshold", "5", "5 tries"),
            ("ceiling gets tries", "lockout-ceiling", "100", "100 tries"),
            (
                "the action by its name",
                "lockout-action",
                "slow-source",
                "Refuse that address",
            ),
            (
                "duration in its largest whole unit",
                "lockout-duration-seconds",
                "900",
                "15 min",
            ),
            (
                "a duration that fits no larger unit",
                "lockout-duration-seconds",
                "90",
                "90 s",
            ),
            (
                "a duration of 0 holds",
                "lockout-duration-seconds",
                "0",
                "until unlocked",
            ),
            (
                "min length gets characters",
                "password-min-length",
                "12",
                "12 characters",
            ),
            ("unknown key verbatim", "future-key", "x", "x"),
        ] {
            assert_eq!(format_item_value(key, value), expected, "{name}");
        }
    }

    #[test]
    fn test_policy_color() {
        let first_six: HashSet<_> = (1..=6).map(policy_color).collect();
        assert_eq!(first_six.len(), 6, "ids 1-6 get distinct colors");
        assert_eq!(policy_color(7), policy_color(1), "palette wraps at seven");
    }

    #[test]
    fn test_validate_draft_items() {
        let entry = |key: &str, enabled, value: &str, int_range| DraftEntry {
            key: key.to_owned(),
            label: format!("Label {key}"),
            enabled,
            value: value.to_owned(),
            int_range,
            unit: None,
        };
        let timed = |value: &str, unit| DraftEntry {
            unit: Some(unit),
            ..entry("lockout-duration-seconds", true, value, Some((0, 604800)))
        };
        assert_eq!(
            validate_draft_items("P", &[timed("15", DurationUnit::Minutes)]),
            Ok(vec![(
                "lockout-duration-seconds".to_owned(),
                "900".to_owned()
            )]),
            "a length of time is submitted in seconds"
        );
        assert_eq!(
            validate_draft_items("P", &[timed("8", DurationUnit::Days)]),
            Err("Label lockout-duration-seconds: must be between 0 s and 7 d".to_owned()),
        );
        assert_eq!(
            [0, 59, 60, 5400, 7200, 172800].map(DurationUnit::of),
            [
                DurationUnit::Seconds,
                DurationUnit::Seconds,
                DurationUnit::Minutes,
                DurationUnit::Minutes,
                DurationUnit::Hours,
                DurationUnit::Days,
            ]
        );
        assert_eq!(DurationUnit::from_token("h"), DurationUnit::Hours);
        let ok = validate_draft_items(
            "  Front Desk  ",
            &[
                entry("enable-mfa", true, "always", None),
                entry("lockout-threshold", true, " 7 ", Some((0, 100))),
                entry("login-hours", false, "garbage everywhere", None),
            ],
        )
        .unwrap();
        assert_eq!(
            ok,
            vec![
                ("enable-mfa".to_owned(), "always".to_owned()),
                ("lockout-threshold".to_owned(), "7".to_owned()),
            ],
            "ints normalize, disabled garbage is ignored"
        );

        let one = [entry("enable-mfa", true, "off", None)];
        for (name, policy_name, entries, expected_err) in [
            ("empty name", "   ", &one[..], "1 to 64 characters"),
            (
                "sixty-five chars refused",
                &"é".repeat(65) as &str,
                &one[..],
                "1 to 64 characters",
            ),
            (
                "fractional int",
                "P",
                &[entry("lockout-threshold", true, "1.5", Some((0, 100)))][..],
                "whole number",
            ),
            (
                "out of range names the range",
                "P",
                &[entry("lockout-threshold", true, "101", Some((0, 100)))][..],
                "between 0 and 100",
            ),
            (
                "nothing ticked",
                "P",
                &[entry("enable-mfa", false, "off", None)][..],
                "at least one rule",
            ),
        ] {
            let err = validate_draft_items(policy_name, entries).unwrap_err();
            assert!(err.contains(expected_err), "{name}: {err}");
        }
        assert!(
            validate_draft_items(&"é".repeat(64), &one).is_ok(),
            "sixty-four multibyte chars pass"
        );
    }
}
