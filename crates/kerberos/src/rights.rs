use krb5_kdc::{Acl, AdminOp};
use lldap_domain_handlers::admin_rights::{
    AdminRightsParser, Decision, LineKind, LineView, NOT_A_NAME, RightsCheck, RightsOp,
    RightsProblem, built_in_line, split_line, text_problems,
};

/// kerber-rust's own parser and matcher, for the page: the built-in line always comes first.
pub struct KerberRustRights;

fn with_built_in(text: &str, realm: &str) -> String {
    format!("{}\n{text}", built_in_line(realm))
}

fn op(op: RightsOp) -> AdminOp {
    match op {
        RightsOp::Create => AdminOp::Create,
        RightsOp::Delete => AdminOp::Delete,
        RightsOp::Ktadd => AdminOp::Ktadd,
        RightsOp::ChangePassword => AdminOp::ChangePassword,
        RightsOp::Inquire => AdminOp::Inquire,
        RightsOp::Extract => AdminOp::Extract,
        RightsOp::Modify => AdminOp::Modify,
        RightsOp::SetKey => AdminOp::SetKey,
        RightsOp::List => AdminOp::List,
    }
}

/// `name` as the matcher reads it, realm added; refused unless it is a well-formed principal.
fn principal(name: &str, realm: &str) -> Result<String, String> {
    let refused = || format!("{name} {NOT_A_NAME}");
    if name.trim() != name || name.is_empty() {
        return Err(refused());
    }
    let (parsed, in_realm) =
        krb5_types::principal_from_unparsed(name, realm).map_err(|_| refused())?;
    krb5_kdc::lookup_principal_id(&parsed, &in_realm).ok_or_else(refused)
}

/// Whether one line decides for this actor and target, asked of kerber-rust alone: the line on
/// its own against the line followed by a catch-all. Equal answers are the line's own.
fn line_matches(line: &str, realm: &str, actor: &str, target: Option<&str>) -> Option<bool> {
    let alone = Acl::parse_with_realm(line, realm).ok()?;
    let caught = Acl::parse_with_realm(&format!("{line}\n* *e"), realm).ok()?;
    let ask = |acl: &Acl| acl.allows(actor, AdminOp::Inquire, target);
    Some(ask(&alone) == ask(&caught))
}

/// The built-in line as line 0, then the text's own lines.
fn numbered(text: &str, realm: &str) -> Vec<(usize, String)> {
    let own = text
        .split('\n')
        .enumerate()
        .map(|(at, line)| (at + 1, line.to_owned()));
    std::iter::once((0, built_in_line(realm)))
        .chain(own)
        .collect()
}

/// A wildcard component, escaped or not: `\*` parses to the same `*`.
fn has_star(pattern: &str) -> bool {
    pattern
        .split(['/', '@'])
        .any(|component| component.trim_start_matches('\\').starts_with('*'))
}

/// Errors at their line; when no line fails alone, the whole text's error at line 0.
fn located(whole: Option<String>, mut lines: Vec<RightsProblem>) -> Vec<RightsProblem> {
    if let (Some(message), true) = (whole, lines.is_empty()) {
        lines.push(RightsProblem { line: 0, message });
    }
    lines
}

fn wild_target(target: &Option<String>) -> Option<&str> {
    target.as_deref().filter(|target| *target != "*")
}

/// The earlier line that always decides first, where that can be proved; else none.
fn never_reached(
    view: &LineView,
    text: &str,
    earlier: &[(usize, String)],
    realm: &str,
) -> Option<usize> {
    let target = wild_target(&view.target);
    if has_star(&view.client) || target.is_some_and(has_star) {
        return earlier.iter().find_map(|(at, line)| {
            let before = split_line(*at, line);
            let same = before.kind == LineKind::Rule
                && before.client == view.client
                && wild_target(&before.target) == target;
            same.then_some(*at)
        });
    }
    let actor = principal(&view.client, realm).ok()?;
    let target = target
        .map(|target| principal(target, realm))
        .transpose()
        .ok()?;
    if line_matches(text, realm, &actor, target.as_deref()) != Some(true) {
        return None;
    }
    earlier
        .iter()
        .find(|(_, line)| line_matches(line, realm, &actor, target.as_deref()) == Some(true))
        .map(|(at, _)| *at)
}

fn warnings(text: &str, views: &[LineView], realm: &str) -> Vec<RightsProblem> {
    let lines = numbered(text, realm);
    let mut found = Vec::new();
    for view in views.iter().filter(|view| view.kind == LineKind::Rule) {
        let own = &lines[view.line].1;
        let mut say = |message: String| {
            found.push(RightsProblem {
                line: view.line,
                message,
            })
        };
        if view.client.starts_with('#') {
            say(
                "is a rule, not a comment: a comment's # must be the line's first character"
                    .to_owned(),
            );
        }
        if let Some(target) = view
            .target
            .as_deref()
            .filter(|target| target.starts_with('#'))
        {
            say(format!("{target} is read as the target, not as a comment"));
        }
        if view.letters.contains('e') {
            say("grants e: keys can be taken out of the database".to_owned());
        }
        if view.client == "*" {
            say("applies to every principal: its client is * alone".to_owned());
        }
        if let Some(first) = never_reached(view, own, &lines[..view.line], realm) {
            say(match first {
                0 => "is never reached: the built-in line decides first".to_owned(),
                first => format!("is never reached: line {first} decides first"),
            });
        }
    }
    found
}

impl AdminRightsParser for KerberRustRights {
    fn check(&self, text: &str, realm: &str) -> RightsCheck {
        let lines: Vec<LineView> = text
            .split('\n')
            .enumerate()
            .map(|(at, line)| split_line(at + 1, line))
            .collect();
        let mut errors = text_problems(text);
        if errors.is_empty()
            && let Err(whole) = Acl::parse_with_realm(&with_built_in(text, realm), realm)
        {
            let alone = text.split('\n').enumerate().filter_map(|(at, line)| {
                let parsed = Acl::parse_with_realm(&with_built_in(line, realm), realm);
                parsed.err().map(|e| RightsProblem {
                    line: at + 1,
                    message: e.to_string(),
                })
            });
            errors = located(Some(whole.to_string()), alone.collect());
        }
        let warnings = match errors.is_empty() {
            true => warnings(text, &lines, realm),
            false => Vec::new(),
        };
        RightsCheck {
            errors,
            warnings,
            lines,
        }
    }

    fn decide(
        &self,
        text: &str,
        realm: &str,
        actor: &str,
        asked: RightsOp,
        target: Option<&str>,
    ) -> Result<Decision, String> {
        let actor = principal(actor, realm)?;
        let target = target.map(|target| principal(target, realm)).transpose()?;
        if let Some(problem) = text_problems(text).first() {
            return Err(format!("line {}: {}", problem.line, problem.message));
        }
        let full = with_built_in(text, realm);
        let acl = Acl::parse_with_realm(&full, realm).map_err(|e| e.to_string())?;
        let allowed = acl.allows(&actor, op(asked), target.as_deref());
        let line = numbered(text, realm)
            .into_iter()
            .filter(|(at, line)| split_line(*at, line).kind == LineKind::Rule)
            .find(|(_, line)| line_matches(line, realm, &actor, target.as_deref()) == Some(true))
            .map(|(at, _)| at);
        Ok(Decision { allowed, line })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    const REALM: &str = "EXAMPLE.COM";

    #[test]
    fn test_a_check_names_each_line_the_parser_refuses() {
        let lines = |text: &str| -> Vec<usize> {
            KerberRustRights
                .check(text, REALM)
                .errors
                .iter()
                .map(|e| e.line)
                .collect()
        };
        assert_eq!(
            (
                lines("*/admin@EXAMPLE.COM *\nhelpdesk@EXAMPLE.COM ci"),
                lines("helpdesk ci\nbad zz\n# comment"),
                lines("a ci\n# note \\\nb ci"),
                lines("a c\0i"),
                lines("a ci\r\nb l"),
            ),
            (vec![], vec![2], vec![2], vec![1], vec![1])
        );
    }

    #[test]
    fn test_try_it_names_the_deciding_line_and_refuses_a_malformed_name_first() {
        let text = "helpdesk ci\nbob@EXAMPLE.COM D\n*/admin@EXAMPLE.COM l";
        let ask = |actor: &str, asked: RightsOp, target: Option<&str>| {
            KerberRustRights
                .decide(text, REALM, actor, asked, target)
                .map(|d| (d.allowed, d.line))
        };
        assert_eq!(
            [
                ask("admin/admin", RightsOp::List, None),
                ask("helpdesk", RightsOp::ChangePassword, Some("alice")),
                ask("helpdesk@EXAMPLE.COM", RightsOp::Delete, Some("alice")),
                ask("bob", RightsOp::List, None),
                ask("ops/admin", RightsOp::List, None),
                ask("carl", RightsOp::List, None),
            ],
            [
                Ok((true, Some(0))),
                Ok((true, Some(1))),
                Ok((false, Some(1))),
                Ok((false, Some(2))),
                Ok((true, Some(3))),
                Ok((false, None)),
            ],
            "the built-in line, a granting line, a line that grants nothing, no line"
        );
        for (actor, target) in [
            ("helpdesk", Some("")),
            ("helpdesk", Some("alice\\")),
            (" helpdesk", None),
        ] {
            assert!(
                ask(actor, RightsOp::ChangePassword, target).is_err(),
                "{actor:?} {target:?}"
            );
        }
    }

    #[test]
    fn test_the_warnings_and_what_never_reached_can_say() {
        let warned = |text: &str| -> Vec<(usize, String)> {
            KerberRustRights
                .check(text, REALM)
                .warnings
                .into_iter()
                .map(|w| (w.line, w.message))
                .collect()
        };
        let first = |text: &str| {
            warned(text)
                .into_iter()
                .map(|(line, m)| (line, m.split(':').next().unwrap().to_owned()))
                .collect::<Vec<_>>()
        };
        let says = |line: usize, what: &str| (line, what.to_owned());
        assert_eq!(
            [
                first("*/admin@EXAMPLE.COM *\nbackup/admin@EXAMPLE.COM l"),
                first("admin/admin@EXAMPLE.COM l"),
                first("helpdesk ci\nhelpdesk l"),
                first("helpdesk ci alice\nhelpdesk l bob"),
                first("ops/* l\nops/* i"),
                first("ops/* l\nops/x l"),
                first("ops/* l alice\nops/x l *1"),
                first("  # all admins"),
                first("ops l #note"),
                first("ops e"),
                first("* l"),
            ],
            [
                vec![says(2, "is never reached")],
                vec![says(1, "is never reached")],
                vec![says(2, "is never reached")],
                vec![],
                vec![says(2, "is never reached")],
                vec![says(2, "is never reached")],
                vec![],
                vec![says(1, "is a rule, not a comment")],
                vec![says(1, "#note is read as the target, not as a comment")],
                vec![says(1, "grants e")],
                vec![says(1, "applies to every principal")],
            ]
        );
    }

    #[test]
    fn test_a_text_that_fails_only_as_a_whole_is_refused_at_line_0() {
        let line = |n: usize| RightsProblem {
            line: n,
            message: "m".to_owned(),
        };
        assert_eq!(
            (
                located(Some("whole".to_owned()), vec![]),
                located(Some("whole".to_owned()), vec![line(2)]),
                located(None, vec![]),
            ),
            (
                vec![RightsProblem {
                    line: 0,
                    message: "whole".to_owned()
                }],
                vec![line(2)],
                vec![],
            )
        );
        assert!(has_star("\\*/admin@EXAMPLE.COM") && !has_star("ops/admin"));
    }

    #[test]
    fn test_never_reached_says_nothing_when_a_line_does_not_match_its_own_fields() {
        let earlier = numbered("helpdesk ci", REALM);
        let disagreeing = split_line(2, "carl l");
        assert_eq!(
            (
                never_reached(&disagreeing, "dave l", &earlier, REALM),
                never_reached(&split_line(2, "helpdesk l"), "helpdesk l", &earlier, REALM),
            ),
            (None, Some(1)),
            "the probe must first confirm that the line matches its own client and target"
        );
    }
}
