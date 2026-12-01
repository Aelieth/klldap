use krb5_kdc::{Acl, AclEntry, AdminOp};
use lldap_domain_handlers::admin_rights::{
    AdminRightsParser, Decision, LineKind, LineView, NOT_A_NAME, RightsCheck, RightsOp,
    RightsProblem, built_in_line, split_line, text_problems,
};
use std::collections::HashMap;

/// kerber-rust's own parser and matcher, for the page: the built-in line always comes first.
pub struct KerberRustRights;

fn with_built_in(text: &str, realm: &str) -> String {
    format!("{}\n{text}", built_in_line(realm))
}

fn op(op: RightsOp) -> AdminOp {
    match op {
        RightsOp::Create => AdminOp::Create,
        RightsOp::Delete => AdminOp::Delete,
        RightsOp::ChangePassword => AdminOp::ChangePassword,
        RightsOp::Inquire => AdminOp::Inquire,
        RightsOp::Extract => AdminOp::Extract,
        RightsOp::Modify => AdminOp::Modify,
        RightsOp::SetKey => AdminOp::SetKey,
        RightsOp::List => AdminOp::List,
        RightsOp::Propagate => AdminOp::Propagate,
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

/// The page's number for a parser line: the built-in line is parsed first, as line 0.
fn on_page(lineno: usize) -> usize {
    lineno.saturating_sub(1)
}

/// The whole text after no line was refused: its error at line 0 if it still fails, so a save
/// never rests on `check_all` and the parse agreeing.
fn whole(parsed: Result<Acl, String>, errors: &mut Vec<RightsProblem>) -> Option<Acl> {
    match parsed {
        Ok(acl) => Some(acl),
        Err(message) => {
            errors.push(RightsProblem { line: 0, message });
            None
        }
    }
}

/// A line as the parser holds it, and the rights it grants.
fn view(entry: &AclEntry) -> LineView {
    let grants = RightsOp::ALL.into_iter().filter(|o| entry.permits(op(*o)));
    LineView {
        line: on_page(entry.lineno()),
        kind: LineKind::Rule,
        client: entry.client().to_owned(),
        letters: entry.ops().to_owned(),
        target: entry.target().map(str::to_owned),
        restrictions: entry.restrictions_text().unwrap_or_default().to_owned(),
        grants: Some(grants.collect()),
    }
}

/// The parser's entries at their lines; comments and blanks as written.
fn lines(text: &str, acl: Option<&Acl>) -> Vec<LineView> {
    let entries = acl.map(Acl::entries).unwrap_or_default();
    let at: HashMap<usize, &AclEntry> = entries.iter().map(|e| (on_page(e.lineno()), e)).collect();
    let line = |(n, raw): (usize, &str)| match at.get(&(n + 1)) {
        Some(entry) => view(entry),
        None => split_line(n + 1, raw),
    };
    text.split('\n').enumerate().map(line).collect()
}

fn warnings(acl: &Acl, lines: &[LineView]) -> Vec<RightsProblem> {
    let hidden: HashMap<usize, usize> = acl
        .shadowed()
        .into_iter()
        .map(|(line, by)| (on_page(line), on_page(by)))
        .collect();
    let mut found = Vec::new();
    for view in lines.iter().filter(|view| view.kind == LineKind::Rule) {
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
        if view
            .grants
            .as_ref()
            .is_some_and(|grants| grants.contains(&RightsOp::Extract))
        {
            say("grants e: keys can be taken out of the database".to_owned());
        }
        if view.client == "*" {
            say("applies to every principal: its client is * alone".to_owned());
        }
        if let Some(first) = hidden.get(&view.line) {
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
        let full = with_built_in(text, realm);
        let mut errors = text_problems(text);
        if errors.is_empty() {
            let refused = Acl::check_all(full.as_bytes(), realm).into_iter();
            errors = refused
                .map(|e| RightsProblem {
                    line: on_page(e.lineno()),
                    message: e.message().unwrap_or("syntax error").to_owned(),
                })
                .collect();
        }
        let acl = match errors.is_empty() {
            true => {
                let parsed = Acl::parse_with_realm(&full, realm).map_err(|e| e.to_string());
                whole(parsed, &mut errors)
            }
            false => None,
        };
        let lines = lines(text, acl.as_ref());
        let warnings = acl
            .as_ref()
            .map(|acl| warnings(acl, &lines))
            .unwrap_or_default();
        let built_in = acl.as_ref().and_then(|acl| acl.entries().first()).map(view);
        RightsCheck {
            errors,
            warnings,
            lines,
            built_in,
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
        let deciding = acl.deciding(&actor, target.as_deref());
        let line = deciding.map(|entry| on_page(entry.lineno()));
        Ok(Decision { allowed, line })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    const REALM: &str = "EXAMPLE.COM";

    fn numbers_a_line(message: &str) -> bool {
        let after = message.split("line ").skip(1);
        after
            .into_iter()
            .any(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
    }

    #[test]
    fn test_a_check_names_each_line_the_parser_refuses() {
        let errors = |text: &str| -> Vec<(usize, bool)> {
            KerberRustRights
                .check(text, REALM)
                .errors
                .iter()
                .map(|e| (e.line, numbers_a_line(&e.message)))
                .collect()
        };
        assert_eq!(
            (
                errors("*/admin@EXAMPLE.COM *\nhelpdesk@EXAMPLE.COM ci"),
                errors("helpdesk ci\nbad zz\n# comment\nworse qq"),
                errors("a ci\n# note \\\nb ci"),
                errors("a c\0i"),
                errors("a ci\r\nb l"),
            ),
            (
                vec![],
                vec![(2, false), (4, false)],
                vec![(2, false)],
                vec![(1, false)],
                vec![(1, false)],
            ),
            "every refused line at its own number, none of kerber-rust's \"line N\" in the words"
        );
    }

    #[test]
    fn test_a_whole_text_refused_with_no_line_found_is_refused_at_line_0() {
        let (mut refused, mut kept) = (Vec::new(), Vec::new());
        let failed = whole(Err("ACL parse: m".to_owned()), &mut refused);
        let parsed = Acl::parse_with_realm("a@EXAMPLE.COM l", REALM).map_err(|e| e.to_string());
        let served = whole(parsed, &mut kept);
        let at_0 = RightsProblem {
            line: 0,
            message: "ACL parse: m".to_owned(),
        };
        assert_eq!(
            (failed.is_none(), refused, served.is_some(), kept),
            (true, vec![at_0], true, vec![])
        );
    }

    #[test]
    fn test_each_line_grants_what_kerber_rust_reads_in_its_letters() {
        use RightsOp::*;
        let checked = KerberRustRights.check("a D*\nb *D\nc ae\nd xl*\n# note", REALM);
        let grants: Vec<_> = checked.lines.iter().map(|v| v.grants.clone()).collect();
        let eight = vec![
            Create,
            Delete,
            ChangePassword,
            Inquire,
            Modify,
            SetKey,
            List,
            Propagate,
        ];
        let no_delete = vec![
            Create,
            ChangePassword,
            Inquire,
            Modify,
            SetKey,
            List,
            Propagate,
        ];
        assert_eq!(
            (checked.built_in.and_then(|v| v.grants), grants,),
            (
                Some(eight.clone()),
                vec![
                    Some(eight.clone()),
                    Some(no_delete),
                    Some(vec![Create, Extract]),
                    Some(eight),
                    None,
                ]
            ),
            "D* grants delete and *D does not; * and x never e; a comment grants nothing"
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
                .map(|w| (w.line, w.message.split(':').next().unwrap().to_owned()))
                .collect()
        };
        let says = |line: usize, what: &str| (line, what.to_owned());
        assert_eq!(
            [
                warned("*/admin@EXAMPLE.COM *\nbackup/admin@EXAMPLE.COM l"),
                warned("admin/admin@EXAMPLE.COM l"),
                warned("helpdesk ci\nhelpdesk l"),
                warned("helpdesk ci alice\nhelpdesk l bob"),
                warned("ops/* l\nops/* i"),
                warned("ops/* l\nops/x l"),
                warned("ops/* l alice\nops/x l *1"),
                warned("  # all admins"),
                warned("ops l #note"),
                warned("ops e"),
                warned("ops eE"),
                warned("* l"),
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
                vec![],
                vec![says(1, "applies to every principal")],
            ]
        );
    }
}
