use std::sync::{Arc, LazyLock, RwLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RightsOp {
    Create,
    Delete,
    ChangePassword,
    Inquire,
    Extract,
    Modify,
    SetKey,
    List,
    Propagate,
}

impl RightsOp {
    pub const ALL: [RightsOp; 9] = [
        RightsOp::Create,
        RightsOp::Delete,
        RightsOp::ChangePassword,
        RightsOp::Inquire,
        RightsOp::Modify,
        RightsOp::SetKey,
        RightsOp::List,
        RightsOp::Propagate,
        RightsOp::Extract,
    ];
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RightsProblem {
    pub line: usize,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RightsCheck {
    pub errors: Vec<RightsProblem>,
    pub warnings: Vec<RightsProblem>,
    pub lines: Vec<LineView>,
    pub built_in: Option<LineView>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    Rule,
    Comment,
    Blank,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineView {
    pub line: usize,
    pub kind: LineKind,
    pub client: String,
    pub letters: String,
    pub target: Option<String>,
    pub restrictions: String,
    pub grants: Option<Vec<RightsOp>>,
}

/// Fields split as kerber-rust's reader does: blanks and commas separate, `#` in the first byte
/// starts a comment, the fourth field on is the restrictions.
pub fn split_line(line: usize, text: &str) -> LineView {
    let kind = match text {
        t if t.starts_with('#') => LineKind::Comment,
        t if t.trim().is_empty() => LineKind::Blank,
        _ => LineKind::Rule,
    };
    let mut fields = text
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|f| !f.is_empty());
    let (client, letters, target) = match kind {
        LineKind::Rule => (fields.next(), fields.next(), fields.next()),
        _ => (None, None, None),
    };
    LineView {
        line,
        kind,
        client: client.unwrap_or_default().to_owned(),
        letters: letters.unwrap_or_default().to_owned(),
        target: target.map(str::to_owned),
        restrictions: fields.collect::<Vec<_>>().join(" "),
        grants: None,
    }
}

/// The rights' answer and the line that gave it (0: the built-in line); none: no line matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub line: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RightsVersion {
    pub version: i64,
    pub text: String,
    pub saved_by: String,
    pub saved_at: chrono::NaiveDateTime,
}

pub const VERSION_MOVED: &str =
    "another admin saved the rights meanwhile: reload them and check again";
pub const NO_PARSER: &str = "the admin rights cannot be checked on this server";
pub const NOT_A_NAME: &str = "is not a principal name";
pub const MAX_TEXT_BYTES: usize = 16 * 1024;
pub const MAX_TEXT_LINES: usize = 200;
pub const HISTORY_SHOWN: u64 = 20;
const TOO_LONG: &str = "the text is longer than 16 KiB or 200 lines";

pub fn built_in_line(realm: &str) -> String {
    format!("admin/admin@{realm} *")
}

/// The lines kerber-rust's reader would read otherwise: a NUL cuts, a carriage return stays,
/// a trailing backslash joins.
pub fn text_problems(text: &str) -> Vec<RightsProblem> {
    let problem = |line: &str| {
        if line.contains('\0') {
            Some("holds a NUL character")
        } else if line.contains('\r') {
            Some("holds a carriage return: save the text with plain line ends")
        } else if line.ends_with('\\') {
            Some("ends in a backslash, which joins it with the next line: join the two lines")
        } else {
            None
        }
    };
    let mut found = Vec::new();
    if text.len() > MAX_TEXT_BYTES || text.split('\n').count() > MAX_TEXT_LINES {
        found.push(RightsProblem {
            line: 0,
            message: TOO_LONG.to_owned(),
        });
    }
    let lines = text.split('\n').enumerate();
    found.extend(lines.filter_map(|(at, line)| {
        problem(line).map(|message| RightsProblem {
            line: at + 1,
            message: message.to_owned(),
        })
    }));
    found
}

pub trait AdminRightsParser: Send + Sync {
    fn check(&self, text: &str, realm: &str) -> RightsCheck;
    /// The answer and its line for a well-formed actor and target; a malformed name is refused.
    fn decide(
        &self,
        text: &str,
        realm: &str,
        actor: &str,
        op: RightsOp,
        target: Option<&str>,
    ) -> Result<Decision, String>;
}

struct NoParser;

impl AdminRightsParser for NoParser {
    fn check(&self, _: &str, _: &str) -> RightsCheck {
        RightsCheck {
            errors: vec![RightsProblem {
                line: 0,
                message: NO_PARSER.to_owned(),
            }],
            ..Default::default()
        }
    }
    fn decide(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: RightsOp,
        _: Option<&str>,
    ) -> Result<Decision, String> {
        Err(NO_PARSER.to_owned())
    }
}

static PARSER: LazyLock<RwLock<Arc<dyn AdminRightsParser>>> =
    LazyLock::new(|| RwLock::new(Arc::new(NoParser)));

pub fn admin_rights_parser() -> Arc<dyn AdminRightsParser> {
    PARSER.read().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn set_admin_rights_parser(parser: Arc<dyn AdminRightsParser>) {
    *PARSER.write().unwrap_or_else(|e| e.into_inner()) = parser;
}

#[cfg(any(test, feature = "test-backend-scope"))]
pub fn clear_admin_rights_parser() {
    set_admin_rights_parser(Arc::new(NoParser));
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffLine {
    Kept(String),
    Removed(String),
    Added(String),
}

pub fn line_diff(old: &str, new: &str) -> Vec<DiffLine> {
    let (a, b): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let mut longest = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            longest[i][j] = match a[i] == b[j] {
                true => longest[i + 1][j + 1] + 1,
                false => longest[i + 1][j].max(longest[i][j + 1]),
            };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            out.push(DiffLine::Kept(a[i].to_owned()));
            (i, j) = (i + 1, j + 1);
        } else if j < b.len() && (i == a.len() || longest[i][j + 1] >= longest[i + 1][j]) {
            out.push(DiffLine::Added(b[j].to_owned()));
            j += 1;
        } else {
            out.push(DiffLine::Removed(a[i].to_owned()));
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    #[test]
    fn test_the_lines_the_parser_would_read_otherwise_are_named() {
        let rows = [
            ("*/admin@EXAMPLE.COM *", vec![]),
            ("a\nb\\\nc", vec![(2, "backslash")]),
            ("# note \\\nhelpdesk ci", vec![(1, "backslash")]),
            ("helpdesk c\0i\r\nok l", vec![(1, "NUL")]),
            ("x \\\r\ny", vec![(1, "carriage return")]),
            (
                "a l\r\n\r\nb l",
                vec![(1, "carriage return"), (2, "carriage return")],
            ),
        ];
        for (text, expected) in rows {
            let got: Vec<(usize, bool)> =
                text_problems(text).iter().map(|p| (p.line, true)).collect();
            let want: Vec<(usize, bool)> = expected.iter().map(|(line, _)| (*line, true)).collect();
            assert_eq!(got, want, "{text:?}");
            for (problem, (_, word)) in text_problems(text).iter().zip(&expected) {
                assert!(
                    problem.message.contains(word),
                    "{text:?}: {}",
                    problem.message
                );
            }
        }
    }

    #[test]
    fn test_a_text_is_bounded() {
        let at = |text: &str| text_problems(text).first().map(|p| p.line);
        assert_eq!(
            (
                at(&"a l\n".repeat(199)),
                at(&"a l\n".repeat(200)),
                at(&"a".repeat(MAX_TEXT_BYTES + 1))
            ),
            (None, Some(0), Some(0))
        );
    }

    #[test]
    fn test_the_splitter_reads_fields_as_the_parser_does() {
        let view = |text: &str| {
            let v = split_line(1, text);
            (v.kind, v.client, v.letters, v.target, v.restrictions)
        };
        let rule = |c: &str, l: &str, t: Option<&str>, r: &str| {
            (
                LineKind::Rule,
                c.to_owned(),
                l.to_owned(),
                t.map(str::to_owned),
                r.to_owned(),
            )
        };
        assert_eq!(
            [
                view("helpdesk ci"),
                view("*/admin@EXAMPLE.COM,*"),
                view("ops l bob/* -maxlife 1h -policy p"),
                view("  # all admins"),
                view("admin@EXAMPLE.COM * #note"),
            ],
            [
                rule("helpdesk", "ci", None, ""),
                rule("*/admin@EXAMPLE.COM", "*", None, ""),
                rule("ops", "l", Some("bob/*"), "-maxlife 1h -policy p"),
                rule("#", "all", Some("admins"), ""),
                rule("admin@EXAMPLE.COM", "*", Some("#note"), ""),
            ]
        );
        assert_eq!(
            (split_line(2, "# a comment").kind, split_line(3, "   ").kind),
            (LineKind::Comment, LineKind::Blank)
        );
    }

    #[test]
    fn test_the_line_diff_keeps_order() {
        use DiffLine::*;
        let kept = |s: &str| Kept(s.to_owned());
        let (removed, added) = (
            |s: &str| Removed(s.to_owned()),
            |s: &str| Added(s.to_owned()),
        );
        assert_eq!(
            line_diff("a\nb\nc", "a\nx\nc\nd"),
            vec![kept("a"), added("x"), removed("b"), kept("c"), added("d")]
        );
        assert_eq!(line_diff("", "a"), vec![added("a")]);
        assert_eq!(line_diff("a", ""), vec![removed("a")]);
    }
}
