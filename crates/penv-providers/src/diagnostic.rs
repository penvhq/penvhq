use serde::Serialize;
use serde_json::Value;

/// 1-based, and columns count characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

impl Position {
    pub const START: Position = Position { line: 1, column: 1 };

    pub fn of(text: &str, offset: usize) -> Position {
        let before = text.get(..offset).unwrap_or(text);
        let line_start = before.rfind('\n').map_or(0, |at| at + 1);
        Position {
            line: before.matches('\n').count() + 1,
            column: before[line_start..].chars().count() + 1,
        }
    }
}

/// One thing to fix. No field ever holds a planted value or a fixture's text.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Diagnostic {
    pub file: String,
    #[serde(flatten)]
    pub at: Position,
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case: Option<String>,
    pub message: String,
    pub fix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Value>,
}

impl Diagnostic {
    pub fn new(
        file: &str,
        at: Position,
        code: &'static str,
        message: impl Into<String>,
        fix: impl Into<String>,
    ) -> Diagnostic {
        Diagnostic {
            file: file.to_string(),
            at,
            code,
            case: None,
            message: message.into(),
            fix: fix.into(),
            evidence: None,
        }
    }

    pub fn case(mut self, name: &str) -> Diagnostic {
        self.case = Some(name.to_string());
        self
    }

    pub fn evidence(mut self, evidence: Value) -> Diagnostic {
        self.evidence = Some(evidence);
        self
    }
}
