//! An exchange with a program: `Run`, `Env` and `Exit` in place of `Request`,
//! `Headers` and `Status`.

use toml::de::DeTable;

use super::planted;
use crate::diagnostic::Position;
use crate::reader::{Node, Reader};
use crate::template::Template;

pub struct Started {
    pub at: Position,
    /// The program's name, then its arguments.
    pub run: Vec<String>,
    pub env: Vec<(String, Template, Position)>,
    pub exit: u8,
    pub response: Template,
}

impl Started {
    pub fn templates(&self) -> impl Iterator<Item = &Template> {
        let env = self.env.iter().map(|(_, value, _)| value);
        env.chain([&self.response])
    }
}

pub fn is_run(node: &Node) -> bool {
    let table = node.get_ref().as_table();
    table.is_some_and(|table| table.contains_key("Run"))
}

pub fn started<'a>(reader: &mut Reader<'a>, root: &DeTable<'a>) -> Vec<Started> {
    let items = root.get("Exchange").and_then(|n| n.get_ref().as_array());
    let items = items.into_iter().flat_map(|items| items.iter());
    let runs = items.filter(|node| is_run(node));
    runs.filter_map(|node| one(reader, node)).collect()
}

fn one<'a>(reader: &mut Reader<'a>, node: &Node<'a>) -> Option<Started> {
    let table = node.get_ref().as_table()?;
    let at = reader.at(&node.span());
    let known = ["Run", "Env", "Exit", "Response"];
    reader.known(table, "[[Exchange]] with Run", &known);
    let run = reader.strings(table.get("Run")?, "Run");
    let exit = match table.get("Exit") {
        Some(node) => {
            let code = node.get_ref().as_integer();
            let code = code.and_then(|i| i.as_str().parse().ok());
            if code.is_none() {
                reader.invalid(node, "Exit is not an exit code.", "Write Exit = 0.");
            }
            code
        }
        None => {
            reader.missing(at, "Exit", "Write Exit = 0.");
            None
        }
    };
    let mut env = Vec::new();
    if let Some(node) = table.get("Env") {
        for (key, node) in reader.table(node, "Env")? {
            let name = key.get_ref().to_string();
            let at = reader.at(&key.span());
            env.push((name.clone(), planted(reader, node, &name)?, at));
        }
    }
    let response = match table.get("Response") {
        Some(node) if node.get_ref().as_str() != Some("") => planted(reader, node, "Response")?,
        _ => Template::from(Vec::new()),
    };
    Some(Started {
        at,
        run,
        env,
        exit: exit?,
        response,
    })
}
