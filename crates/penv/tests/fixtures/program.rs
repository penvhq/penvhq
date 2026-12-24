//! A stand-in for `op` and `bws`, built by tests/programs.rs. It does what its
//! first argument says.

use std::io::{Read, Write};
use std::process::{Command, Stdio, exit};
use std::time::Duration;

unsafe extern "C" {
    fn setsid() -> i32;
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let say = |text: &str| std::io::stdout().write_all(text.as_bytes()).unwrap();
    let again = |mode: &str, more: &[String], out: Stdio| {
        let me = std::env::current_exe().unwrap();
        let mut child = Command::new(me);
        child.arg(mode).args(more).stdout(out);
        child.spawn().unwrap()
    };
    match args[0].as_str() {
        "env" => {
            let mut stdin = String::new();
            std::io::stdin().read_to_string(&mut stdin).unwrap();
            println!("stdin={stdin:?}");
            println!("tty={}", std::fs::File::open("/dev/tty").is_ok());
            println!("cwd={}", std::env::current_dir().unwrap().display());
            println!("exe={}", std::env::current_exe().unwrap().display());
            println!("files={}", std::fs::read_dir(".").unwrap().count());
            println!("arg0={}", std::env::args().next().unwrap());
            for (name, value) in std::env::vars() {
                println!("{name}={value}");
            }
        }
        // What `op item get` answers, if it was given its token.
        "item" => {
            if std::env::var("OP_SERVICE_ACCOUNT_TOKEN").as_deref() != Ok("tokenFAKE") {
                exit(1);
            }
            say(r#"{"fields": [{"label": "KEY", "value": "valueFAKE"}]}"#);
        }
        // What `bws secret list` answers.
        "secret" => {
            if std::env::var("BWS_ACCESS_TOKEN").as_deref() != Ok("tokenFAKE") {
                exit(1);
            }
            say(r#"[{"key": "api/KEY", "value": "valueFAKE"}]"#);
        }
        "fail" => {
            eprintln!("vendorTextFAKE");
            exit(args[1].parse().unwrap());
        }
        "flood" => loop {
            say(&"a".repeat(1 << 16));
        },
        "long" => say(&"a".repeat(args[1].parse().unwrap())),
        "sleep" => std::thread::sleep(Duration::from_secs(60)),
        // Its child keeps stdout open.
        "hold" => {
            again("detached", &args[1..], Stdio::inherit());
            say("{}");
            wait_for(&args[1]);
        }
        // Its grandchild leaves the group and loses its parent.
        "orphan" => {
            again("middle", &args[1..], Stdio::null()).wait().unwrap();
            say("{}");
            wait_for(&args[1]);
        }
        "orphan-and-sleep" => {
            again("middle", &args[1..], Stdio::null()).wait().unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }
        "middle" => {
            again("detached", &args[1..], Stdio::null());
        }
        "detached" => {
            // SAFETY: it takes nothing and touches no memory.
            unsafe { setsid() };
            std::fs::write(format!("{}.new", args[1]), std::process::id().to_string()).unwrap();
            std::fs::rename(format!("{}.new", args[1]), &args[1]).unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }
        other => panic!("no mode {other}"),
    }
}

/// Until the child wrote its number there, and penv had time to see it.
fn wait_for(path: &str) {
    while !std::path::Path::new(path).exists() {
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(300));
}
