//! Vendors with no environments join two address parts in one name.

use std::cell::Cell;
use std::rc::Rc;

use penv_cloud::Address;
use penv_providers::{
    Ask, Folder, Host, Interpreter, Kind, NoPrograms, Request, Response, Spec, Transport,
    Unreachable,
};

#[derive(Default)]
struct Counted(Cell<usize>);

impl Transport for Counted {
    fn send(&self, _: &Request) -> Result<Response, Unreachable> {
        self.0.set(self.0.get() + 1);
        Err(Unreachable)
    }
}

/// `api` + `eu-production` would be the app `api-eu` + `production` names.
#[test]
fn an_environment_with_a_hyphen_is_refused_before_anything_is_sent() {
    for (slug, org, credential) in [
        ("fly", "", "FLY_API_TOKEN"),
        ("hcp-terraform", "acme", "TFE_TOKEN"),
        ("heroku", "", "HEROKU_API_KEY"),
        ("render", "", "RENDER_API_KEY"),
    ] {
        let folder = Folder::built_in(slug).unwrap();
        let spec = Spec::parse(slug, folder.file("provider.toml").unwrap()).unwrap();
        let sent = Rc::new(Counted::default());
        let read = |project: &str, environment: &str| {
            let host = Host {
                url: None,
                env: Rc::new([(credential.to_string(), "tokenFAKE".to_string())].into()),
                withheld: false,
                transport: sent.clone(),
                programs: Rc::new(NoPrograms),
            };
            let at = Address::new(org, project, environment);
            let ask = Ask {
                at: &at,
                environment,
                now: 0,
            };
            let provider = Interpreter::new(spec.clone(), None, host);
            provider.read(&ask).unwrap_err().kind
        };
        assert_eq!(read("api", "eu-production"), Kind::Invalid, "{slug}");
        assert_eq!(sent.0.get(), 0, "{slug}");
        assert_ne!(read("api-eu", "production"), Kind::Invalid, "{slug}");
        assert!(sent.0.get() > 0, "{slug}");
    }
}
