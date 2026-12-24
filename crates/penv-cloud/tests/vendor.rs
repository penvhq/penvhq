//! The sender for vendors, against a loopback server.

mod common;

use std::time::Duration;

use common::Mock;
use penv_cloud::error::CloudError;
use penv_cloud::vendor::Sender;

fn sender() -> Sender {
    Sender::new(Duration::from_secs(5), 16)
}

#[test]
fn every_method_sends_its_headers_and_body_as_given() {
    let mock = Mock::new();
    let headers = [("X-Vendor".to_string(), "FAKE".to_string())];
    for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
        mock.on(method, "/v1/x", 200, "{}");
        for body in [None, Some("{\"a\":1}")] {
            let url = format!("{}/v1/x?a=b%2Fc", mock.url());
            let answer = sender().send(method, &url, &headers, body).unwrap();
            assert_eq!((answer.status, answer.body.as_slice()), (200, &b"{}"[..]));
            let seen = mock.last(method, "/v1/x");
            assert_eq!(seen.target, "/v1/x?a=b%2Fc");
            assert_eq!(seen.header("x-vendor"), Some("FAKE"));
            assert_eq!(seen.body, body.unwrap_or_default(), "{method}");
            let agent = format!("penv/{}", env!("CARGO_PKG_VERSION"));
            assert_eq!(seen.header("user-agent"), Some(agent.as_str()));
        }
    }
}

#[test]
fn a_redirect_is_handed_back_and_not_followed() {
    let mock = Mock::new();
    let there = format!("{}/there", mock.url());
    mock.on_with("GET", "/here", 302, "", &[("Location", &there)]);
    let answer = sender()
        .send("GET", &format!("{}/here", mock.url()), &[], None)
        .unwrap();
    assert_eq!(answer.status, 302);
    assert_eq!(mock.requests().len(), 1);
}

#[test]
fn reading_stops_one_byte_past_the_limit() {
    let mock = Mock::new();
    mock.on("GET", "/", 200, &"x".repeat(1000));
    let answer = sender()
        .send("GET", &format!("{}/", mock.url()), &[], None)
        .unwrap();
    assert_eq!(answer.body.len(), 17);
}

#[test]
fn plain_http_leaves_this_machine_never() {
    let refused = sender().send("GET", "http://vendor.example/x", &[], None);
    assert!(matches!(refused, Err(CloudError::Url(_))));
    let closed = sender().send("GET", &Mock::closed_url(), &[], None);
    assert!(matches!(closed, Err(CloudError::Offline { .. })));
}

#[test]
fn a_vendor_that_never_answers_is_given_up() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", silent.local_addr().unwrap());
    let sender = Sender::new(Duration::from_millis(200), 16);
    assert!(sender.send("GET", &url, &[], None).is_err());
}
