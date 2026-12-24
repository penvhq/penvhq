use hmac::{Hmac, KeyInit, Mac};
use penv_cloud::{encode_segment, sha256_hex};
use sha2::Sha256;

use crate::provider::Request;
use crate::template::decode;

const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// The headers the signer writes, so no file and no case may.
pub const OWNED: [&str; 3] = ["authorization", "x-amz-date", "x-amz-security-token"];

pub struct Keys<'a> {
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
    pub region: &'a str,
    pub service: &'a str,
}

/// Adds the SigV4 headers. Every header the request already has is signed.
pub fn sign(request: &mut Request, keys: &Keys, now: u64) {
    let (timestamp, day) = amz_time(now);
    request
        .headers
        .push(("X-Amz-Date".into(), timestamp.clone()));
    if let Some(token) = keys.session_token {
        request
            .headers
            .push(("X-Amz-Security-Token".into(), token.into()));
    }

    let rest = request.url.split_once("://").map_or("", |(_, rest)| rest);
    let (authority, target) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, "/"),
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let mut headers: Vec<(String, String)> = request
        .headers
        .iter()
        .map(|(name, value)| {
            let value = value.split(' ').filter(|part| !part.is_empty());
            (
                name.to_ascii_lowercase(),
                value.collect::<Vec<_>>().join(" "),
            )
        })
        .chain([("host".to_string(), authority.to_string())])
        .collect();
    headers.sort();
    let names: Vec<_> = headers.iter().map(|(name, _)| name.as_str()).collect();
    let signed_headers = names.join(";");
    let canonical_headers: String = headers
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect();

    // Every service but S3 encodes the already encoded path once more.
    let path: Vec<_> = path.split('/').map(encode_segment).collect();
    let canonical = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{}",
        request.method,
        path.join("/"),
        canonical_query(query),
        sha256_hex(request.body.as_deref().unwrap_or_default().as_bytes())
    );
    let scope = format!("{day}/{}/{}/aws4_request", keys.region, keys.service);
    let to_sign = format!(
        "{ALGORITHM}\n{timestamp}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );

    let mut key = mac(format!("AWS4{}", keys.secret_access_key).as_bytes(), &day);
    for part in [keys.region, keys.service, "aws4_request"] {
        key = mac(&key, part);
    }
    let signature: String = mac(&key, &to_sign)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    request.headers.push((
        "Authorization".into(),
        format!(
            "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            keys.access_key_id
        ),
    ));
}

fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<_> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (
                encode_segment(&decode(name)),
                encode_segment(&decode(value)),
            )
        })
        .collect();
    pairs.sort();
    let pairs: Vec<_> = pairs.iter().map(|(n, v)| format!("{n}={v}")).collect();
    pairs.join("&")
}

fn mac(key: &[u8], data: &str) -> Vec<u8> {
    let mut hmac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac takes any key length");
    hmac.update(data.as_bytes());
    hmac.finalize().into_bytes().to_vec()
}

/// `20260908T131415Z` and `20260908`, from seconds since the epoch.
fn amz_time(now: u64) -> (String, String) {
    let days = (now / 86_400) as i64;
    let seconds = now % 86_400;
    let (year, month, day) = civil(days);
    (
        format!(
            "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
            seconds / 3600,
            (seconds % 3600) / 60,
            seconds % 60
        ),
        format!("{year:04}{month:02}{day:02}"),
    )
}

/// Days since 1970-01-01 to a civil date, by Howard Hinnant's algorithm.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2015-08-30T12:36:00Z, the date of AWS's published suite.
    const NOW: u64 = 1_440_938_160;

    fn signed(
        method: &'static str,
        target: &str,
        headers: &[(&str, &str)],
        body: &str,
        token: Option<&str>,
    ) -> Request {
        let mut request = Request {
            step: String::new(),
            method,
            url: format!("https://example.amazonaws.com{target}"),
            headers: headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            body: (!body.is_empty()).then(|| body.to_string()),
        };
        let keys = Keys {
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            session_token: token,
            region: "us-east-1",
            service: "service",
        };
        sign(&mut request, &keys, NOW);
        request
    }

    fn authorization(request: &Request) -> &str {
        let (_, value) = request.headers.last().unwrap();
        value
    }

    /// AWS's published SigV4 test suite: get-vanilla, get-vanilla-query-order-key-case
    /// and post-x-www-form-urlencoded.
    #[test]
    fn the_published_suite_matches() {
        assert_eq!(
            authorization(&signed("GET", "/", &[], "", None)),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        let request = signed("GET", "/?Param2=value2&Param1=value1", &[], "", None);
        assert!(
            authorization(&request)
                .ends_with("b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500")
        );
        let form = [("Content-Type", "application/x-www-form-urlencoded")];
        let request = signed("POST", "/", &form, "Param1=value1", None);
        assert_eq!(
            authorization(&request)
                .split_once("SignedHeaders=")
                .unwrap()
                .1,
            "content-type;host;x-amz-date, \
             Signature=ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"
        );
    }

    #[test]
    fn a_session_token_is_signed_and_the_secret_key_never_travels() {
        let request = signed("GET", "/", &[], "", Some("sessionFAKE"));
        assert!(authorization(&request).contains("host;x-amz-date;x-amz-security-token"));
        assert!(request.headers.iter().all(|(_, v)| !v.contains("wJalr")));
    }
}
