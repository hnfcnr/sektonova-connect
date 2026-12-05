// Sektora operator gate (SektoNovaConnect D-029), copied to src/sektora_gate.rs by client/prepare.py.
//
// Before the consent window is shown, the customer PC asks the region server whether the incoming
// connection carries a valid one-time connect code issued to a signed-in Sektora operator. The code itself
// never reaches this PC: it sends the challenge-response hash RustDesk already received as the password, and
// the server answers with an Ed25519-signed verdict that is checked against the region's compiled-in key.
// No code, a refused code, a forged or mismatched answer, or no answer: the connection is refused.
use hbb_common::{
    anyhow::anyhow,
    bail,
    config::Config,
    sodiumoxide::crypto::sign,
    tokio::time::{timeout, Duration},
    ResultType,
};
use serde_json::{json, Value};

// Filled by client/prepare.py from client/regions.json gate_key (base64, 32 bytes).
const GATE_PUBLIC_KEY: &str = "@SEKTORA_GATE_KEY@";
const VERIFY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq)]
pub enum Verdict {
    /// Display name of the operator whose code was used.
    Allowed(String),
    Refused,
}

pub async fn check(salt: &str, challenge: &str, password: &[u8], peer_id: &str) -> ResultType<Verdict> {
    if password.is_empty() {
        return Ok(Verdict::Refused);
    }
    let api = crate::get_api_server(
        Config::get_option("api-server"),
        Config::get_option("custom-rendezvous-server"),
    );
    if api.is_empty() {
        bail!("no api server configured");
    }
    let device_id = Config::get_id();
    let nonce = uuid::Uuid::new_v4().to_string();
    let body = json!({
        "id": device_id,
        "salt": salt,
        "challenge": challenge,
        "nonce": nonce,
        "peer_id": peer_id,
        "hash": crate::encode64(password),
    })
    .to_string();
    let url = format!("{}/api/sektora/verify", api);
    let (status, text) = timeout(VERIFY_TIMEOUT, crate::post_request_with_status(url, body, ""))
        .await
        .map_err(|_| anyhow!("gate did not answer in time"))??;
    if status != 200 {
        bail!("gate answered HTTP {}", status);
    }
    parse_verdict(text.trim(), &public_key()?, &device_id, challenge, &nonce)
}

fn public_key() -> ResultType<sign::PublicKey> {
    let raw = crate::decode64(GATE_PUBLIC_KEY)?;
    sign::PublicKey::from_slice(&raw).ok_or_else(|| anyhow!("invalid gate public key"))
}

pub(crate) fn parse_verdict(
    body: &str,
    key: &sign::PublicKey,
    device_id: &str,
    challenge: &str,
    nonce: &str,
) -> ResultType<Verdict> {
    let signed = crate::decode64(body)?;
    let message = sign::verify(&signed, key).map_err(|_| anyhow!("gate signature mismatch"))?;
    let v: Value = serde_json::from_slice(&message)?;
    // A verdict for another PC, another login attempt or an older request must not be reused.
    if v["v"] != 1 || v["id"] != device_id || v["challenge"] != challenge || v["nonce"] != nonce {
        bail!("gate verdict does not belong to this login");
    }
    if v["ok"] == true {
        Ok(Verdict::Allowed(v["operator"].as_str().unwrap_or_default().to_owned()))
    } else {
        Ok(Verdict::Refused)
    }
}

#[cfg(test)]
mod sektora_gate_tests {
    use super::*;

    // Signed by server/audit/gate.py with the test-only key Ed25519PrivateKey.from_private_bytes(bytes(range(32))).
    const TEST_KEY: &str = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=";
    const OK: &str = "diAcPXSrr/PYI+d4jeSYym/XJL6QzTR8qFybBopb3PEOu7GWieUnUvqUgJ4eQIgwzi9iWeoWQjopR9UEs8YMA3siY2hhbGxlbmdlIjoiYWJjMTIzIiwiaWQiOiIxMDAyMDAzMDAiLCJub25jZSI6Im4tMSIsIm9rIjp0cnVlLCJvcGVyYXRvciI6IkFsaSBEZXN0ZWsiLCJ2IjoxfQ==";
    const REFUSED: &str = "cFXqSkeo4AhhQGhOzHLB/veG4WeB0+Og8a1cAUbhUTZrai/BAOCII/lzqiXfXKvIRDCZRXEqF1+hrX/JVCeECHsiY2hhbGxlbmdlIjoiYWJjMTIzIiwiaWQiOiIxMDAyMDAzMDAiLCJub25jZSI6Im4tMSIsIm9rIjpmYWxzZSwib3BlcmF0b3IiOiIiLCJ2IjoxfQ==";

    fn key() -> sign::PublicKey {
        sign::PublicKey::from_slice(&crate::decode64(TEST_KEY).unwrap()).unwrap()
    }

    #[test]
    fn server_signed_ok_verdict_allows_with_operator_name() {
        assert_eq!(
            parse_verdict(OK, &key(), "100200300", "abc123", "n-1").unwrap(),
            Verdict::Allowed("Ali Destek".to_owned())
        );
        assert_eq!(
            parse_verdict(REFUSED, &key(), "100200300", "abc123", "n-1").unwrap(),
            Verdict::Refused
        );
    }

    #[test]
    fn forged_or_foreign_verdicts_are_errors() {
        // other request, other PC, other challenge
        assert!(parse_verdict(OK, &key(), "100200300", "abc123", "n-2").is_err());
        assert!(parse_verdict(OK, &key(), "999888777", "abc123", "n-1").is_err());
        assert!(parse_verdict(OK, &key(), "100200300", "zzz999", "n-1").is_err());
        // unsigned "ok" or a verdict signed with another key
        let forged = crate::encode64(br#"{"challenge":"abc123","id":"100200300","nonce":"n-1","ok":true,"operator":"x","v":1}"#);
        assert!(parse_verdict(&forged, &key(), "100200300", "abc123", "n-1").is_err());
        let (other, _) = sign::gen_keypair();
        assert!(parse_verdict(OK, &other, "100200300", "abc123", "n-1").is_err());
    }

    #[test]
    fn compiled_in_gate_key_is_a_valid_public_key() {
        assert!(public_key().is_ok());
    }
}
