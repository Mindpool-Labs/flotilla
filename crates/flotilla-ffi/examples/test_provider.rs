//! Test peer for language bindings. Reads sealed requests on stdin and writes signed
//! discovery data followed by encrypted response chunks to stdout.
use flotilla_protocol::{attestation::test_pki::TestAttestation, seal::*, *};
use serde_json::{json, Value};
use std::{
    io::{self, BufRead},
    time::{SystemTime, UNIX_EPOCH},
};
fn main() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let classical = JobSecret::from_keying_material(&rand::random());
    let hybrid = XWingJobSecret::from_keying_material(&rand::random());
    let pk = hybrid.public_key();
    let binding = P1Binding {
        provider: [1; 20],
        session_id: [2; 32],
        session_nonce: [3; 32],
        hpke_pubkey: classical.public_key(),
        xwing_pubkey_hash: Some(sha256(&pk)),
    };
    let mut t = TestAttestation::new(binding, now);
    t.policy.amd_crl_coverage = CrlCoverage::IntermediatesOnly;
    t.bundle
        .amd_crls
        .push(t.sev_chain.crl(0, now - 10, Some(now + 600), None, false));
    println!(
        "{}",
        json!({
            "policy": t.policy,
            "provider": {
                "provider": format_hex(&binding.provider),
                "session_id": format_hex(&binding.session_id),
                "session_nonce": format_hex(&binding.session_nonce),
                "hpke_pubkey": format_hex(&binding.hpke_pubkey),
                "xwing_pubkey": format_hex_slice(&pk),
                "attestation": t.bundle
            }
        })
    );
    for line in io::stdin().lock().lines() {
        let v: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let model = ModelId::new(v["model"].as_str().unwrap()).unwrap();
        let job = v["job_id"].as_str().unwrap();
        let mut wire: SealedRequestWire =
            serde_json::from_value(v["sealed_request"].clone()).unwrap();
        let suite = serde_json::from_value(v["suite"].clone()).unwrap();
        let padding = serde_json::from_value(v["padding_profile"].clone()).unwrap();
        wire.suite = Some(suite);
        wire.padding_profile = Some(padding);
        let aad = sealed_request_aad_v3(
            suite,
            padding,
            &binding.provider,
            &binding.session_id,
            job,
            &model,
        );
        let (plain, context) = open_request_v3(
            suite,
            padding,
            &classical,
            &hybrid,
            &wire.decode_request().unwrap(),
            &aad,
        )
        .unwrap();
        let chat: Value = serde_json::from_slice(&plain).unwrap();
        let salt = rand::random();
        let mut key = context.response_key(salt);
        let chunks = [false, true].map(|last| {
            let aad = sealed_chunk_aad_v3(
                suite,
                padding,
                &binding.provider,
                &binding.session_id,
                job,
                &model,
                last,
            );
            let payload = if last {
                json!({"delta":"","finish_reason":"stop"})
            } else {
                json!({"delta":chat["messages"][0]["content"]})
            };
            let chunk = key
                .seal_chunk_bound(payload.to_string().as_bytes(), last, &aad)
                .unwrap();
            json!({
                "object": "flotilla.sealed.chunk", "seq": chunk.seq, "last": last,
                "sealed_chunk": SealedChunkWire::from_sealed(&chunk, (!last).then_some(salt))
            })
        });
        println!("{}", json!(chunks));
    }
}
