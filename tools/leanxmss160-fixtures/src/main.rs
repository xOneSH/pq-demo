//! Writes test/fixtures/leanxmss160.json: public keys, key caches and signatures of the pinned
//! leanVM lean_xmss crate (54f18e6c) for a fixed DEMO seed, over small pruned ranges.
//! The seed is a public test value, not a key. Run:
//!   cargo run --release -- ../../test/fixtures/leanxmss160.json

use lean_xmss::internals::key_values;
use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature, MESSAGE_LEN, sign, verify};

/// DEMO seed: 32 bytes of 0x5a. Public. Never use for a real key.
const SEED: [u8; 32] = [0x5a; 32];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The fixed test message of a leaf: m[i] = (7 i + leaf) mod 256.
fn message(leaf: u32) -> [u8; MESSAGE_LEN] {
    core::array::from_fn(|i| (7 * i as u32 + leaf) as u8)
}

fn main() {
    let out = std::env::args().nth(1).expect("usage: leanxmss160-fixtures <out.json>");
    let top = u32::MAX;
    // (first, last, leaves to sign)
    let cases: Vec<(u32, u32, Vec<u32>)> = vec![
        (7, 7, vec![7]),
        (5, 9, vec![5, 9]),
        (0, 2047, vec![0, 1, 1023, 1024, 2047]),
        (1000, 3100, vec![1000, 1023, 1024, 2047, 2048, 3100]),
        (0, 65535, vec![0, 1023, 1024, 65535]),
        (top - 2047, top, vec![top - 2047, top - 1024, top - 1023, top - 1, top]),
    ];
    let mut json = String::new();
    json.push_str("{\n");
    json.push_str("  \"pin\": \"leanEthereum/leanVM 54f18e6c379882accaf408ae15d856dd1ff3f428 (crate lean_xmss)\",\n");
    json.push_str(&format!("  \"seed\": \"{}\",\n", hex(&SEED)));
    json.push_str("  \"seedNote\": \"DEMO seed, public test value, not a key\",\n");
    json.push_str("  \"messageRule\": \"m[i] = (7 * i + leaf) mod 256, 40 bytes\",\n");
    let (pp, _) = key_values(&SEED, &(0..=u32::MAX));
    json.push_str(&format!("  \"fullRangePublicParam\": \"{}\",\n", hex(&pp)));
    json.push_str("  \"cases\": [\n");
    for (ci, (first, last, leaves)) in cases.iter().enumerate() {
        let sk = LeanXmssExpandedSecretKey::pruned(&SEED, *first..=*last).unwrap();
        let pk = sk.public_key();
        let pkb = pk.to_bytes();
        json.push_str(&format!(
            "    {{\"first\": {first}, \"last\": {last}, \"publicKey\": \"{}\", \"cache\": \"{}\", \"signatures\": [\n",
            hex(&pkb),
            hex(&sk.cache_to_bytes())
        ));
        for (li, leaf) in leaves.iter().enumerate() {
            let m = message(*leaf);
            let sig = sign(&sk, &m, *leaf);
            assert!(verify(&LeanXmssPublicKey::from_bytes(&pkb), &m, &sig));
            let sb = sig.to_bytes();
            assert_eq!(LeanXmssSignature::from_bytes(&sb), sig);
            json.push_str(&format!(
                "      {{\"leaf\": {leaf}, \"signature\": \"{}\"}}{}\n",
                hex(&sb),
                if li + 1 < leaves.len() { "," } else { "" }
            ));
        }
        json.push_str(&format!("    ]}}{}\n", if ci + 1 < cases.len() { "," } else { "" }));
    }
    json.push_str("  ]\n}\n");
    std::fs::write(&out, json).unwrap();
    println!("wrote {out}");
}
