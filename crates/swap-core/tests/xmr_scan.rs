//! Local decoding against a real Monero transaction: the 0.008 XMR lock of a
//! stagenet test swap, with that swap's joint view key (test data).

use serde_json::Value;
use swap_core::{
    keys::{PublicKey, SecretKey},
    monero::Address,
    xmr_scan::{decode_output, parse_extra, EncodedOutput},
};

fn vector() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/stagenet-lock.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn h32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn outputs(tx: &Value) -> Vec<EncodedOutput> {
    let rct = &tx["rct_signatures"];
    tx["vout"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, o)| {
            let target = &o["target"]["tagged_key"];
            EncodedOutput {
                index: i as u64,
                key: h32(&target["key"]),
                view_tag: target["view_tag"].as_str().map(|t| u8::from_str_radix(t, 16).unwrap()),
                ecdh_amount: hex::decode(rct["ecdhInfo"][i]["amount"].as_str().unwrap()).unwrap().try_into().unwrap(),
                commitment: h32(&rct["outPk"][i]),
            }
        })
        .collect()
}

fn keys(v: &Value) -> (SecretKey, PublicKey) {
    let view = SecretKey::from_hex(v["joint_view_secret"].as_str().unwrap()).unwrap();
    let address = Address::parse(v["joint_address"].as_str().unwrap()).unwrap();
    (view, PublicKey::from_bytes(address.spend).unwrap())
}

#[test]
fn decodes_the_lock_output_of_a_real_transaction() {
    let v = vector();
    let tx = &v["tx"];
    let extra: Vec<u8> = tx["extra"].as_array().unwrap().iter().map(|b| b.as_u64().unwrap() as u8).collect();
    let tx_keys = parse_extra(&extra);
    assert_eq!(tx_keys.main.len(), 1);
    let (view, spend) = keys(&v);

    let found: Vec<(u64, u64)> = outputs(tx)
        .iter()
        .filter_map(|o| decode_output(&view, &spend, &tx_keys, o).map(|amount| (o.index, amount)))
        .collect();
    assert_eq!(found.len(), 1, "exactly one output pays the joint address");
    let (index, amount) = found[0];
    assert_eq!(amount, v["expected"]["amount"].as_u64().unwrap());
    assert_eq!(hex::encode(outputs(tx)[index as usize].key), v["expected"]["output_key"].as_str().unwrap());
}

#[test]
fn forged_amounts_and_foreign_keys_do_not_decode() {
    let v = vector();
    let tx = &v["tx"];
    let extra: Vec<u8> = tx["extra"].as_array().unwrap().iter().map(|b| b.as_u64().unwrap() as u8).collect();
    let tx_keys = parse_extra(&extra);
    let (view, spend) = keys(&v);
    let lock = outputs(tx).into_iter().find(|o| decode_output(&view, &spend, &tx_keys, o).is_some()).unwrap();

    // A lying daemon changes the encrypted amount: the commitment no longer matches.
    let mut forged = lock;
    forged.ecdh_amount[0] ^= 1;
    assert_eq!(decode_output(&view, &spend, &tx_keys, &forged), None);
    // Or swaps the commitment for one of its choosing.
    let mut forged = lock;
    forged.commitment[5] ^= 1;
    assert_eq!(decode_output(&view, &spend, &tx_keys, &forged), None);
    // A wrong view tag on our key means a corrupted transaction.
    let mut forged = lock;
    forged.view_tag = forged.view_tag.map(|t| t ^ 1);
    assert_eq!(decode_output(&view, &spend, &tx_keys, &forged), None);
    // Another wallet's view key finds nothing.
    let other = SecretKey::from_bytes([7; 32]).unwrap();
    assert_eq!(decode_output(&other, &spend, &tx_keys, &lock), None);
}
