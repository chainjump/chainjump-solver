use chainjump_protocol::{PublicValues, Statement};

#[test]
fn rust_public_values_match_foundry_fixture_byte_for_byte() {
    let fixture = include_str!("../contracts/test/fixtures/public-values.hex").trim();
    let fixture = hex::decode(fixture.strip_prefix("0x").unwrap()).unwrap();
    let encoded = PublicValues {
        statement: Statement {
            swap_id: [0x11; 32],
            recipient_address: [b'A'; 95],
            winning_xmr_amount: 0x0102_0304_0506_0708,
            min_payment_height: 0x1112_1314_1516_1718,
            randomx_difficulty: 0x0102_0304_0506_0708_1112_1314_1516_1718,
        },
        txid: [0x22; 32],
        output_key: [0x33; 32],
    }
    .abi_encode();
    assert_eq!(encoded, fixture);
    assert_eq!(encoded.len(), 352);
}
