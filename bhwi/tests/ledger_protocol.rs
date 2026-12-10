#![cfg(feature = "ledger")]

use std::str::FromStr;

use bhwi::{
    Interpreter,
    ledger::{
        LedgerCommand, LedgerDisplayAddress, LedgerError, LedgerInterpreter, LedgerResponse,
        LedgerWalletPolicy, Version, apdu::ApduCommand, store::StoreError,
    },
};
use bitcoin::{
    Amount, Network, PublicKey, ScriptBuf, Transaction, TxIn, TxOut, absolute,
    bip32::{DerivationPath, Fingerprint, Xpub},
    hashes::{Hash, sha256},
    hex::DisplayHex,
    key::TapTweak,
    psbt::{Psbt, raw::ProprietaryKey},
    transaction,
};
use miniscript::descriptor::WalletPolicy;

const A: &str = "[0266a74a/48'/1'/0'/2']tpubDFEXpjxZr3xqdAFQWoDRzo5CaJCc7zFbNV7WzB43oAnLvTSq9Kw8A7iJPWmgJbpCZ4nndgZgjsVb7dr1rnBmYdnmcWz7sfhyvBdhueh5XaX";
const B: &str = "[ffd63c8d/48'/1'/0'/2']tpubDExA3EC3iAsPxPhFn4j6gMiVup6V2eH3qKyk69RcTc9TTNRfFYVPad8bJD5FCHVQxyBT4izKsvr7Btd2R4xmQ1hZkvsqGBaeE82J71uTK4N";
const PUBKEY: &str = "034f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

struct NativeCommand(LedgerCommand);
impl TryFrom<NativeCommand> for LedgerCommand {
    type Error = LedgerError;
    fn try_from(command: NativeCommand) -> Result<Self, Self::Error> {
        Ok(command.0)
    }
}
type Driver = LedgerInterpreter<NativeCommand, ApduCommand, LedgerResponse, LedgerError>;

fn xpub() -> Xpub {
    A.split_once(']').unwrap().1.parse().unwrap()
}
fn wallet(key: &str) -> LedgerWalletPolicy {
    let mut policy = WalletPolicy::from_str("wpkh(@0/<0;1>/*)").unwrap();
    policy.set_key_info(vec![key.parse().unwrap()]).unwrap();
    LedgerWalletPolicy::new("single".into(), Version::V2, policy)
}
fn complex_descriptor() -> String {
    format!(
        "tr({A}/<0;1>/*,{{{{and_v(v:multi_a(1,{B}/<2;3>/*,{A}/<2;3>/*),older(17)),and_v(v:multi_a(1,{B}/<4;5>/*,{A}/<4;5>/*),older(20))}},pk({B}/<0;1>/*)}})"
    )
}
fn start(command: LedgerCommand) -> (Driver, ApduCommand) {
    let mut driver = Driver::default();
    let apdu = driver.start(NativeCommand(command)).unwrap();
    (driver, apdu)
}
fn register(policy: &LedgerWalletPolicy) -> (Driver, ApduCommand) {
    start(LedgerCommand::RegisterWallet {
        policy: policy.clone(),
    })
}
fn reply(data: impl AsRef<[u8]>, status: u16) -> Vec<u8> {
    [data.as_ref(), &status.to_be_bytes()].concat()
}
fn delegated(driver: &mut Driver, data: &[u8]) -> Result<ApduCommand, LedgerError> {
    driver
        .exchange(reply(data, 0xe000))
        .map(|command| command.expect("continuation"))
}
fn hash(data: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(data).to_byte_array()
}
fn preimage(driver: &mut Driver, data: &[u8]) -> Result<ApduCommand, LedgerError> {
    delegated(driver, &[&[0x40, 0][..], &hash(data)].concat())
}
fn psbt() -> Psbt {
    Psbt::from_unsigned_tx(Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![TxOut {
            value: Amount::from_sat(123),
            script_pubkey: ScriptBuf::new(),
        }],
    })
    .unwrap()
}
fn sign(psbt: Psbt) -> (Driver, ApduCommand) {
    start(LedgerCommand::SignPsbt {
        psbt,
        policy: wallet(A),
        hmac: None,
    })
}
fn derive_address(policy: &LedgerWalletPolicy, change: bool, index: u32) -> String {
    policy
        .policy
        .clone()
        .into_descriptor()
        .unwrap()
        .into_single_descriptors()
        .unwrap()[usize::from(change)]
    .at_derivation_index(index)
    .unwrap()
    .address(Network::Testnet)
    .unwrap()
    .to_string()
}
fn address_request(policy: LedgerWalletPolicy, change: bool, index: u32) -> LedgerCommand {
    LedgerCommand::GetWalletAddress {
        address: LedgerDisplayAddress::ByWalletPolicy {
            policy,
            hmac: Some([7; 32]),
            change,
            address_index: index,
            display: true,
        },
    }
}

#[test]
fn app_info_preserves_the_response_and_error_context() {
    let bitcoin = b"\x01\x07Bitcoin\x032.4\x01\x09";
    for (response, name, version, flags) in [
        (&bitcoin[..], "Bitcoin", "2.4", &[9][..]),
        (&b"\x01\x05BOLOS\x011"[..], "BOLOS", "1", &[]),
    ] {
        let (mut driver, _) = start(LedgerCommand::GetAppInfo);
        assert!(driver.exchange(reply(response, 0x9000)).unwrap().is_none());
        let LedgerResponse::AppInfo(info) = driver.end().unwrap() else {
            panic!("app info")
        };
        assert_eq!(
            (
                info.app_name.as_str(),
                info.version.as_str(),
                info.flags.as_slice(),
            ),
            (name, version, flags)
        );
    }
    let data = [1];
    let (mut driver, _) = start(LedgerCommand::GetAppInfo);
    assert!(matches!(
        driver.exchange(reply(data, 0x9000)),
        Err(LedgerError::UnexpectedResult(bytes, context))
            if bytes == data && context.contains("app name")
    ));
}

#[test]
fn address_reply_preserves_original_text() {
    let policy = wallet(A);
    let address = derive_address(&policy, true, 7).to_uppercase();
    let (mut driver, _) = start(address_request(policy, true, 7));
    driver.exchange(reply(&address, 0x9000)).unwrap();
    assert!(matches!(driver.end().unwrap(), LedgerResponse::Address(text) if text == address));
}

#[test]
fn repeated_keys_keep_their_wallet_ids_in_both_policy_versions() {
    let descriptor = WalletPolicy::from_str(&complex_descriptor()).unwrap();
    for (version, id) in [
        (
            Version::V1,
            "1e67c0bfe94de9fa9732869c3d6406c1447ee5e0755a63d9491540e4d4338458",
        ),
        (
            Version::V2,
            "e995b166b824cdf307d770f7f49984388755fba387f0a0aa67f71ffc7b97f6ca",
        ),
    ] {
        let policy =
            LedgerWalletPolicy::new("taproot-repeated".into(), version, descriptor.clone());
        let (_, registration) = register(&policy);
        assert_eq!(hash(&registration.data[1..]).as_hex().to_string(), id);
        assert_eq!(policy.id().unwrap().as_hex().to_string(), id);
    }
}

#[test]
fn delegated_unknown_root_preserves_the_bhwi_error() {
    let (mut driver, _) = register(&wallet(A));
    let request = [&[0x42][..], &[9; 64]].concat();
    assert!(matches!(
        delegated(&mut driver, &request),
        Err(LedgerError::Store(StoreError::UnknownMerkleRoot))
    ));
    assert!(driver.end().is_err());
}

#[test]
fn psbt_proprietary_data_is_delegated_and_invalid_psbts_are_rejected() {
    let mut original = psbt();
    let proprietary = ProprietaryKey {
        prefix: b"musig".to_vec(),
        subtype: 7,
        key: vec![8],
    };
    original.inputs[0]
        .proprietary
        .insert(proprietary, b"input proprietary".to_vec());
    let (mut driver, _) = sign(original.clone());
    let bytes = b"\0input proprietary";
    assert_eq!(&preimage(&mut driver, bytes).unwrap().data[2..], bytes);
    driver.exchange(reply([], 0x9000)).unwrap();
    assert!(
        matches!(driver.end().unwrap(), LedgerResponse::SignedPsbt(returned) if returned == original)
    );

    original.inputs.clear();
    assert!(matches!(
        Driver::default().start(NativeCommand(LedgerCommand::SignPsbt {
            psbt: original,
            policy: wallet(A),
            hmac: None
        })),
        Err(LedgerError::InvalidPsbt(context)) if context.starts_with("could not prepare PSBT:")
    ));
}

fn yield_result(psbt: Psbt, payloads: &[Vec<u8>]) -> Result<LedgerResponse, LedgerError> {
    let (mut driver, _) = sign(psbt);
    for payload in payloads {
        delegated(&mut driver, &[&[0x10][..], payload].concat())?;
    }
    driver.exchange(reply([], 0x9000))?;
    driver.end()
}
#[test]
fn signatures_insert_ecdsa_and_both_taproot_paths() {
    let public = PublicKey::from_str(PUBKEY).unwrap();
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let secret = bitcoin::secp256k1::SecretKey::from_slice(&[1; 32]).unwrap();
    let sig = bitcoin::ecdsa::Signature::sighash_all(
        secp.sign_ecdsa(&bitcoin::secp256k1::Message::from_digest([2; 32]), &secret),
    );
    let ecdsa = [&[0, 33][..], &public.to_bytes(), &sig.to_vec()].concat();
    let (internal_key, _) = public.inner.x_only_public_key();
    let (output_key, _) = internal_key.tap_tweak(&secp, None);
    let keypath = [&[0, 32][..], &output_key.serialize(), &[0xaa; 64]].concat();
    let scriptpath = [
        &[0, 64][..],
        &internal_key.serialize(),
        &[0xbb; 32],
        &[0xaa; 64],
    ]
    .concat();
    let mut spending = psbt();
    spending.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(123),
        script_pubkey: ScriptBuf::new_p2tr_tweaked(output_key),
    });
    let wrong_keypath = [&[0, 32][..], &internal_key.serialize(), &[0xaa; 64]].concat();
    assert!(matches!(
        yield_result(spending.clone(), &[wrong_keypath]),
        Err(LedgerError::InvalidPsbt(context))
            if context == "could not apply signature for input 0: The key-path signature is not for the output key of the spent output"
    ));
    let LedgerResponse::SignedPsbt(returned) =
        yield_result(spending, &[ecdsa, keypath, scriptpath]).unwrap()
    else {
        panic!("signed PSBT")
    };
    assert_eq!(returned.inputs[0].partial_sigs.get(&public), Some(&sig));
    assert!(returned.inputs[0].tap_key_sig.is_some());
    assert_eq!(returned.inputs[0].tap_script_sigs.len(), 1);
}
#[test]
fn malformed_yields_keep_context_and_ignored_yields_still_check_the_index() {
    assert!(matches!(
        yield_result(psbt(), &[vec![0]]),
        Err(LedgerError::InvalidPsbt(context))
            if context.starts_with("invalid partial signature yield:")
    ));

    let mut payload = vec![0xfe, 0, 0, 0, 0x80, 0];
    assert!(matches!(
        yield_result(psbt(), std::slice::from_ref(&payload)).unwrap(),
        LedgerResponse::SignedPsbt(returned) if returned == psbt()
    ));
    payload[5] = 1;
    assert!(matches!(
        yield_result(psbt(), &[payload]),
        Err(LedgerError::InvalidPsbt(context)) if context == "invalid input index 1"
    ));
}

#[test]
fn message_delegation_handles_a_missing_leaf() {
    let (mut driver, apdu) = start(LedgerCommand::SignMessage {
        message: b"message".to_vec(),
        path: DerivationPath::master(),
    });
    let chunk = b"\0message";
    assert_eq!(&preimage(&mut driver, chunk).unwrap().data[2..], chunk);
    let root = &apdu.data[apdu.data.len() - 32..];
    let missing = [&[0x42][..], root, &[9; 32]].concat();
    assert_eq!(delegated(&mut driver, &missing).unwrap().data, [0, 0]);
}

#[test]
fn registration_parser_requires_exactly_64_bytes_and_redacts_payload() {
    for length in [63, 65] {
        let (mut driver, _) = register(&wallet(A));
        let data = vec![b'x'; length];
        assert!(matches!(
            driver.exchange(reply(data, 0x9000)),
            Err(LedgerError::UnexpectedResult(bytes, context)) if bytes.is_empty()
                && context.starts_with("register wallet:")
                && context.contains(&format!("expected 64, got {length}"))
        ));
    }
}

fn route_address(
    by_path: bool,
    change: bool,
    index: u32,
    xpub: Xpub,
) -> (Driver, ApduCommand, LedgerWalletPolicy) {
    if !by_path {
        let origin = A.split_once(']').unwrap().0;
        let policy = wallet(&format!("{origin}]{xpub}"));
        let (driver, command) = start(address_request(policy.clone(), change, index));
        return (driver, command, policy);
    }
    let path: DerivationPath = format!("m/84'/1'/0'/{}/{index}", u8::from(change))
        .parse()
        .unwrap();
    let fingerprint: Fingerprint = "0266a74a".parse().unwrap();
    let policy = LedgerWalletPolicy::new(
        String::new(),
        Version::V2,
        bhwi::ledger::singlesig_wallet_policy(&path, fingerprint, xpub).unwrap(),
    );
    let (mut driver, initial) = start(LedgerCommand::GetWalletAddress {
        address: LedgerDisplayAddress::ByPath {
            path,
            display: true,
        },
    });
    assert_eq!(initial.ins, 5);
    let xpub_command = driver
        .exchange(reply(fingerprint.as_bytes(), 0x9000))
        .unwrap()
        .unwrap();
    assert_eq!(xpub_command.ins, 0);
    let address_command = driver
        .exchange(reply(xpub.to_string(), 0x9000))
        .unwrap()
        .unwrap();
    (driver, address_command, policy)
}

#[test]
fn paranoid_address_checks_cover_both_routes_and_retained_indices() {
    for (change, index) in [(false, 0), (true, 7)] {
        for by_path in [false, true] {
            for mismatch in [false, true] {
                let (mut driver, command, policy) = route_address(by_path, change, index, xpub());
                assert_eq!(
                    &command.data[65..],
                    &[u8::from(change), 0, 0, 0, index as u8]
                );
                let address = derive_address(&policy, change, index + u32::from(mismatch));
                let result = driver.exchange(reply(&address, 0x9000));
                if mismatch {
                    assert!(
                        matches!(result, Err(LedgerError::UnexpectedResult(bytes, context)) if bytes == address.as_bytes() && context.contains("Invalid address"))
                    );
                    assert!(
                        driver
                            .exchange(reply(derive_address(&policy, change, index), 0x9000))
                            .unwrap()
                            .is_none()
                    );
                    assert!(driver.end().is_err());
                } else {
                    assert!(result.unwrap().is_none());
                    assert!(
                        matches!(driver.end().unwrap(), LedgerResponse::Address(text) if text == address)
                    );
                }
            }
        }
    }
}

fn registration_followup(mut driver: Driver, policy: &LedgerWalletPolicy) -> Driver {
    let id = policy.id().unwrap();
    let hmac = [7; 32];
    let command = driver
        .exchange(reply([&id[..], &hmac].concat(), 0x9000))
        .unwrap()
        .expect("registration must verify an address");
    assert_eq!(
        (command.cla, command.ins, command.p1, command.p2),
        (0xe1, 3, 0, 1)
    );
    assert_eq!(command.data[0], 0);
    assert_eq!(&command.data[1..33], &id);
    assert_eq!(&command.data[33..65], &hmac);
    assert_eq!(&command.data[65..], &[0; 5]);
    driver
}

#[test]
fn registration_is_not_finished_until_independent_verification() {
    let policy = wallet(A);
    assert!(matches!(
        registration_followup(register(&policy).0, &policy).end(),
        Err(LedgerError::NoErrorOrResult)
    ));
    let mut driver = registration_followup(register(&policy).0, &policy);
    let wire = policy.serialize().unwrap();
    assert_eq!(&preimage(&mut driver, &wire).unwrap().data[2..], wire);
    driver
        .exchange(reply(derive_address(&policy, false, 0), 0x9000))
        .unwrap();
    assert!(matches!(driver.end().unwrap(), LedgerResponse::WalletHmac(hmac) if hmac == [7;32]));
}

#[test]
fn registration_rejects_a_mismatched_wallet_id_without_returning_the_hmac() {
    let policy = wallet(A);
    let mut id = policy.id().unwrap();
    id[0] ^= 1;
    let (mut driver, _) = register(&policy);
    assert!(matches!(
        driver.exchange(reply([&id[..], &[7; 32]].concat(), 0x9000)),
        Err(LedgerError::UnexpectedResult(bytes, context)) if bytes.is_empty()
            && context == "register wallet: wallet ID does not match the requested policy"
    ));
    assert!(matches!(driver.end(), Err(LedgerError::NoErrorOrResult)));
}

#[test]
fn registration_address_verification_rejects_stale_wallet_key_preimage_chunks() {
    let suffix = "/2147483647".repeat(12);
    let path: DerivationPath = format!("m{suffix}").parse().unwrap();
    let child = xpub()
        .derive_pub(&bitcoin::secp256k1::Secp256k1::verification_only(), &path)
        .unwrap();
    let origin = A.split_once(']').unwrap().0;
    let key = format!("{origin}{suffix}]{child}");
    let preimage_bytes = format!("\0{key}");
    let policy = wallet(&key);
    let (mut driver, _) = register(&policy);
    let first = preimage(&mut driver, preimage_bytes.as_bytes()).unwrap();
    assert!(first.data.len() < preimage_bytes.len());

    let mut driver = registration_followup(driver, &policy);
    assert!(matches!(
        delegated(&mut driver, &[0xa0]),
        Err(LedgerError::Store(StoreError::UnexpectedQueue))
    ));
}

#[test]
fn registration_followup_fails_closed() {
    let policy = wallet(A);
    let failures = [
        (reply(derive_address(&policy, false, 1), 0x9000), 0),
        (reply(b"not an address", 0x9000), 0),
        (reply([], 0x6a80), 1),
        (reply([], 0x6985), 2),
        (reply([0xff], 0xe000), 3),
        (vec![0x90], 4),
    ];
    for (response, category) in failures {
        let mut driver = registration_followup(register(&policy).0, &policy);
        let error = driver
            .exchange(response)
            .err()
            .expect("follow-up must fail");
        assert!(matches!(
            (category, error),
            (0, LedgerError::UnexpectedResult(_, _))
                | (
                    1,
                    LedgerError::Status(_, "register wallet: address verification")
                )
                | (2, LedgerError::UserCancelled(_))
                | (3, LedgerError::Store(_))
                | (4, LedgerError::Apdu(_))
        ));
        // A failed reply consumes the HMAC; a later success cannot release it.
        assert!(
            driver
                .exchange(reply(derive_address(&policy, false, 0), 0x9000))
                .unwrap()
                .is_none()
        );
        assert!(matches!(driver.end(), Err(LedgerError::NoErrorOrResult)));
    }
}

#[test]
fn address_routes_fail_closed() {
    for by_path in [false, true] {
        for response in [
            reply(b"not an address", 0x9000),
            reply([], 0x6a80),
            reply([0xff], 0xe000),
            vec![0x90],
        ] {
            let (mut driver, _, policy) = route_address(by_path, false, 0, xpub());
            assert!(driver.exchange(response).is_err());
            driver
                .exchange(reply(derive_address(&policy, false, 0), 0x9000))
                .unwrap();
            assert!(driver.end().is_err());
        }
    }
}

#[test]
fn address_routes_reject_xpubs_that_overflow_depth_on_derivation() {
    let expected = derive_address(&wallet(A), false, 0);
    let key = Xpub {
        depth: u8::MAX - 1,
        ..xpub()
    };
    for by_path in [false, true] {
        let (mut driver, _, _) = route_address(by_path, false, 0, key);
        assert!(matches!(
            driver.exchange(reply(&expected, 0x9000)),
            Err(LedgerError::UnexpectedResult(_, context)) if context.contains("xpub depth")
        ));
        assert!(driver.end().is_err());
    }
}

#[test]
fn complex_taproot_verification_preserves_repeated_key_multipaths() {
    let policy = LedgerWalletPolicy::new(
        "taproot-repeated".into(),
        Version::V2,
        WalletPolicy::from_str(&complex_descriptor()).unwrap(),
    );
    // Expected addresses use BHWI's miniscript 13; the vendor verifier uses 12.
    for (change, index) in [(false, 0), (true, 7)] {
        let expected = derive_address(&policy, change, index);
        let (mut driver, _) = start(address_request(policy.clone(), change, index));
        assert!(driver.exchange(reply(&expected, 0x9000)).unwrap().is_none());
        assert!(matches!(
            driver.end().unwrap(),
            LedgerResponse::Address(address) if address == expected
        ));
    }

    let mut driver = registration_followup(register(&policy).0, &policy);
    driver
        .exchange(reply(derive_address(&policy, false, 0), 0x9000))
        .unwrap();
    assert!(matches!(
        driver.end().unwrap(),
        LedgerResponse::WalletHmac(hmac) if hmac == [7; 32]
    ));
}
