use std::time::Duration;

use bhwi::{bitcoin::Network, common::ErrorKind, passphrase::HostPassphrase};
use bhwi_async::{Error, HWI, Trezor, transport::trezor::TrezorTransport};
use bhwi_async_transport::emulator::{DEFAULT_EMULATOR_ADDR, EmulatorClient};
use bhwi_e2e_trezor::debuglink::{DEFAULT_DEBUGLINK_ADDR, DebugLink};

// Run against a dedicated Model T emulator initialized with the repository's
// default test mnemonic and TREZOR_PASSPHRASE_PROTECTION=1.
#[tokio::test]
#[ignore = "requires a dedicated passphrase-enabled Model T emulator"]
async fn host_passphrase_limit_and_cancellation() {
    let (limit, expected_fingerprint) =
        match std::env::var("TREZOR_EXPECTED_PASSPHRASE_LIMIT").as_deref() {
            // Independently derived from the BIP39 seed and the BIP32 root key
            // using the standard test mnemonic and the normalized passphrase below.
            Ok("50") => (50, "91fafc60"),
            Ok("128") => (128, "1df65e31"),
            _ => panic!("set TREZOR_EXPECTED_PASSPHRASE_LIMIT to 50 or 128"),
        };
    tokio::time::timeout(Duration::from_secs(30), async {
        for bytes in [limit, limit + 1] {
            // The composed character becomes three UTF-8 bytes under NFKD.
            let passphrase = HostPassphrase::new(format!("é{}", "x".repeat(bytes - 3)));
            let mut dev = Trezor::new(TrezorTransport::new(
                EmulatorClient::new(DEFAULT_EMULATOR_ADDR).await.unwrap(),
            ))
            .with_emulator(true)
            .with_network(Network::Testnet)
            .with_passphrase(Some(passphrase));
            // Initialize without a session ID before each case.
            dev.unlock(Network::Testnet).await.unwrap();

            let debuglink = DebugLink::new(DEFAULT_DEBUGLINK_ADDR).await.unwrap();
            let result = tokio::select! {
                result = dev.get_master_fingerprint() => result,
                _ = debuglink.confirm_until_done(Duration::from_millis(250)) => unreachable!(),
            };
            if bytes == limit {
                assert_eq!(result.unwrap().to_string(), expected_fingerprint);
            } else {
                let err = result.expect_err("one extra normalized byte should be rejected");
                let Error::Interpreter(err) = err else {
                    panic!("expected an interpreter error, got {err:?}");
                };
                assert_eq!(err.kind(), ErrorKind::InvalidInput);
                assert_eq!(err.message(), "Passphrase too long");
                // Keep the same transport and session. The device must be ready
                // for another key command after receiving Cancel.
                let mut dev = dev.with_passphrase(None);
                let fingerprint = tokio::select! {
                    result = dev.get_master_fingerprint() => result.unwrap(),
                    _ = debuglink.confirm_until_done(Duration::from_millis(250)) => unreachable!(),
                };
                assert_eq!(fingerprint.to_string(), "5c9e228d");
            }
            println!("{bytes} normalized bytes: expected outcome verified");
        }
    })
    .await
    .expect("passphrase boundary checks timed out");
}
