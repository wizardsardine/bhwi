/// Ledger policy inference and signing-context preparation.
#[cfg(feature = "ledger")]
pub mod ledger;

use bhwi::bitcoin::{Network, secp256k1::ecdsa::Signature};
use bhwi::psbt::{VersionedPsbt, VersionedPsbtError};

use crate::{
    DeviceContext, HWIDeviceError,
    device::{Device, DeviceType},
};
#[cfg(feature = "ledger")]
use crate::{
    psbt::{merge_psbt_signatures, strip_legacy_witness_utxos},
    signing::ledger::{
        LedgerAddressType, LedgerSigningError, ledger_signing_contexts, strip_for_legacy_policy,
    },
};

/// Non-exhaustive because `Ledger` appears with a feature anything in the build
/// can turn on, whatever the caller itself was compiled with.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SignError {
    /// Ledger wallet-policy inference or signing-context preparation failed.
    #[cfg(feature = "ledger")]
    #[error(transparent)]
    Ledger(#[from] LedgerSigningError),

    /// The device operation failed.
    #[error(transparent)]
    Device(#[from] HWIDeviceError),

    /// The device's PSBT could not be written back in the request's version.
    #[error(transparent)]
    Psbt(#[from] VersionedPsbtError),
}

/// A PSBT returned by the device.
pub struct SignedPsbt {
    /// The PSBT with any signatures the device added, in the request's version.
    pub psbt: VersionedPsbt,
    /// Whether the device changed the PSBT.
    pub signed: bool,
}

/// Signs under a caller-built policy rather than deriving one from the PSBT.
pub async fn sign_psbt_with_context(
    device: &mut Device,
    psbt: VersionedPsbt,
    context: DeviceContext,
) -> Result<SignedPsbt, SignError> {
    let psbt_v0 = psbt.as_psbt_v0().clone();
    let original = psbt_v0.serialize();

    #[cfg(feature = "ledger")]
    if let DeviceContext::Ledger { wallet_policy, .. } = &context {
        let mut signing_psbt = psbt_v0.clone();
        strip_for_legacy_policy(&mut signing_psbt, wallet_policy);
        let result = device.device().sign_tx(signing_psbt, Some(context)).await?;
        let mut signed_psbt = psbt_v0;
        merge_psbt_signatures(&mut signed_psbt, result);
        return Ok(SignedPsbt {
            signed: signed_psbt.serialize() != original,
            psbt: psbt.restore_version(signed_psbt)?,
        });
    }

    let signed_psbt = device.device().sign_tx(psbt_v0, Some(context)).await?;
    Ok(SignedPsbt {
        signed: signed_psbt.serialize() != original,
        psbt: psbt.restore_version(signed_psbt)?,
    })
}

/// Signs with every wallet policy the PSBT needs, which on a Ledger means one
/// `sign_tx` round per policy.
pub async fn sign_psbt(
    device: &mut Device,
    psbt: VersionedPsbt,
    network: Network,
) -> Result<SignedPsbt, SignError> {
    #[cfg(not(feature = "ledger"))]
    let _ = network;

    let psbt_v0 = psbt.as_psbt_v0().clone();
    let original = psbt_v0.serialize();

    #[cfg(feature = "ledger")]
    if device.device_type() == DeviceType::Ledger {
        let contexts = ledger_signing_contexts(device, &psbt_v0, network).await?;
        if contexts.is_empty() {
            return Ok(SignedPsbt {
                psbt,
                signed: false,
            });
        }
        let mut signed_psbt = psbt_v0;
        for signing in contexts {
            let mut signing_psbt = signed_psbt.clone();
            if signing.address_type == LedgerAddressType::Legacy {
                strip_legacy_witness_utxos(&mut signing_psbt);
            }
            let result = device
                .device()
                .sign_tx(signing_psbt, Some(signing.context))
                .await?;
            merge_psbt_signatures(&mut signed_psbt, result);
        }
        return Ok(SignedPsbt {
            signed: signed_psbt.serialize() != original,
            psbt: psbt.restore_version(signed_psbt)?,
        });
    }

    let signed_psbt = device.device().sign_tx(psbt_v0, None).await?;
    Ok(SignedPsbt {
        signed: signed_psbt.serialize() != original,
        psbt: psbt.restore_version(signed_psbt)?,
    })
}

/// Normalizes a message-signature header by removing Coldcard's offset when present.
///
/// Coldcard headers at least 8 are reduced by 8; other headers are unchanged.
pub fn message_signature_header(device_type: DeviceType, header: u8) -> u8 {
    if device_type == DeviceType::Coldcard && header >= 8 {
        return header - 8;
    }
    header
}

/// Encodes a normalized header and compact ECDSA signature as 65 bytes.
pub fn message_signature(device_type: DeviceType, header: u8, signature: &Signature) -> [u8; 65] {
    let mut payload = [0u8; 65];
    payload[0] = message_signature_header(device_type, header);
    payload[1..].copy_from_slice(&signature.serialize_compact());
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_coldcard_header_is_shifted() {
        for device_type in DeviceType::ALL {
            let shifted = device_type == DeviceType::Coldcard;
            assert_eq!(
                message_signature_header(device_type, 40),
                if shifted { 32 } else { 40 },
                "{device_type}"
            );
        }
    }

    #[test]
    fn a_header_below_the_offset_is_left_alone() {
        assert_eq!(message_signature_header(DeviceType::Coldcard, 7), 7);
    }
}
