use core::{fmt, str::FromStr};

use base64ct::{Base64, Encoding};
use bitcoin::psbt::{self, Psbt};
use psbt_v2::{CombineError, DeserializeError, DetermineLockTimeError, FundingUtxoError, PsbtV0};

/// A version 0 or 2 PSBT, signed as version 0 and written back in its original version.
#[derive(Debug, Clone, PartialEq)]
pub struct VersionedPsbt {
    psbt: Psbt,
    v2: Option<psbt_v2::Psbt>,
}

#[derive(Debug, thiserror::Error)]
pub enum VersionedPsbtError {
    #[error("invalid PSBT base64: {0}")]
    Base64(#[from] base64ct::Error),
    #[error("invalid PSBT: {0}")]
    Decode(#[from] DeserializeError),
    #[error("invalid PSBT: {0}")]
    Psbt(#[from] psbt::Error),
    #[error("invalid PSBT: {0}")]
    LockTime(#[from] DetermineLockTimeError),
    #[error("invalid PSBT: input {index}: {source}")]
    PreviousOutput {
        index: usize,
        source: FundingUtxoError,
    },
    #[error("the PSBT signed by the device spends a different transaction")]
    TransactionChanged,
    #[error("the PSBT signed by the device does not combine with the request: {0}")]
    Combine(#[from] CombineError),
}

impl VersionedPsbt {
    pub fn deserialize(bytes: &[u8]) -> Result<Self, VersionedPsbtError> {
        let v2 = match Psbt::deserialize(bytes) {
            Err(psbt::Error::Version(_)) => psbt_v2::Psbt::deserialize(bytes)?.into_psbt(),
            psbt => {
                let psbt = psbt?;
                check_previous_outputs(&PsbtV0::deserialize(bytes)?.into_psbt())?;
                return Ok(Self { psbt, v2: None });
            }
        };
        check_previous_outputs(&v2)?;
        let v0 = PsbtV0::from_psbt(v2.clone())?.serialize();
        let mut psbt = Psbt::deserialize(&v0)?;
        // psbt-v2 0.4.0 writes no PSBT_OUT_REDEEM_SCRIPT into a version 0 PSBT.
        for (output, v2_output) in psbt.outputs.iter_mut().zip(&v2.outputs) {
            output.redeem_script.clone_from(&v2_output.redeem_script);
        }
        Ok(Self { psbt, v2: Some(v2) })
    }

    pub fn serialize(&self) -> Vec<u8> {
        match &self.v2 {
            Some(v2) => v2.serialize(),
            None => self.psbt.serialize(),
        }
    }

    pub fn as_psbt_v0(&self) -> &Psbt {
        &self.psbt
    }

    pub fn restore_version(
        self,
        signed_psbt_from_device: Psbt,
    ) -> Result<Self, VersionedPsbtError> {
        let Some(v2) = self.v2 else {
            return Ok(Self {
                psbt: signed_psbt_from_device,
                v2: None,
            });
        };
        if signed_psbt_from_device.unsigned_tx != self.psbt.unsigned_tx {
            return Err(VersionedPsbtError::TransactionChanged);
        }
        let tx_modifiable_flags = v2.global.tx_modifiable_flags;
        let signed = to_psbt_v2(&signed_psbt_from_device)?;
        let mut restored = v2.combine_with(signed.clone())?;
        restored.global.tx_modifiable_flags = tx_modifiable_flags;
        // combine_with keeps the request's value where both hold one.
        for (restored, signed) in restored.inputs.iter_mut().zip(signed.inputs) {
            restored.partial_sigs.extend(signed.partial_sigs);
            restored.tap_script_sigs.extend(signed.tap_script_sigs);
            if signed.tap_key_sig.is_some() {
                restored.tap_key_sig = signed.tap_key_sig;
            }
            if signed.final_script_sig.is_some() {
                restored.final_script_sig = signed.final_script_sig;
            }
            if signed.final_script_witness.is_some() {
                restored.final_script_witness = signed.final_script_witness;
            }
        }
        Ok(Self {
            psbt: signed_psbt_from_device,
            v2: Some(restored),
        })
    }
}

impl From<Psbt> for VersionedPsbt {
    fn from(psbt: Psbt) -> Self {
        Self { psbt, v2: None }
    }
}

impl FromStr for VersionedPsbt {
    type Err = VersionedPsbtError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::deserialize(&Base64::decode_vec(s)?)
    }
}

impl fmt::Display for VersionedPsbt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&Base64::encode_string(&self.serialize()))
    }
}

pub(crate) fn to_psbt_v2(psbt: &Psbt) -> Result<psbt_v2::Psbt, DeserializeError> {
    Ok(PsbtV0::deserialize(&psbt.serialize())?.into_psbt())
}

fn check_previous_outputs(psbt: &psbt_v2::Psbt) -> Result<(), VersionedPsbtError> {
    for (index, funding_utxo) in psbt.iter_funding_utxos().enumerate() {
        match funding_utxo {
            Ok(_) | Err(FundingUtxoError::MissingUtxo) => {}
            Err(source) => return Err(VersionedPsbtError::PreviousOutput { index, source }),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        Amount, EcdsaSighashType, OutPoint, PublicKey, ScriptBuf, Transaction, TxIn, TxOut, Txid,
        absolute::LockTime,
        ecdsa,
        hashes::Hash as _,
        secp256k1::{Message, Secp256k1, SecretKey},
        transaction::Version,
    };
    use psbt_v2::TxModifiableFlags;

    fn secret_key() -> SecretKey {
        SecretKey::from_slice(&[1; 32]).unwrap()
    }

    fn key() -> PublicKey {
        PublicKey::new(secret_key().public_key(&Secp256k1::new()))
    }

    fn output(sats: u64) -> TxOut {
        TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::new_p2pkh(&key().pubkey_hash()),
        }
    }

    fn previous_tx(sats: u64) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([1; 32]),
                    vout: 0,
                },
                ..TxIn::default()
            }],
            output: vec![output(sats)],
        }
    }

    fn psbt(vout: u32, non_witness_utxo: Transaction, witness_utxo: Option<TxOut>) -> Psbt {
        let unsigned_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: previous_tx(10_000_000_000).compute_txid(),
                    vout,
                },
                ..TxIn::default()
            }],
            output: vec![output(90_000_000)],
        };
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).unwrap();
        psbt.inputs[0].non_witness_utxo = Some(non_witness_utxo);
        psbt.inputs[0].witness_utxo = witness_utxo;
        psbt
    }

    fn v2_bytes(psbt: &Psbt, flags: TxModifiableFlags) -> Vec<u8> {
        let mut v2 = to_psbt_v2(psbt).unwrap();
        v2.global.tx_modifiable_flags = flags;
        v2.serialize()
    }

    #[test]
    fn a_version_0_psbt_stays_version_0() {
        let v0_bytes = psbt(0, previous_tx(10_000_000_000), None).serialize();
        let v0 = VersionedPsbt::deserialize(&v0_bytes).unwrap();
        assert_eq!(v0.serialize(), v0_bytes);
    }

    fn signature(digest: u8) -> ecdsa::Signature {
        ecdsa::Signature {
            signature: Secp256k1::new()
                .sign_ecdsa(&Message::from_digest([digest; 32]), &secret_key()),
            sighash_type: EcdsaSighashType::All,
        }
    }

    #[test]
    fn the_device_signature_is_written_back_as_v2() {
        let mut request = psbt(0, previous_tx(10_000_000_000), None);
        request.inputs[0].partial_sigs.insert(key(), signature(2));
        let flags = TxModifiableFlags::with_all_modifiable();
        let psbt_to_sign = VersionedPsbt::deserialize(&v2_bytes(&request, flags)).unwrap();
        let mut signed_psbt_from_device = psbt_to_sign.as_psbt_v0().clone();
        signed_psbt_from_device.inputs[0]
            .partial_sigs
            .insert(key(), signature(3));
        let signed_psbt = psbt_to_sign
            .restore_version(signed_psbt_from_device)
            .unwrap();
        let reread = psbt_v2::Psbt::deserialize(&signed_psbt.serialize())
            .unwrap()
            .into_psbt();
        assert_eq!(
            reread.inputs[0].partial_sigs.get(&key()),
            Some(&signature(3))
        );
        assert_eq!(reread.global.tx_modifiable_flags, flags);
    }

    #[test]
    fn a_p2sh_change_output_keeps_its_redeem_script() {
        let redeem_script = ScriptBuf::new_p2wpkh(&key().wpubkey_hash().unwrap());
        let mut request = psbt(0, previous_tx(10_000_000_000), None);
        request.unsigned_tx.output[0].script_pubkey =
            ScriptBuf::new_p2sh(&redeem_script.script_hash());
        request.outputs[0].redeem_script = Some(redeem_script.clone());
        let psbt_to_sign =
            VersionedPsbt::deserialize(&v2_bytes(&request, TxModifiableFlags::new())).unwrap();
        assert_eq!(
            psbt_to_sign.as_psbt_v0().outputs[0].redeem_script,
            Some(redeem_script)
        );
    }

    #[test]
    fn a_signed_psbt_for_another_transaction_is_refused() {
        let psbt_to_sign = VersionedPsbt::deserialize(&v2_bytes(
            &psbt(0, previous_tx(10_000_000_000), None),
            TxModifiableFlags::new(),
        ))
        .unwrap();
        let mut signed_psbt_from_device = psbt_to_sign.as_psbt_v0().clone();
        signed_psbt_from_device.unsigned_tx.lock_time = LockTime::from_consensus(1);
        assert!(matches!(
            psbt_to_sign.restore_version(signed_psbt_from_device),
            Err(VersionedPsbtError::TransactionChanged)
        ));
    }

    #[test]
    fn inconsistent_previous_outputs_are_refused() {
        let real_previous_tx = previous_tx(10_000_000_000);
        let cases = [
            (
                psbt(0, real_previous_tx.clone(), Some(output(10_000_000_000))),
                true,
            ),
            (
                psbt(0, real_previous_tx.clone(), Some(output(100_000_000))),
                false,
            ),
            (psbt(0, previous_tx(100_000_000), None), false),
            (psbt(1, real_previous_tx, None), false),
        ];
        for (psbt, accepted) in cases {
            for bytes in [psbt.serialize(), v2_bytes(&psbt, TxModifiableFlags::new())] {
                assert_eq!(VersionedPsbt::deserialize(&bytes).is_ok(), accepted);
            }
        }
    }
}
