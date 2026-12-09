//! PSBT v2 key-value maps and signature decoding for the Ledger Bitcoin application.
use bitcoin::{
    PublicKey,
    consensus::encode::deserialize_partial,
    ecdsa,
    hashes::Hash,
    key::FromSliceError as KeyError,
    psbt::Psbt,
    secp256k1::{self, XOnlyPublicKey},
    taproot,
    taproot::TapLeafHash,
};

/// A PSBT map as key and value bytes, without their length prefixes.
pub type Map = Vec<(Vec<u8>, Vec<u8>)>;

/// Returns the global, input and output maps of `psbt` in the PSBT v2 form the Ledger app reads.
pub fn v2_maps(psbt: &Psbt) -> Result<(Map, Vec<Map>, Vec<Map>), psbt_v2::DeserializeError> {
    let psbt = crate::psbt::to_psbt_v2(psbt)?;
    Ok((
        split_map(&psbt_v2::encode_to_vec(&psbt.global)),
        psbt.inputs
            .iter()
            .map(|input| split_map(&psbt_v2::encode_to_vec(input)))
            .collect(),
        psbt.outputs
            .iter()
            .map(|output| split_map(&psbt_v2::encode_to_vec(output)))
            .collect(),
    ))
}

fn split_map(mut bytes: &[u8]) -> Map {
    let mut map = Map::new();
    while let Ok((key, read)) = deserialize_partial::<Vec<u8>>(bytes) {
        bytes = &bytes[read..];
        if key.is_empty() {
            break;
        }
        let Ok((value, read)) = deserialize_partial::<Vec<u8>>(bytes) else {
            break;
        };
        bytes = &bytes[read..];
        map.push((key, value));
    }
    map
}

/// A yielded Ledger signature and the key identifying its PSBT destination.
pub enum PartialSignature {
    /// An ECDSA public key and signature for the input's partial-signature map.
    Sig(
        /// Signing public key.
        PublicKey,
        /// ECDSA signature including its sighash type.
        ecdsa::Signature,
    ),
    /// A Taproot key, optional script leaf hash, and signature.
    ///
    /// An absent leaf hash indicates key-path signing.
    TapScriptSig(
        /// Signing x-only public key.
        XOnlyPublicKey,
        /// Signed script leaf, or `None` for a key-path signature.
        Option<TapLeafHash>,
        /// Taproot signature including its sighash type.
        taproot::Signature,
    ),
}

impl PartialSignature {
    /// Decodes a key-augmentation length, key data, and trailing signature bytes.
    pub fn from_slice(slice: &[u8]) -> Result<Self, PartialSignatureError> {
        let key_augment_byte = slice
            .first()
            .ok_or(PartialSignatureError::BadKeyAugmentLength)?;
        let key_augment_len = u8::from_le_bytes([*key_augment_byte]) as usize;

        if key_augment_len >= slice.len() {
            Err(PartialSignatureError::BadKeyAugmentLength)
        } else if key_augment_len == 64 {
            let key = XOnlyPublicKey::from_slice(&slice[1..33])
                .map_err(PartialSignatureError::XOnlyPubKey)?;
            let tap_leaf_hash =
                TapLeafHash::from_slice(&slice[33..65]).map_err(PartialSignatureError::TapLeaf)?;
            let sig = taproot::Signature::from_slice(&slice[key_augment_len + 1..])
                .map_err(PartialSignatureError::TaprootSig)?;
            Ok(Self::TapScriptSig(key, Some(tap_leaf_hash), sig))
        } else if key_augment_len == 32 {
            let key = XOnlyPublicKey::from_slice(&slice[1..33])
                .map_err(PartialSignatureError::XOnlyPubKey)?;
            let sig = taproot::Signature::from_slice(&slice[key_augment_len + 1..])
                .map_err(PartialSignatureError::TaprootSig)?;
            Ok(Self::TapScriptSig(key, None, sig))
        } else {
            let key = PublicKey::from_slice(&slice[1..key_augment_len + 1])
                .map_err(PartialSignatureError::PubKey)?;
            let sig = ecdsa::Signature::from_slice(&slice[key_augment_len + 1..])
                .map_err(PartialSignatureError::EcdsaSig)?;
            Ok(Self::Sig(key, sig))
        }
    }
}

/// Errors decoding a yielded Ledger partial signature.
pub enum PartialSignatureError {
    /// Missing or out-of-bounds key-augmentation length.
    BadKeyAugmentLength,
    /// Invalid x-only public key.
    XOnlyPubKey(
        /// X-only key decoder error.
        secp256k1::Error,
    ),
    /// Invalid full public key.
    PubKey(
        /// Public-key decoder error.
        KeyError,
    ),
    /// Invalid ECDSA signature.
    EcdsaSig(
        /// ECDSA signature decoder error.
        ecdsa::Error,
    ),
    /// Invalid Taproot signature.
    TaprootSig(
        /// Taproot signature decoder error.
        taproot::SigFromSliceError,
    ),
    /// Invalid Taproot leaf hash length.
    TapLeaf(
        /// Leaf-hash decoder error.
        bitcoin::hashes::FromSliceError,
    ),
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, absolute::LockTime,
        transaction::Version,
    };

    #[test]
    fn ledger_maps_carry_the_psbt_v2_fields() {
        let txout = TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        };
        let mut psbt = Psbt::from_unsigned_tx(Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([1; 32]),
                    vout: 3,
                },
                ..TxIn::default()
            }],
            output: vec![txout.clone()],
        })
        .unwrap();
        psbt.inputs[0].witness_utxo = Some(txout);
        let (global, inputs, outputs) = v2_maps(&psbt).unwrap();
        let has = |map: &Map, key: u8, value: Option<&[u8]>| {
            map.iter()
                .any(|(k, v)| k == &[key] && value.is_none_or(|value| v == value))
        };
        assert!(has(&global, 0xfb, Some(&2u32.to_le_bytes())));
        assert!(has(&global, 0x04, Some(&[1])) && has(&global, 0x05, Some(&[1])));
        assert!(has(&inputs[0], 0x0e, Some(&[1; 32])));
        assert!(has(&inputs[0], 0x0f, Some(&3u32.to_le_bytes())));
        assert!(has(&inputs[0], 0x01, None));
        assert!(has(&outputs[0], 0x03, Some(&1_000u64.to_le_bytes())));
        assert!(has(&outputs[0], 0x04, Some(&[0x51])));
    }
}
