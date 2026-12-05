//   Copyright 2023 The Tari Project
//   SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeSet;

use ootle_byte_type::ToByteType;
use tari_common_types::types::PrivateKey;
use tari_crypto::ristretto::RistrettoPublicKey;
use tari_engine_types::{confidential::MIN_CONFIDENTIAL_OUTPUT_VALUE_PROMISE, crypto::commit_u64_amount};
use tari_ootle_wallet_crypto::{
    DecryptedData,
    MaskAndValue,
    OutputWitness,
    StealthProofError,
    WalletCryptoError,
    confidential,
    encrypted_data::{decrypt_data, encrypt_data, unblind_output},
    kdfs,
    memo::Memo,
};
use tari_template_lib::types::{
    Amount,
    EncryptedData,
    confidential::{ConfidentialOutputStatement, ConfidentialWithdrawProof},
    crypto::PedersenCommitmentBytes,
};

fn validate_output_witness(name: &'static str, witness: &OutputWitness) -> Result<(), WalletCryptoError> {
    if witness.amount == 0 {
        return Err(WalletCryptoError::InvalidArgument {
            name,
            details: "Confidential output witness amount must be greater than zero".to_string(),
        });
    }
    if witness.minimum_value_promise < MIN_CONFIDENTIAL_OUTPUT_VALUE_PROMISE {
        return Err(WalletCryptoError::InvalidArgument {
            name: "minimum_value_promise",
            details: format!(
                "Confidential output must promise a minimum value of at least {MIN_CONFIDENTIAL_OUTPUT_VALUE_PROMISE}"
            ),
        });
    }
    if witness.amount < witness.minimum_value_promise {
        return Err(WalletCryptoError::InvalidArgument {
            name: "minimum_value_promise",
            details: format!(
                "Confidential output minimum_value_promise ({}) exceeds witness amount ({})",
                witness.minimum_value_promise, witness.amount
            ),
        });
    }
    Ok(())
}

pub struct ConfidentialCryptoApi;

impl ConfidentialCryptoApi {
    pub(crate) fn new() -> Self {
        Self
    }

    pub fn derive_encrypted_data_key_for_receiver(
        &self,
        public_nonce: &RistrettoPublicKey,
        private_key: &PrivateKey,
    ) -> PrivateKey {
        kdfs::encrypted_data_dh_kdf_aead(private_key, public_nonce)
    }

    pub fn generate_withdraw_proof<A: Into<Amount>>(
        &self,
        inputs: &[MaskAndValue],
        input_revealed_amount: A,
        output_statement: Option<&OutputWitness>,
        output_revealed_amount: A,
        change_statement: Option<&OutputWitness>,
        change_revealed_amount: A,
    ) -> Result<ConfidentialWithdrawProof, ConfidentialCryptoApiError> {
        let input_revealed_amount = input_revealed_amount.into();
        let output_revealed_amount = output_revealed_amount.into();
        let change_revealed_amount = change_revealed_amount.into();

        if let Some(stmt) = output_statement {
            validate_output_witness("output_statement", stmt)?;
        }
        if let Some(stmt) = change_statement {
            validate_output_witness("change_statement", stmt)?;
        }
        if let (Some(out), Some(ch)) = (output_statement, change_statement) &&
            out.to_commitment() == ch.to_commitment()
        {
            return Err(WalletCryptoError::InvalidArgument {
                name: "change_statement",
                details: "Confidential output and change commitments cannot be identical".to_string(),
            }
            .into());
        }

        let has_confidential_items = !inputs.is_empty() || output_statement.is_some() || change_statement.is_some();
        if has_confidential_items {
            let mut seen_inputs = BTreeSet::new();
            let mut agg_input_mask = PrivateKey::default();
            for input in inputs {
                let commitment = commit_u64_amount(&input.mask, input.value).to_byte_type();
                if !seen_inputs.insert(commitment) {
                    return Err(WalletCryptoError::InvalidArgument {
                        name: "inputs",
                        details: "Duplicate commitment in confidential withdraw inputs".to_string(),
                    }
                    .into());
                }
                agg_input_mask = agg_input_mask + &input.mask;
            }
            let secret_excess = agg_input_mask -
                output_statement.map_or(&PrivateKey::default(), |o| &o.mask) -
                change_statement.map_or(&PrivateKey::default(), |ch| &ch.mask);
            if secret_excess == PrivateKey::default() {
                return Err(WalletCryptoError::InvalidArgument {
                    name: "masks",
                    details: "Non-revealed-only withdraw has zero blinding excess and cannot produce a valid balance \
                              proof"
                        .to_string(),
                }
                .into());
            }
        } else if input_revealed_amount.is_zero() &&
            output_revealed_amount.is_zero() &&
            change_revealed_amount.is_zero()
        {
            return Err(WalletCryptoError::InvalidArgument {
                name: "amounts",
                details: "Withdraw proof must spend or reveal a non-zero amount".to_string(),
            }
            .into());
        } else {
            // Revealed-only withdraw with positive amounts; balance check runs in create_withdraw_proof.
        }

        let proof = confidential::create_withdraw_proof(
            inputs,
            input_revealed_amount,
            output_statement,
            output_revealed_amount,
            change_statement,
            change_revealed_amount,
        )?;
        Ok(proof)
    }

    pub fn encrypt_value_and_mask(
        &self,
        amount: u64,
        mask: &PrivateKey,
        public_nonce: &RistrettoPublicKey,
        secret: &PrivateKey,
        memo: Option<&Memo>,
    ) -> Result<EncryptedData, ConfidentialCryptoApiError> {
        let key = kdfs::encrypted_data_dh_kdf_aead(secret, public_nonce);
        let data = encrypt_data(amount, mask, &key, memo)?;
        Ok(data)
    }

    pub fn decrypt_output_data(
        &self,
        encryption_key: &PrivateKey,
        commitment: &PedersenCommitmentBytes,
        encrypted_data: &EncryptedData,
        skip_memo: bool,
    ) -> Result<DecryptedData, ConfidentialCryptoApiError> {
        let decrypted = decrypt_data(encryption_key, commitment, encrypted_data, skip_memo)?;
        Ok(decrypted)
    }

    pub fn generate_output_proof<A: Into<Amount>>(
        &self,
        statement: &OutputWitness,
        revealed_amount: A,
    ) -> Result<ConfidentialOutputStatement, ConfidentialCryptoApiError> {
        let revealed_amount = revealed_amount.into();
        let confidential_statement = if statement.amount > 0 {
            validate_output_witness("statement", statement)?;
            Some(statement)
        } else if revealed_amount.is_positive() {
            None
        } else {
            return Err(WalletCryptoError::InvalidArgument {
                name: "amount",
                details: "Output proof must have a positive confidential or revealed amount".to_string(),
            }
            .into());
        };

        let proof =
            confidential::create_output_statement(confidential_statement, revealed_amount, None, Amount::zero())?;
        Ok(proof)
    }

    pub fn unblind_output(
        &self,
        output_commitment: &PedersenCommitmentBytes,
        output_encrypted_value: &EncryptedData,
        claim_secret: &PrivateKey,
        reciprocal_public_key: &RistrettoPublicKey,
        skip_memo: bool,
    ) -> Result<DecryptedData, ConfidentialCryptoApiError> {
        let encryption_key = kdfs::encrypted_data_dh_kdf_aead(claim_secret, reciprocal_public_key);
        let decrypted = unblind_output(output_commitment, output_encrypted_value, &encryption_key, skip_memo)?;
        Ok(decrypted)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfidentialCryptoApiError {
    #[error(transparent)]
    WalletCryptoError(#[from] WalletCryptoError),
    #[error("Confidential proof error: {0}")]
    ConfidentialProofError(#[from] StealthProofError),
}
