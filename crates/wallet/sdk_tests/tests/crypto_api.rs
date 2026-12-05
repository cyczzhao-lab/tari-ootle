//   Copyright 2025 The Tari Project
//   SPDX-License-Identifier: BSD-3-Clause

mod support;

use tari_crypto::{
    commitment::HomomorphicCommitmentFactory,
    keys::PublicKey,
    ristretto::RistrettoPublicKey,
    tari_utilities::ByteArray,
};
use tari_engine_types::crypto::get_commitment_factory;
use tari_ootle_wallet_crypto::{StealthCryptoApi, memo::Memo};

use crate::support::{random_key, random_keypair, resource_address_from_seed};

mod utxo_tag {
    use tari_ootle_address::Network;

    use super::*;

    #[test]
    fn it_generates_the_same_tag_on_the_sender_and_recipient() {
        let api = StealthCryptoApi;
        let (k1, p1) = random_keypair();
        let (k2, p2) = random_keypair();
        let resx = resource_address_from_seed(123);
        let sender_tag_for_recipient = api.derive_stealth_output_tag(Network::Esmeralda, &k1, &p2, &resx);
        let receipient_tag_from_sender = api.derive_stealth_output_tag(Network::Esmeralda, &k2, &p1, &resx);

        assert_eq!(sender_tag_for_recipient, receipient_tag_from_sender);
    }
}

mod stealth_address {
    use tari_ootle_address::Network;

    use super::*;

    #[test]
    fn it_generates_the_correct_private_stealth_address() {
        let api = StealthCryptoApi;
        let (account_secret, account_public) = random_keypair();
        let (view_secret, view_public) = random_keypair();
        let (nonce_secret, nonce_public) = random_keypair();

        let stealth_address =
            api.derive_stealth_owner_public_key(Network::Esmeralda, &account_public, &view_public, &nonce_secret);
        let stealth_secret =
            api.derive_stealth_owner_secret(Network::Esmeralda, &account_secret, &view_secret, &nonce_public);
        assert_eq!(stealth_address, RistrettoPublicKey::from_secret_key(&stealth_secret));

        let view_only = api.derive_stealth_owner_public_key_from_view_key(
            Network::Esmeralda,
            &account_public,
            &view_secret,
            &nonce_public,
        );
        assert_eq!(view_only, stealth_address);
    }

    #[test]
    fn it_does_not_produce_the_same_secret_when_switching_params() {
        let api = StealthCryptoApi;
        let (_, p1) = random_keypair();
        let (_, p2) = random_keypair();
        let (nonce_secret, _) = random_keypair();

        let stealth_address1 = api.derive_stealth_owner_public_key(Network::Esmeralda, &p1, &p2, &nonce_secret);
        let stealth_address2 = api.derive_stealth_owner_public_key(Network::Esmeralda, &p2, &p1, &nonce_secret);
        assert_ne!(stealth_address1, stealth_address2);
    }
}

mod encrypted_data {
    use ootle_byte_type::ToByteType;

    use super::*;

    #[test]
    fn it_derives_the_same_encrypted_data_key_for_sender_and_recipient() {
        let api = StealthCryptoApi;
        let (k1, p1) = random_keypair();
        let (k2, p2) = random_keypair();

        let sender_key = api.derive_encrypted_data_key(&p2, &k1);
        let recipient_key = api.derive_encrypted_data_key(&p1, &k2);
        assert_eq!(sender_key, recipient_key);
    }

    #[test]
    fn it_encrypts_then_decrypts() {
        let api = StealthCryptoApi;
        let amount = 123456u64;
        let mask = random_key();
        let (k1, p1) = random_keypair();
        let (k2, p2) = random_keypair();
        let memo = Memo::new_message("Hello, world!").unwrap();
        let data = api
            .encrypt_value_and_mask(amount, &mask, &p2, &k1, Some(&memo))
            .unwrap();
        let commitment = get_commitment_factory().commit_value(&mask, amount).to_byte_type();

        let decrypted = api.decrypt_utxo_data(&data, &commitment, &k2, &p1, false).unwrap();

        assert_eq!(decrypted.value(), amount);
        assert_eq!(decrypted.mask().as_bytes(), mask.as_bytes());
        assert_eq!(decrypted.memo(), Some(&memo));
    }
}

mod confidential_proofs {
    use tari_engine_types::confidential::MIN_CONFIDENTIAL_OUTPUT_VALUE_PROMISE;
    use tari_ootle_wallet_crypto::{MaskAndValue, OutputWitness};
    use tari_template_lib::types::{Amount, EncryptedData};

    use super::*;
    use crate::support::Test;

    fn witness_with(
        amount: u64,
        mask: tari_crypto::ristretto::RistrettoSecretKey,
        minimum_value_promise: u64,
    ) -> OutputWitness {
        let (_, public_nonce) = random_keypair();
        OutputWitness {
            amount,
            mask,
            sender_public_nonce: public_nonce,
            encrypted_data: EncryptedData::try_from(vec![0; EncryptedData::min_size()]).unwrap(),
            minimum_value_promise,
            resource_view_key: None,
        }
    }

    #[test]
    fn confidential_crypto_rejects_empty_zero_value_and_invalid_promise_proofs() {
        let test = Test::new();
        let crypto = test.sdk().confidential_crypto_api();

        // 1. Zero-amount output proof with zero revealed amount must not silently return an empty proof.
        crypto
            .generate_output_proof(
                &witness_with(0, random_key(), MIN_CONFIDENTIAL_OUTPUT_VALUE_PROMISE),
                Amount::zero(),
            )
            .expect_err("completely zero-value output proof must be rejected");

        // 2. Output proof promising 0 minimum value or promising more than amount must be rejected.
        crypto
            .generate_output_proof(&witness_with(100, random_key(), 0), Amount::zero())
            .expect_err("confidential output with zero minimum_value_promise must be rejected");
        crypto
            .generate_output_proof(&witness_with(50, random_key(), 100), Amount::zero())
            .expect_err("confidential output with minimum_value_promise > amount must be rejected");

        // 3. Completely empty zero-value withdraw proof must be rejected.
        crypto
            .generate_withdraw_proof(&[], Amount::zero(), None, Amount::zero(), None, Amount::zero())
            .expect_err("completely empty zero-value withdraw proof must be rejected");

        // 4. Non-revealed-only withdraw with zero secret excess (reused input mask) must be rejected.
        let reused_mask = random_key();
        let out_same_mask = witness_with(100, reused_mask.clone(), MIN_CONFIDENTIAL_OUTPUT_VALUE_PROMISE);
        crypto
            .generate_withdraw_proof(
                &[MaskAndValue::new(100, reused_mask)],
                Amount::zero(),
                Some(&out_same_mask),
                Amount::zero(),
                None,
                Amount::zero(),
            )
            .expect_err("confidential withdraw with zero secret excess cannot verify on-chain and must be rejected");

        // 5. Duplicate input commitments or identical output/change commitments must be rejected.
        let dup_input_mask = random_key();
        let valid_out = witness_with(200, random_key(), MIN_CONFIDENTIAL_OUTPUT_VALUE_PROMISE);
        crypto
            .generate_withdraw_proof(
                &[
                    MaskAndValue::new(100, dup_input_mask.clone()),
                    MaskAndValue::new(100, dup_input_mask),
                ],
                Amount::zero(),
                Some(&valid_out),
                Amount::zero(),
                None,
                Amount::zero(),
            )
            .expect_err("duplicate confidential input commitments must be rejected");

        let dup_out_mask = random_key();
        let out_a = witness_with(50, dup_out_mask.clone(), MIN_CONFIDENTIAL_OUTPUT_VALUE_PROMISE);
        let change_dup = witness_with(50, dup_out_mask, MIN_CONFIDENTIAL_OUTPUT_VALUE_PROMISE);
        crypto
            .generate_withdraw_proof(
                &[MaskAndValue::new(100, random_key())],
                Amount::zero(),
                Some(&out_a),
                Amount::zero(),
                Some(&change_dup),
                Amount::zero(),
            )
            .expect_err("identical confidential output and change commitments must be rejected");

        // 6. Valid confidential and revealed-only proofs still succeed and pass engine statement validation.
        let valid_stmt = crypto
            .generate_output_proof(
                &witness_with(100, random_key(), MIN_CONFIDENTIAL_OUTPUT_VALUE_PROMISE),
                Amount::from(25u64),
            )
            .unwrap();
        tari_engine_types::confidential::validate_confidential_statement(&valid_stmt, None).unwrap();

        let revealed_only_stmt = crypto
            .generate_output_proof(
                &witness_with(0, random_key(), MIN_CONFIDENTIAL_OUTPUT_VALUE_PROMISE),
                Amount::from(25u64),
            )
            .unwrap();
        tari_engine_types::confidential::validate_confidential_statement(&revealed_only_stmt, None).unwrap();

        let revealed_only_withdraw = crypto
            .generate_withdraw_proof(
                &[],
                Amount::from(50u64),
                None,
                Amount::from(50u64),
                None,
                Amount::zero(),
            )
            .unwrap();
        assert!(revealed_only_withdraw.is_revealed_only());
    }
}
