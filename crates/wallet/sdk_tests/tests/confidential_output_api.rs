//   Copyright 2023 The Tari Project
//   SPDX-License-Identifier: BSD-3-Clause

mod support;

use ootle_byte_type::ToByteType;
use tari_crypto::commitment::HomomorphicCommitmentFactory;
use tari_engine_types::{
    confidential_output::ConfidentialOutput,
    crypto::{OutputBody, get_commitment_factory},
    resource::Resource,
    substate::{Substate, SubstateDiff, SubstateId},
};
use tari_ootle_common_types::{Epoch, SubstateVersion, VersionedSubstateIdRef};
use tari_ootle_wallet_sdk::{
    apis::confidential_transfer::{ConfidentialTransferApiError, ConfidentialTransferParams, UtxoInputSelection},
    models::{BalanceChangeSource, ConfidentialOutputModel, KeyBranch, KeyId, OutputStatus},
    storage::{ReadableWalletStore, WalletStoreReader},
};
use tari_template_lib::types::{
    ConfidentialOutputAddress,
    EncryptedData,
    Metadata,
    ResourceType,
    SubstateOwnerRule,
    VaultId,
    access_rules::ResourceAccessRules,
    constants::STEALTH_TARI_RESOURCE_ADDRESS,
};

use crate::support::{Test, resource_address_from_seed};

#[test]
fn outputs_locked_and_released() {
    let test = Test::new();

    let commitment_25 = test.add_unspent_output(25u64);
    let commitment_49 = test.add_unspent_output(49u64);
    let _commitment_100 = test.add_unspent_output(100u64);

    let lock_id = test.new_lock().keep_locked();
    let (inputs, total_value) = test
        .sdk()
        .confidential_outputs_api()
        .lock_outputs_by_amount(lock_id, &Test::test_vault_address(), 50u64)
        .unwrap();
    assert_eq!(total_value, 74);
    assert_eq!(inputs.len(), 2);

    let locked = test
        .store()
        .with_read_tx(|tx| tx.confidential_outputs_get_locked_by_lock_id(lock_id))
        .unwrap();

    assert!(locked.iter().any(|l| l.commitment == commitment_25));
    assert!(locked.iter().any(|l| l.commitment == commitment_49));
    assert_eq!(locked.len(), 2);

    test.sdk().locks_api().release_lock(lock_id).unwrap();

    let locked = test
        .store()
        .with_read_tx(|tx| tx.confidential_outputs_get_locked_by_lock_id(lock_id))
        .unwrap();
    assert_eq!(locked.len(), 0);
}

#[test]
fn outputs_locked_and_finalized() {
    let test = Test::new();

    let commitment_25 = test.add_unspent_output(25u64);
    let commitment_49 = test.add_unspent_output(49u64);
    let commitment_100 = test.add_unspent_output(100u64);

    let outputs_api = test.sdk().confidential_outputs_api();
    let locks_api = test.sdk().locks_api();
    let lock_id = test.new_lock().keep_locked();

    let (inputs, total_value) = outputs_api
        .lock_outputs_by_amount(lock_id, &Test::test_vault_address(), 50u64)
        .unwrap();
    assert_eq!(total_value, 74);
    assert_eq!(inputs.len(), 2);

    let locked = test
        .store()
        .with_read_tx(|tx| tx.confidential_outputs_get_locked_by_lock_id(lock_id))
        .unwrap();

    assert!(locked.iter().any(|l| l.commitment == commitment_25));
    assert!(locked.iter().any(|l| l.commitment == commitment_49));
    assert_eq!(locked.len(), 2);

    // Add a change output belonging to this proof
    let commitment_change = get_commitment_factory()
        .commit_value(&Default::default(), 24)
        .to_byte_type();
    outputs_api
        .add_output(ConfidentialOutputModel {
            account_address: Test::test_account_address(),
            vault_id: Test::test_vault_address(),
            commitment: commitment_change,
            value: 24u64.into(),
            sender_public_nonce: None,
            view_only_key_id: KeyId::derived(KeyBranch::ViewOnlyKey, 0),
            owner_key_id: Some(KeyId::derived(KeyBranch::Account, 0)),
            encrypted_data: EncryptedData::try_from(vec![0; EncryptedData::min_size()]).unwrap(),
            public_asset_tag: None,
            memo: None,
            status: OutputStatus::LockedUnconfirmed,
            lock_id: Some(lock_id),
        })
        .unwrap();

    let balance = test.get_unspent_balance();
    assert_eq!(balance, 100);

    let output_id = |commitment| {
        SubstateId::ConfidentialOutput(ConfidentialOutputAddress::new(
            STEALTH_TARI_RESOURCE_ADDRESS,
            commitment,
        ))
    };
    let mut diff = SubstateDiff::new();
    diff.down(output_id(commitment_25), SubstateVersion::ZERO);
    diff.down(output_id(commitment_49), SubstateVersion::ZERO);
    diff.up(
        output_id(commitment_change),
        Substate::new(SubstateVersion::ZERO, ConfidentialOutput {
            output: OutputBody {
                public_nonce: Default::default(),
                encrypted_data: EncryptedData::try_from(vec![0; EncryptedData::min_size()]).unwrap(),
                minimum_value_promise: 0,
                viewable_balance: None,
            },
            is_frozen: false,
        }),
    );
    locks_api.finalize_lock(lock_id, &diff).unwrap();

    {
        let mut tx = test.store().create_read_tx().unwrap();
        let locked = tx.confidential_outputs_get_locked_by_lock_id(lock_id).unwrap();
        assert_eq!(locked.len(), 0);

        let unspent = tx
            .confidential_outputs_get_by_account_and_status(&Test::test_account_address(), OutputStatus::Unspent)
            .unwrap();
        assert!(unspent.iter().any(|l| l.commitment == commitment_change));
        assert!(unspent.iter().any(|l| l.commitment == commitment_100));
        assert_eq!(unspent.len(), 2);
        let balance = tx
            .confidential_outputs_get_unspent_balance(&Test::test_vault_address())
            .unwrap();
        assert_eq!(balance, 124);
    }
}

/// Gives the test account a confidential-resource vault holding 1,000 revealed units, and returns the resource.
fn add_revealed_confidential_vault(test: &Test) -> tari_template_lib::types::ResourceAddress {
    use tari_engine_types::resource::Resource;
    use tari_template_lib::types::{
        Amount,
        Metadata,
        ResourceAddress,
        ResourceType,
        SubstateOwnerRule,
        VaultId,
        access_rules::ResourceAccessRules,
        constants::TOKEN_SYMBOL,
    };

    let sdk = test.sdk();
    let conf_resource: ResourceAddress = "resource_0000000000000000000000000000000000000000000000000000000000000c0f"
        .parse()
        .unwrap();
    let conf_vault: VaultId = "vault_0000000000000000000000000000000000000000000000000000000000000c0f"
        .parse()
        .unwrap();
    sdk.resources_api()
        .upsert_resource(
            &conf_resource,
            &Resource::new(
                ResourceType::Confidential,
                SubstateOwnerRule::None,
                ResourceAccessRules::new(),
                Metadata::from([(TOKEN_SYMBOL, "CONF".to_string())]),
                None,
                None,
                6,
                false,
            ),
        )
        .unwrap();
    sdk.accounts_api()
        .add_vault(
            Test::test_account_address(),
            conf_vault,
            SubstateVersion::ZERO,
            conf_resource,
            ResourceType::Confidential,
            Some("CONF".to_string()),
            6,
        )
        .unwrap();
    sdk.accounts_api()
        .update_vault_balance_and_record_change(
            conf_vault,
            SubstateVersion::ZERO,
            Amount::from(1_000u64),
            Amount::zero(),
            BalanceChangeSource::Scan,
        )
        .unwrap();
    sdk.substate_api()
        .save_root(
            tari_ootle_common_types::VersionedSubstateIdRef::new(
                &SubstateId::Component(Test::test_account_address()),
                SubstateVersion::ZERO,
            ),
            [SubstateId::Vault(conf_vault)],
        )
        .unwrap();
    sdk.substate_api()
        .save_root(
            tari_ootle_common_types::VersionedSubstateIdRef::new(&SubstateId::Vault(conf_vault), SubstateVersion::ZERO),
            [SubstateId::Resource(conf_resource)],
        )
        .unwrap();
    conf_resource
}

#[tokio::test]
async fn confidential_transfer_releases_lock_on_dry_run_and_keeps_timed_unlinked_lock_until_submission() {
    use tari_ootle_common_types::optional::IsNotFoundError;
    use tari_ootle_wallet_sdk::apis::confidential_transfer::{ConfidentialTransferParams, UtxoInputSelection};
    use tari_template_lib::types::Amount;

    let test = Test::new();
    let sdk = test.sdk();
    // A wallet account whose component derives from its key, so the transfer resolves it without the network. The
    // harness's test account holds account key index 0.
    let destination_keys = sdk.key_manager_api().derive_account_address(1).unwrap();
    let destination = sdk
        .accounts_api()
        .create_account(Some("destination"), false, destination_keys)
        .unwrap();
    let destination_address = destination.address().clone();
    let conf_resource = add_revealed_confidential_vault(&test);

    let params = |is_dry_run| ConfidentialTransferParams {
        from_account: Test::test_account_address(),
        input_selection: UtxoInputSelection::RevealedOnly,
        amount: Amount::from(250u64),
        destination_address: destination_address.clone(),
        resource_address: conf_resource,
        max_fee: 100,
        output_to_revealed: true,
        proof_from_resource: None,
        memo: None,
        max_epoch: tari_ootle_common_types::Epoch(10),
        is_dry_run,
    };

    // Dry run releases the lock immediately before returning.
    let dry_run = sdk.confidential_transfer_api().transfer(params(true)).await.unwrap();
    let released = test
        .store()
        .with_read_tx(|tx| tx.locks_get(dry_run.transaction_proof_id))
        .unwrap_err();
    assert!(released.is_not_found_error(), "{released}");

    // Real transfer keeps a timed lock that is not yet linked to a transaction until submission.
    let real = sdk.confidential_transfer_api().transfer(params(false)).await.unwrap();
    let held = test
        .store()
        .with_read_tx(|tx| tx.locks_get(real.transaction_proof_id))
        .unwrap();
    assert!(held.timeout_at.is_some(), "expected a timed lock");
    assert_eq!(held.transaction_id, None, "lock must not be linked before submission");
}

#[tokio::test]
async fn prefer_confidential_respects_locked_revealed_balance() {
    let test = Test::new();
    let sdk = test.sdk();
    let dest = sdk.key_manager_api().derive_account_address(1).unwrap();
    let dest_account = sdk.accounts_api().create_account(Some("dest"), false, dest).unwrap();

    let resource_address = resource_address_from_seed(7);
    let vault_id: VaultId = "vault_0dc41b5cc74b36d696c7b140323a40a2f98b71df5d60e5a6bf4c1a07fffffffe"
        .parse()
        .unwrap();
    sdk.resources_api()
        .upsert_resource(
            &resource_address,
            &Resource::new(
                ResourceType::Confidential,
                SubstateOwnerRule::None,
                ResourceAccessRules::new(),
                Metadata::new(),
                None,
                None,
                6,
                false,
            ),
        )
        .unwrap();
    sdk.accounts_api()
        .add_vault(
            Test::test_account_address(),
            vault_id,
            SubstateVersion::ZERO,
            resource_address,
            ResourceType::Confidential,
            Some("CONF".to_string()),
            6,
        )
        .unwrap();
    sdk.accounts_api()
        .update_vault_balance_and_record_change(
            vault_id,
            SubstateVersion::ZERO,
            100u64.into(),
            0u64.into(),
            BalanceChangeSource::Scan,
        )
        .unwrap();
    sdk.substate_api()
        .save_root(
            VersionedSubstateIdRef::new(&Test::test_account_address().into(), SubstateVersion::ZERO),
            [],
        )
        .unwrap();
    sdk.substate_api()
        .save_root(VersionedSubstateIdRef::new(&vault_id.into(), SubstateVersion::ZERO), [])
        .unwrap();

    let other_lock = test.new_lock();
    sdk.locks_api()
        .lock_funds_in_vault(other_lock.id(), &vault_id, 80u64)
        .unwrap();

    let err = sdk
        .confidential_transfer_api()
        .transfer(ConfidentialTransferParams {
            from_account: Test::test_account_address(),
            input_selection: UtxoInputSelection::PreferConfidential,
            amount: 50u64.into(),
            destination_address: dest_account.address,
            resource_address,
            max_fee: 10,
            output_to_revealed: true,
            proof_from_resource: None,
            memo: None,
            max_epoch: Epoch(10),
            is_dry_run: true,
        })
        .await
        .err()
        .expect("locked revealed funds should not be spent");
    assert!(
        matches!(err, ConfidentialTransferApiError::InsufficientFunds),
        "expected InsufficientFunds, got: {err}"
    );
}

#[test]
fn verify_and_update_records_malformed_nonce_zero_value_and_underpromised_outputs_as_invalid() {
    use tari_crypto::{keys::PublicKey as _, ristretto::RistrettoPublicKey};
    use tari_template_lib::types::crypto::RistrettoPublicKeyBytes;

    use crate::support::{random_key, random_keypair};

    let test = Test::new();
    let sdk = test.sdk();
    let account = sdk
        .accounts_api()
        .get_account_by_address(&Test::test_account_address())
        .unwrap();
    let view_pk = sdk
        .key_manager_api()
        .get_public_key(account.view_only_key_id())
        .unwrap()
        .public_key;

    // 1. Valid commitment, non-canonical public_nonce bytes ([0xff; 32]).
    let mask_bad_nonce = random_key();
    let c_bad_nonce = get_commitment_factory()
        .commit_value(&mask_bad_nonce, 42)
        .to_byte_type();
    let out_bad_nonce = OutputBody {
        public_nonce: RistrettoPublicKeyBytes::from([0xff; 32]),
        encrypted_data: EncryptedData::try_from(vec![0; EncryptedData::min_size()]).unwrap(),
        minimum_value_promise: 1,
        viewable_balance: None,
    };

    // 2. Valid commitment and encrypted data for zero value.
    let mask_zero = random_key();
    let (nonce_zero, pub_nonce_zero) = random_keypair();
    let c_zero = get_commitment_factory().commit_value(&mask_zero, 0).to_byte_type();
    let enc_zero = sdk
        .confidential_crypto_api()
        .encrypt_value_and_mask(0, &mask_zero, &view_pk, &nonce_zero, None)
        .unwrap();
    let out_zero = OutputBody {
        public_nonce: pub_nonce_zero.to_byte_type(),
        encrypted_data: enc_zero,
        minimum_value_promise: 0,
        viewable_balance: None,
    };

    // 3. Valid commitment and encrypted data for 50, but minimum_value_promise claims 100.
    let mask_under = random_key();
    let (nonce_under, pub_nonce_under) = random_keypair();
    let c_under = get_commitment_factory().commit_value(&mask_under, 50).to_byte_type();
    let enc_under = sdk
        .confidential_crypto_api()
        .encrypt_value_and_mask(50, &mask_under, &view_pk, &nonce_under, None)
        .unwrap();
    let out_under = OutputBody {
        public_nonce: pub_nonce_under.to_byte_type(),
        encrypted_data: enc_under,
        minimum_value_promise: 100,
        viewable_balance: None,
    };

    // 4. Control: well-formed output of 75 with minimum_value_promise = 1.
    let mask_ok = random_key();
    let (nonce_ok, pub_nonce_ok) = random_keypair();
    let c_ok = get_commitment_factory().commit_value(&mask_ok, 75).to_byte_type();
    let enc_ok = sdk
        .confidential_crypto_api()
        .encrypt_value_and_mask(75, &mask_ok, &view_pk, &nonce_ok, None)
        .unwrap();
    let out_ok = OutputBody {
        public_nonce: RistrettoPublicKey::from_secret_key(&nonce_ok).to_byte_type(),
        encrypted_data: enc_ok,
        minimum_value_promise: 1,
        viewable_balance: None,
    };
    assert_eq!(out_ok.public_nonce, pub_nonce_ok.to_byte_type());

    let batch = [
        (&c_bad_nonce, &out_bad_nonce),
        (&c_zero, &out_zero),
        (&c_under, &out_under),
        (&c_ok, &out_ok),
    ];
    sdk.confidential_outputs_api()
        .verify_and_update_confidential_outputs(account.account(), Test::test_vault_address(), batch)
        .unwrap();

    let stored = sdk
        .confidential_outputs_api()
        .outputs_get_many(
            &STEALTH_TARI_RESOURCE_ADDRESS,
            Some(&Test::test_account_address()),
            None,
        )
        .unwrap();

    for bad_commitment in [c_bad_nonce, c_zero, c_under] {
        let record = stored.iter().find(|o| o.commitment == bad_commitment).expect(
            "malformed or invalid output must be recorded as Invalid so vault refresh does not re-fetch forever",
        );
        assert_eq!(record.status, OutputStatus::Invalid);
        assert_eq!(record.value, 0u64);
    }

    let valid_record = stored.iter().find(|o| o.commitment == c_ok).unwrap();
    assert_eq!(valid_record.status, OutputStatus::Unspent);
    assert_eq!(valid_record.value, 75u64);
    assert_eq!(test.get_unspent_balance(), 75u64);
}

#[test]
fn resolve_output_masks_rejects_stored_value_mismatch() {
    use tari_ootle_wallet_sdk::apis::confidential_outputs::ConfidentialOutputsApiError;

    use crate::support::{random_key, random_keypair};

    let test = Test::new();
    let sdk = test.sdk();
    let view_key_id = KeyId::derived(KeyBranch::ViewOnlyKey, 0);
    let view_pk = sdk.key_manager_api().get_public_key(view_key_id).unwrap().public_key;

    let mask = random_key();
    let (nonce_sk, nonce_pk) = random_keypair();
    let commitment = get_commitment_factory().commit_value(&mask, 50).to_byte_type();
    let encrypted_data = sdk
        .confidential_crypto_api()
        .encrypt_value_and_mask(50, &mask, &view_pk, &nonce_sk, None)
        .unwrap();

    let mismatched_model = ConfidentialOutputModel {
        account_address: Test::test_account_address(),
        vault_id: Test::test_vault_address(),
        commitment,
        value: 100u64.into(),
        sender_public_nonce: Some(nonce_pk.to_byte_type()),
        view_only_key_id: view_key_id,
        owner_key_id: Some(KeyId::derived(KeyBranch::Account, 0)),
        encrypted_data,
        public_asset_tag: None,
        memo: None,
        status: OutputStatus::LockedForSpend,
        lock_id: None,
    };

    let err = sdk
        .confidential_outputs_api()
        .resolve_output_masks(vec![mismatched_model.clone()])
        .expect_err("stored output value disagreeing with decrypted payload must be rejected");
    assert!(
        matches!(err, ConfidentialOutputsApiError::InvariantError { .. }),
        "expected InvariantError, got: {err}"
    );

    let mut matching_model = mismatched_model;
    matching_model.value = 50u64.into();
    let resolved = sdk
        .confidential_outputs_api()
        .resolve_output_masks(vec![matching_model])
        .unwrap();
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].value, 50);
    assert_eq!(resolved[0].mask, mask);
}

#[test]
fn confidential_output_locking_enforces_per_transaction_input_budget() {
    use tari_ootle_transaction::MAX_TRANSACTION_INPUTS;
    use tari_ootle_wallet_sdk::apis::stealth_outputs::NON_UTXO_INPUT_RESERVE;
    use tari_template_lib::types::Amount;

    use crate::support::random_key;

    let test = Test::new();
    let sdk = test.sdk();
    let max_confidential_inputs = MAX_TRANSACTION_INPUTS - NON_UTXO_INPUT_RESERVE;

    for _ in 0..(max_confidential_inputs + 3) {
        let mask = random_key();
        let commitment = get_commitment_factory().commit_value(&mask, 1).to_byte_type();
        sdk.confidential_outputs_api()
            .add_output(ConfidentialOutputModel {
                account_address: Test::test_account_address(),
                vault_id: Test::test_vault_address(),
                commitment,
                value: 1u64.into(),
                sender_public_nonce: None,
                view_only_key_id: KeyId::derived(KeyBranch::ViewOnlyKey, 0),
                owner_key_id: Some(KeyId::derived(KeyBranch::Account, 0)),
                encrypted_data: EncryptedData::try_from(vec![0; EncryptedData::min_size()]).unwrap(),
                public_asset_tag: None,
                memo: None,
                status: OutputStatus::Unspent,
                lock_id: None,
            })
            .unwrap();
    }

    // Partial selection stops at the per-transaction input ceiling so PreferConfidential can top up from revealed
    // funds.
    let partial_lock = test.new_lock().keep_locked();
    let (partial_outputs, partial_total) = sdk
        .confidential_outputs_api()
        .lock_outputs_until_partial_amount(partial_lock, &Test::test_vault_address(), 1_000u64.into())
        .unwrap();
    assert_eq!(partial_outputs.len(), max_confidential_inputs);
    assert_eq!(partial_total, Amount::from_usize(max_confidential_inputs));
    sdk.locks_api().release_lock(partial_lock).unwrap();

    // Zero-amount requests return empty without locking anything.
    let (zero_outputs, zero_total) = sdk
        .confidential_outputs_api()
        .lock_outputs_by_amount(partial_lock, &Test::test_vault_address(), 0u64)
        .unwrap();
    assert!(zero_outputs.is_empty());
    assert_eq!(zero_total, Amount::zero());

    // Exact-or-more confidential-only locking fails with InputLimitReached and rolls back when reaching the target
    // would exceed the per-transaction ceiling.
    let full_lock = test.new_lock().keep_locked();
    let err = sdk
        .confidential_outputs_api()
        .lock_outputs_by_amount(
            full_lock,
            &Test::test_vault_address(),
            Amount::from_usize(max_confidential_inputs + 2),
        )
        .expect_err("locking more confidential inputs than one transaction can declare must fail");
    assert!(
        matches!(
            err,
            tari_ootle_wallet_sdk::apis::confidential_outputs::ConfidentialOutputsApiError::InputLimitReached {
                max,
                ..
            } if max == max_confidential_inputs
        ),
        "expected InputLimitReached, got: {err}"
    );

    let still_locked = test
        .store()
        .with_read_tx(|tx| tx.confidential_outputs_get_locked_by_lock_id(full_lock))
        .unwrap();
    assert!(
        still_locked.is_empty(),
        "failed lock_outputs_by_amount must roll back locked outputs"
    );
}

#[test]
fn initialize_cipher_seed_validates_mnemonic_first_and_persists_seed_with_recovery_flag_atomically() {
    use std::{
        str::FromStr,
        sync::{Arc, Mutex},
    };

    use tari_crypto::tari_utilities::SafePassword;
    use tari_ootle_address::Network;
    use tari_ootle_wallet_sdk::{
        IndexerTrust,
        SeedWords,
        WalletSdk,
        WalletSdkConfig,
        apis::config::ConfigKey,
        cipher_seed::CipherSeedRestore,
        models::EpochBirthday,
        storage::{ReadableWalletStore, WalletStorageError, WriteableWalletStore},
    };
    use tari_ootle_wallet_storage_sqlite::SqliteWalletStore;

    use crate::support::{PanicNetworkInterface, TestSdkSpec};

    #[derive(Clone)]
    struct FailSecondWriteStore {
        inner: SqliteWalletStore,
        remaining_writes: Arc<Mutex<usize>>,
    }

    impl ReadableWalletStore for FailSecondWriteStore {
        type ReadTransaction<'a> = <SqliteWalletStore as ReadableWalletStore>::ReadTransaction<'a>;

        fn create_read_tx(&self) -> Result<Self::ReadTransaction<'_>, WalletStorageError> {
            self.inner.create_read_tx()
        }
    }

    impl WriteableWalletStore for FailSecondWriteStore {
        type WriteTransaction<'a> = <SqliteWalletStore as WriteableWalletStore>::WriteTransaction<'a>;

        fn create_write_tx(&self) -> Result<Self::WriteTransaction<'_>, WalletStorageError> {
            let mut rem = self.remaining_writes.lock().unwrap();
            let Some(next) = rem.checked_sub(1) else {
                return Err(WalletStorageError::general(
                    "create_write_tx",
                    "simulated write failure",
                ));
            };
            *rem = next;
            drop(rem);
            self.inner.create_write_tx()
        }
    }

    struct LimitedSdkSpec;
    impl tari_ootle_wallet_sdk::WalletSdkSpec for LimitedSdkSpec {
        type KeyStore = tari_ootle_wallet_sdk::local_key_store::LocalKeyStore;
        type NetworkInterface = PanicNetworkInterface;
        type Store = FailSecondWriteStore;
    }

    // 1. Invalid mnemonic is rejected with CipherError before touching PasswordManager / KeyringPasswordEntryKey.
    let temp = tempfile::tempdir().unwrap();
    let sqlite = SqliteWalletStore::try_open(temp.path().join("wallet.sqlite")).unwrap();
    sqlite.run_migrations().unwrap();
    let mut sdk_no_keyring = WalletSdk::<TestSdkSpec>::initialize_with_local_key_store(
        sqlite.clone(),
        PanicNetworkInterface,
        WalletSdkConfig {
            network: Network::LocalNet,
            override_keyring_password: None,
            indexer_trust: IndexerTrust::Trust,
        },
        EpochBirthday::far_future(),
    )
    .unwrap();
    let invalid_words: SeedWords = "not a valid recovery phrase".parse().unwrap();
    let err = sdk_no_keyring
        .initialize_cipher_seed(CipherSeedRestore::FromSeedWords(&invalid_words))
        .expect_err("invalid seed words must fail");
    assert!(
        err.to_string().contains("Cipher error"),
        "expected Cipher error before password/keyring mutation, got: {err}"
    );
    assert!(
        !sdk_no_keyring
            .config_api()
            .exists(ConfigKey::KeyringPasswordEntryKey)
            .unwrap(),
        "invalid mnemonic must not persist a keyring entry key"
    );

    // 2. CipherSeed and RecoveryNeeded are persisted in a single write transaction so a crash cannot brick startup.
    let store = FailSecondWriteStore {
        inner: sqlite.clone(),
        // 1 write tx for check_or_set_store_network already happened above; allow exactly 1 write tx for seed init.
        remaining_writes: Arc::new(Mutex::new(1)),
    };
    let mut sdk_atomic = WalletSdk::<LimitedSdkSpec>::initialize_with_local_key_store(
        store,
        PanicNetworkInterface,
        WalletSdkConfig {
            network: Network::LocalNet,
            override_keyring_password: Some(SafePassword::from_str("test-password").unwrap()),
            indexer_trust: IndexerTrust::Trust,
        },
        EpochBirthday::far_future(),
    )
    .unwrap();
    assert!(
        !sdk_atomic
            .initialize_cipher_seed(CipherSeedRestore::CreateNewIfRequired)
            .unwrap(),
        "CipherSeed and RecoveryNeeded must commit together in a single write transaction"
    );
}
