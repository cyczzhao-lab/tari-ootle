//   Copyright 2026 The Tari Project
//   SPDX-License-Identifier: BSD-3-Clause

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use indexmap::IndexSet;
use tari_ootle_common_types::{
    InputDeclaration,
    declare_input,
    engine_types::{
        indexed_value::IndexedValueError,
        substate::{SubstateId, SubstateValue},
    },
    substate_type::SubstateType,
};
use tari_ootle_transaction::UnsignedTransaction;
use tari_template_lib_types::{ComponentAddress, constants::TARI_TOKEN};
use tracing::debug;

use crate::{
    macros::_macro_exports::ResourceAddress,
    provider::{VerifyError, WantInput, verifier::IndexerVerifier},
};

const LOG_TARGET: &str = "ootle_rs::wallet::provider::input_resolver";

#[derive(Debug, thiserror::Error)]
pub enum TransactionInputResolverError {
    #[error("Failed to resolve transaction input: {0}")]
    IndexerClientError(#[from] tari_indexer_client::error::IndexerRestClientError),
    #[error(transparent)]
    Unverified(#[from] VerifyError),
    #[error("Indexed value error: {0}")]
    IndexedValueError(#[from] IndexedValueError),
    #[error("Required substate {substate_id} not found: {details}")]
    RequiredSubstateNotFound { substate_id: SubstateId, details: String },
    #[error("Unexpected substate type. Expected: {expected}, Found: {found}")]
    UnexpectedSubstateType {
        expected: SubstateType,
        found: SubstateType,
    },
}

pub struct TransactionInputResolver {
    verifier: Arc<IndexerVerifier>,
    cache: HashMap<SubstateId, Option<SubstateValue>>,
}

impl TransactionInputResolver {
    pub(crate) fn new(verifier: Arc<IndexerVerifier>) -> Self {
        Self {
            verifier,
            cache: HashMap::new(),
        }
    }

    pub async fn resolve_inputs(
        &mut self,
        tx_mut: &mut UnsignedTransaction,
        want_list: &HashSet<WantInput>,
    ) -> Result<(), TransactionInputResolverError> {
        let mut wants = want_list.iter().map(|i| (i, false)).collect::<HashMap<_, _>>();

        let mut staged_inputs = IndexSet::new();
        let mut substates_to_cache = IndexSet::new();
        let mut num_unsatisfied = want_list.len();
        loop {
            for (want, is_satisfied) in &mut wants {
                if *is_satisfied {
                    continue;
                }

                if self.resolve_want_input(want, &mut staged_inputs, &mut substates_to_cache)? {
                    *is_satisfied = true;
                    num_unsatisfied -= 1;
                }
            }

            // Cheaper than `wants.iter().all(|(_, s)| **s)`
            if num_unsatisfied == 0 {
                break;
            }

            // Populate the cache and then do another pass
            self.cache_substates(&mut substates_to_cache).await?;
        }

        for input in staged_inputs {
            tx_mut.add_input(input);
        }

        Ok(())
    }

    fn resolve_want_input(
        &mut self,
        want: &WantInput,
        staged_inputs: &mut IndexSet<InputDeclaration>,
        substates_to_cache: &mut IndexSet<SubstateId>,
    ) -> Result<bool, TransactionInputResolverError> {
        match want {
            WantInput::VaultForResource {
                component_address,
                resource_address,
                required,
            } => self.resolve_vault_for_resource(
                staged_inputs,
                substates_to_cache,
                component_address,
                resource_address,
                *required,
            ),
            WantInput::SpecificSubstate { substate_id, required } => {
                self.resolve_specific_substate(staged_inputs, substates_to_cache, substate_id, *required)
            },
            WantInput::AllComponentVaults { component_address } => {
                self.resolve_all_component_vaults(staged_inputs, substates_to_cache, component_address)
            },
        }
    }

    fn resolve_specific_substate(
        &mut self,
        staged_inputs: &mut IndexSet<InputDeclaration>,
        substates_to_cache: &mut IndexSet<SubstateId>,
        substate_id: &SubstateId,
        required: bool,
    ) -> Result<bool, TransactionInputResolverError> {
        // The specific substate is required, so we add it without checking that it actually exists.
        // We _could_ first check that it exists and if not error out here, but validators will reject the transaction
        // in this case anyway, so this saves queries to the indexer (and VNs) in that case. This may be an
        // incorrect trade-off.
        if required {
            declare_input(staged_inputs, InputDeclaration::write(substate_id.clone()));
            return Ok(true);
        }

        match self.cache.get(substate_id) {
            Some(Some(_)) => {
                declare_input(staged_inputs, InputDeclaration::write(substate_id.clone()));
                Ok(true)
            },
            Some(None) => Ok(true),
            None => {
                debug!(
                    target: LOG_TARGET,
                    "Will try to cache substate {} to satisfy SubstateIfExists",
                    substate_id
                );
                substates_to_cache.insert(substate_id.clone());
                Ok(false)
            },
        }
    }

    fn resolve_vault_for_resource(
        &mut self,
        staged_inputs: &mut IndexSet<InputDeclaration>,
        substates_to_cache: &mut IndexSet<SubstateId>,
        component_address: &ComponentAddress,
        resource_address: &ResourceAddress,
        required: bool,
    ) -> Result<bool, TransactionInputResolverError> {
        let mut is_satisfied = false;
        let component_substate_id = SubstateId::Component(*component_address);
        match self.cache.get(&component_substate_id) {
            Some(Some(SubstateValue::Component(data))) => {
                let component_state = data.body.to_indexed_well_known_types()?;
                debug!(
                    target: LOG_TARGET,
                    "Checking {} vault(s) for resource {} in component {}",
                    component_state.vault_ids().len(),
                    resource_address,
                    component_address
                );
                let mut have_all_vaults = true;
                let mut matching_vaults = Vec::new();
                for vault_id in component_state
                    .vault_ids()
                    .iter()
                    .map(|vault_id| SubstateId::Vault(*vault_id))
                {
                    match self.cache.get(&vault_id) {
                        Some(Some(vault)) => {
                            let vault = vault.as_vault().ok_or_else(|| {
                                TransactionInputResolverError::UnexpectedSubstateType {
                                    expected: SubstateType::Vault,
                                    found: SubstateType::from(vault),
                                }
                            })?;
                            if vault.resource_address() == resource_address {
                                matching_vaults.push(vault_id);
                            }
                        },
                        Some(None) => {
                            // The vault ID came from the component's state but the indexer
                            // reports it as missing — this indicates an inconsistent view.
                            return Err(TransactionInputResolverError::RequiredSubstateNotFound {
                                substate_id: vault_id,
                                details: format!(
                                    "Vault referenced by component {} was not found by the indexer",
                                    component_address
                                ),
                            });
                        },
                        None => {
                            have_all_vaults = false;
                            // We'll need to find the vault for the specified resource
                            debug!(
                                target: LOG_TARGET,
                                "Will try to cache vault substate {} to satisfy vault for resource {}",
                                vault_id,
                                resource_address
                            );
                            substates_to_cache.insert(vault_id);
                        },
                    }
                }

                // Decided only once every referenced vault is cached, so that any referenced vault the indexer does not
                // serve fails the resolution, whichever vault holds the resource.
                if have_all_vaults {
                    if matching_vaults.is_empty() {
                        if required {
                            return Err(TransactionInputResolverError::RequiredSubstateNotFound {
                                substate_id: component_substate_id,
                                details: format!(
                                    "Vault for resource {resource_address} in component {component_address} does not \
                                     exist"
                                ),
                            });
                        }
                    } else {
                        for vault_id in matching_vaults {
                            declare_input(staged_inputs, InputDeclaration::write(vault_id));
                        }
                        if *resource_address != TARI_TOKEN {
                            declare_input(staged_inputs, InputDeclaration::read(*resource_address));
                        }
                    }
                    is_satisfied = true;
                }
            },
            Some(Some(found)) => {
                // Should never happen
                return Err(TransactionInputResolverError::UnexpectedSubstateType {
                    expected: SubstateType::Component,
                    found: SubstateType::from(found),
                });
            },
            Some(None) if required => {
                return Err(TransactionInputResolverError::RequiredSubstateNotFound {
                    substate_id: component_substate_id,
                    details: "Component does not exist".to_string(),
                });
            },
            Some(None) => {
                // Substate not found but not required
                is_satisfied = true;
            },
            None => {
                debug!(
                    target: LOG_TARGET,
                    "Will try to cache component substate {} to satisfy vault for resource {}",
                    component_address,
                    resource_address
                );
                substates_to_cache.insert(SubstateId::Component(*component_address));
            },
        }
        Ok(is_satisfied)
    }

    fn resolve_all_component_vaults(
        &mut self,
        staged_inputs: &mut IndexSet<InputDeclaration>,
        substates_to_cache: &mut IndexSet<SubstateId>,
        component_address: &ComponentAddress,
    ) -> Result<bool, TransactionInputResolverError> {
        let component_substate_id = SubstateId::Component(*component_address);
        match self.cache.get(&component_substate_id) {
            Some(Some(SubstateValue::Component(data))) => {
                let component_state = data.body.to_indexed_well_known_types()?;
                let vault_ids = component_state
                    .vault_ids()
                    .iter()
                    .map(|vault_id| SubstateId::Vault(*vault_id));

                debug!(
                    target: LOG_TARGET,
                    "Discovering vault(s) in component {}",
                    component_address
                );

                let mut all_cached = true;
                let mut discovered = Vec::new();
                for vault_id in vault_ids {
                    match self.cache.get(&vault_id) {
                        Some(Some(vault)) => {
                            let vault = vault.as_vault().ok_or_else(|| {
                                TransactionInputResolverError::UnexpectedSubstateType {
                                    expected: SubstateType::Vault,
                                    found: SubstateType::from(vault),
                                }
                            })?;
                            discovered.push((vault_id, *vault.resource_address()));
                        },
                        Some(None) => {
                            // The vault ID came from the component's state but the indexer
                            // reports it as missing — this indicates an inconsistent view.
                            return Err(TransactionInputResolverError::RequiredSubstateNotFound {
                                substate_id: vault_id,
                                details: format!(
                                    "Vault referenced by component {} was not found by the indexer",
                                    component_address
                                ),
                            });
                        },
                        None => {
                            all_cached = false;
                            debug!(
                                target: LOG_TARGET,
                                "Will try to cache vault substate {} for AllComponentVaults discovery",
                                vault_id,
                            );
                            substates_to_cache.insert(vault_id);
                        },
                    }
                }

                if all_cached {
                    declare_input(staged_inputs, InputDeclaration::write(component_substate_id));
                    for (vault_id, resource_address) in discovered {
                        declare_input(staged_inputs, InputDeclaration::write(vault_id));
                        if resource_address != TARI_TOKEN {
                            declare_input(staged_inputs, InputDeclaration::write(resource_address));
                        }
                    }
                }

                Ok(all_cached)
            },
            Some(Some(found)) => Err(TransactionInputResolverError::UnexpectedSubstateType {
                expected: SubstateType::Component,
                found: SubstateType::from(found),
            }),
            Some(None) => Err(TransactionInputResolverError::RequiredSubstateNotFound {
                substate_id: component_substate_id,
                details: "Component does not exist".to_string(),
            }),
            None => {
                debug!(
                    target: LOG_TARGET,
                    "Will try to cache component substate {} for AllComponentVaults discovery",
                    component_address,
                );
                substates_to_cache.insert(component_substate_id);
                Ok(false)
            },
        }
    }

    async fn cache_substates(
        &mut self,
        substates_to_cache: &mut IndexSet<SubstateId>,
    ) -> Result<(), TransactionInputResolverError> {
        let requested: Vec<SubstateId> = substates_to_cache.drain(..).collect();
        let substates = self.verifier.fetch_substates(&requested).await?;

        self.cache.extend(
            substates
                .into_iter()
                .map(|(id, substate)| (id, Some(substate.into_substate_value()))),
        );
        // Add any not found substates to the cache as None (not found)
        for id in requested {
            self.cache.entry(id).or_insert(None);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tari_ootle_common_types::{
        Epoch,
        SubstateVersion,
        engine_types::{
            component::{Component, ComponentBody, ComponentHeader},
            resource_container::ResourceContainer,
            vault::Vault,
        },
    };
    use tari_ootle_light_client::test_fixtures::{NETWORK, ValidatorSetFixture};
    use tari_ootle_transaction::Transaction;
    use tari_template_lib_types::{ObjectKey, SubstateOwnerRule, VaultId, access_rules::ComponentAccessRules};

    use super::*;
    use crate::provider::{IndexerTrust, test_indexer::TestIndexer};

    const VERSION: SubstateVersion = SubstateVersion::new(1);

    fn account_component(vaults: &[VaultId]) -> SubstateValue {
        Component {
            header: ComponentHeader {
                template_address: tari_template_builtin::ACCOUNT_TEMPLATE_ADDRESS,
                owner_rule: SubstateOwnerRule::None,
                access_rules: ComponentAccessRules::new(),
                entity_id: Default::default(),
                upgrade_rule: Default::default(),
                rules_updater: None,
            },
            body: ComponentBody::from_cbor_value(tari_bor::to_value(&vaults).unwrap()),
        }
        .into()
    }

    fn fungible_vault(resource: ResourceAddress, amount: u64) -> SubstateValue {
        Vault::new(ResourceContainer::public_fungible(resource, amount)).into()
    }

    #[tokio::test]
    async fn overlapping_component_wants_fetch_each_unique_substate_once() {
        let sets = (1..=2).map(ValidatorSetFixture::new).collect::<Vec<_>>();
        let indexer = TestIndexer::spawn(&sets, 0).await;
        let provider = indexer.provider(IndexerTrust::Trust);

        let account = ComponentAddress::new(ObjectKey::from_array([0x22; ObjectKey::LENGTH]));
        let custom_resource = ResourceAddress::new(ObjectKey::from_array([0x77; ObjectKey::LENGTH]));
        let tari_vault = VaultId::new(ObjectKey::from_array([0x33; ObjectKey::LENGTH]));
        let custom_vault = VaultId::new(ObjectKey::from_array([0x44; ObjectKey::LENGTH]));

        indexer.serve_substate(
            account.into(),
            VERSION,
            account_component(&[tari_vault, custom_vault]),
            None,
        );
        indexer.serve_substate(tari_vault.into(), VERSION, fungible_vault(TARI_TOKEN, 1_000), None);
        indexer.serve_substate(custom_vault.into(), VERSION, fungible_vault(custom_resource, 500), None);

        let wants = HashSet::from([
            WantInput::SpecificSubstate {
                substate_id: account.into(),
                required: false,
            },
            WantInput::VaultForResource {
                component_address: account,
                resource_address: TARI_TOKEN,
                required: true,
            },
            WantInput::VaultForResource {
                component_address: account,
                resource_address: custom_resource,
                required: true,
            },
        ]);

        let mut tx = Transaction::builder(NETWORK, Epoch(5)).build_unsigned();
        TransactionInputResolver::new(provider.verifier().clone())
            .resolve_inputs(&mut tx, &wants)
            .await
            .unwrap();

        // Pass 1 must fetch `account` once (not 3 times); pass 2 fetches the two distinct vaults.
        assert_eq!(indexer.fetch_sizes(), vec![1, 2]);
    }

    #[tokio::test]
    async fn failed_resolution_leaves_unsigned_transaction_inputs_unchanged() {
        let sets = (1..=2).map(ValidatorSetFixture::new).collect::<Vec<_>>();
        let indexer = TestIndexer::spawn(&sets, 0).await;
        let provider = indexer.provider(IndexerTrust::Trust);

        let component = ComponentAddress::new(ObjectKey::from_array([0x25; ObjectKey::LENGTH]));
        let cached_vault = VaultId::new(ObjectKey::from_array([0x35; ObjectKey::LENGTH]));
        let withheld_vault = VaultId::new(ObjectKey::from_array([0x45; ObjectKey::LENGTH]));
        let existing_substate =
            SubstateId::Component(ComponentAddress::new(ObjectKey::from_array([0x99; ObjectKey::LENGTH])));

        indexer.serve_substate(
            component.into(),
            VERSION,
            account_component(&[cached_vault, withheld_vault]),
            None,
        );
        indexer.serve_substate(cached_vault.into(), VERSION, fungible_vault(TARI_TOKEN, 100), None);

        let wants = HashSet::from([
            WantInput::SpecificSubstate {
                substate_id: existing_substate.clone(),
                required: true,
            },
            WantInput::SpecificSubstate {
                substate_id: cached_vault.into(),
                required: false,
            },
            WantInput::AllComponentVaults {
                component_address: component,
            },
        ]);

        let mut tx = Transaction::builder(NETWORK, Epoch(5)).build_unsigned();
        let before_inputs = tx.inputs().clone();
        let err = TransactionInputResolver::new(provider.verifier().clone())
            .resolve_inputs(&mut tx, &wants)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            TransactionInputResolverError::RequiredSubstateNotFound { .. }
        ));
        assert_eq!(
            tx.inputs(),
            &before_inputs,
            "a failed resolution must not leave partial inputs on the transaction"
        );
    }

    #[tokio::test]
    async fn all_component_vaults_declares_component_vaults_and_non_tari_resources() {
        let sets = (1..=2).map(ValidatorSetFixture::new).collect::<Vec<_>>();
        let indexer = TestIndexer::spawn(&sets, 0).await;
        let provider = indexer.provider(IndexerTrust::Trust);

        let component = ComponentAddress::new(ObjectKey::from_array([0x26; ObjectKey::LENGTH]));
        let custom_resource = ResourceAddress::new(ObjectKey::from_array([0x76; ObjectKey::LENGTH]));
        let tari_vault = VaultId::new(ObjectKey::from_array([0x36; ObjectKey::LENGTH]));
        let custom_vault = VaultId::new(ObjectKey::from_array([0x46; ObjectKey::LENGTH]));

        indexer.serve_substate(
            component.into(),
            VERSION,
            account_component(&[tari_vault, custom_vault]),
            None,
        );
        indexer.serve_substate(tari_vault.into(), VERSION, fungible_vault(TARI_TOKEN, 100), None);
        indexer.serve_substate(custom_vault.into(), VERSION, fungible_vault(custom_resource, 250), None);

        let wants = HashSet::from([WantInput::AllComponentVaults {
            component_address: component,
        }]);

        let mut tx = Transaction::builder(NETWORK, Epoch(5)).build_unsigned();
        TransactionInputResolver::new(provider.verifier().clone())
            .resolve_inputs(&mut tx, &wants)
            .await
            .unwrap();

        assert!(tx.inputs().contains(&InputDeclaration::write(component)));
        assert!(
            tx.inputs()
                .contains(&InputDeclaration::write(SubstateId::Vault(tari_vault)))
        );
        assert!(
            tx.inputs()
                .contains(&InputDeclaration::write(SubstateId::Vault(custom_vault)))
        );
        assert!(tx.inputs().contains(&InputDeclaration::write(custom_resource)));
        assert!(
            !tx.inputs()
                .iter()
                .any(|i| *i.substate_id() == SubstateId::Resource(TARI_TOKEN))
        );
    }
}
