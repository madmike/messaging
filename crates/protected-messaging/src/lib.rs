//! Client-only MLS engine. Snapshot bytes contain private keys and are device-local.
//! Serialize transitions on the host and durably save the next snapshot together
//! with its outbound packet before handing that packet to the transport.
mod directory;
mod membership;
use openmls::prelude::{
    tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize},
    *,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
type Result<T> = std::result::Result<T, String>;
fn invalid<E>(_: E) -> String {
    "invalid MLS operation".into()
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u8,
    identity: Vec<u8>,
    signer: SignatureKeyPair,
    entries: HashMap<Vec<u8>, Vec<u8>>,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct Device {
    identity: Vec<u8>,
    signer: SignatureKeyPair,
    provider: OpenMlsRustCrypto,
}

impl Device {
    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.identity.clone()).into(),
            signature_key: self.signer.public().into(),
        }
    }
    fn load(&self, id: &[u8]) -> Result<MlsGroup> {
        MlsGroup::load(self.provider.storage(), &GroupId::from_slice(id))
            .map_err(invalid)?
            .ok_or("unknown group".into())
    }
    fn new_group_id(&self, id: &[u8]) -> Result<GroupId> {
        if id.len() != 16 {
            return Err("invalid conversation id".into());
        }
        let group_id = GroupId::from_slice(id);
        if MlsGroup::load(self.provider.storage(), &group_id)
            .map_err(invalid)?
            .is_some()
        {
            return Err("group already exists".into());
        }
        Ok(group_id)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl Device {
    /// Credential identity is the concatenation of account and device UUID bytes.
    pub fn create(identity: &[u8]) -> Result<Device> {
        if identity.len() != 32 {
            return Err("invalid device identity".into());
        }
        Ok(Self {
            identity: identity.to_vec(),
            signer: SignatureKeyPair::new(SUITE.signature_algorithm()).map_err(invalid)?,
            provider: Default::default(),
        })
    }
    pub fn public_key(&self) -> Vec<u8> {
        self.signer.public().to_vec()
    }
    pub fn snapshot(&self) -> Result<Vec<u8>> {
        let entries = self.provider.storage().values.read().map_err(invalid)?;
        serde_cbor::to_vec(&(1u8, &self.identity, &self.signer, &*entries)).map_err(invalid)
    }
    pub fn restore(bytes: &[u8]) -> Result<Device> {
        let Snapshot {
            version,
            identity,
            signer,
            entries,
        } = serde_cbor::from_slice(bytes).map_err(invalid)?;
        if version != 1 || identity.len() != 32 {
            return Err("invalid snapshot".into());
        }
        let provider = OpenMlsRustCrypto::default();
        *provider.storage().values.write().map_err(invalid)? = entries;
        Ok(Self {
            identity,
            signer,
            provider,
        })
    }
    pub fn key_package(&self) -> Result<Vec<u8>> {
        let bundle = KeyPackage::builder()
            .build(SUITE, &self.provider, &self.signer, self.credential())
            .map_err(invalid)?;
        bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(invalid)
    }
    /// Stage the initial epoch. Confirm only after the relay durably accepts the Welcome.
    pub fn invite(
        &self,
        id: &[u8],
        package: &[u8],
        peer: &[u8],
        pinned_key: &[u8],
    ) -> Result<Vec<u8>> {
        let len = u16::try_from(package.len()).map_err(invalid)?;
        let roster = [
            self.identity.as_slice(),
            self.signer.public(),
            peer,
            pinned_key,
        ]
        .concat();
        self.invite_roster(id, &roster, &[&len.to_be_bytes()[..], package].concat())
    }
    pub fn confirm(&self, id: &[u8]) -> Result<()> {
        self.load(id)?
            .merge_pending_commit(&self.provider)
            .map_err(invalid)
    }
    pub fn join(&self, id: &[u8], packet: &[u8], peer: &[u8], pinned_key: &[u8]) -> Result<()> {
        let roster = [
            self.identity.as_slice(),
            self.signer.public(),
            peer,
            pinned_key,
        ]
        .concat();
        self.join_roster(id, packet, &roster)
    }
    pub fn encrypt(&self, id: &[u8], body: &[u8]) -> Result<Vec<u8>> {
        if body.is_empty() || body.len() > 16384 {
            return Err("invalid message length".into());
        }
        self.load(id)?
            .create_message(&self.provider, &self.signer, body)
            .map_err(invalid)?
            .tls_serialize_detached()
            .map_err(invalid)
    }
    pub fn decrypt(&self, id: &[u8], packet: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_from(id, packet, &[])
    }
    pub fn decrypt_from(&self, id: &[u8], packet: &[u8], sender: &[u8]) -> Result<Vec<u8>> {
        let protocol = MlsMessageIn::tls_deserialize_exact(packet)
            .map_err(invalid)?
            .try_into_protocol_message()
            .map_err(invalid)?;
        if protocol.wire_format() != WireFormat::PrivateMessage
            || protocol.content_type() != ContentType::Application
        {
            return Err("expected private application message".into());
        }
        let processed = self
            .load(id)?
            .process_message(&self.provider, protocol)
            .map_err(invalid)?;
        if !sender.is_empty() && processed.credential().serialized_content() != sender {
            return Err("unexpected sender".into());
        }
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => Ok(m.into_bytes()),
            _ => Err("invalid message type".into()),
        }
    }
}
