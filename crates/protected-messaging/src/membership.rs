//! Group membership transitions run against an authenticated roster supplied by
//! the host. Each row is exactly account UUID || device UUID || Ed25519 key.
use super::*;
use openmls_traits::signatures::Signer;
use std::collections::BTreeSet;

const ROW: usize = 64;
fn roster(bytes: &[u8], own: &[u8]) -> Result<BTreeSet<Vec<u8>>> {
    if bytes.len() % ROW != 0 || !(2..=16).contains(&(bytes.len() / ROW)) {
        return Err("invalid roster".into());
    }
    let members: BTreeSet<_> = bytes.chunks_exact(ROW).map(|r| r.to_vec()).collect();
    let accounts: BTreeSet<_> = members.iter().map(|r| &r[..16]).collect();
    let ids: BTreeSet<_> = members.iter().map(|r| &r[..32]).collect();
    if ids.len() != bytes.len() / ROW || accounts.len() != 2 || !members.contains(own) {
        return Err("unexpected roster".into());
    }
    Ok(members)
}
fn member_rows(members: impl Iterator<Item = Member>) -> BTreeSet<Vec<u8>> {
    members
        .map(|m| [m.credential.serialized_content(), &m.signature_key].concat())
        .collect()
}
fn approval(owner_device: &[u8], target: &[u8], new_key: &[u8]) -> Result<Vec<u8>> {
    if owner_device.len() != 32
        || target.len() != 32
        || new_key.len() != 32
        || owner_device == target
        || owner_device[..16] != target[..16]
    {
        return Err("invalid device approval".into());
    }
    Ok([
        b"mauri.device.approval.v1\0".as_slice(),
        owner_device,
        target,
        new_key,
    ]
    .concat())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl Device {
    pub fn approve_device(&self, target: &[u8], key: &[u8]) -> Result<Vec<u8>> {
        self.signer
            .sign(&approval(&self.identity, target, key)?)
            .map_err(invalid)
    }
    pub fn verify_approval(
        &self,
        signer_id: &[u8],
        signer_key: &[u8],
        target: &[u8],
        new_key: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        self.provider
            .crypto()
            .verify_signature(
                SUITE.signature_algorithm(),
                &approval(signer_id, target, new_key)?,
                signer_key,
                signature,
            )
            .map_err(invalid)
    }
    /// Create a fresh generation for a changed roster. Group ids must be unique
    /// for every generation. Packages are framed as u16 length + TLS bytes.
    pub fn invite_roster(&self, id: &[u8], members: &[u8], framed: &[u8]) -> Result<Vec<u8>> {
        let own = [self.identity.as_slice(), self.signer.public()].concat();
        let mut expected = roster(members, &own)?;
        expected.remove(&own);
        let gid = self.new_group_id(id)?;
        let mut input = framed;
        let mut packages = Vec::new();
        while !input.is_empty() {
            let (size, tail) = input.split_at_checked(2).ok_or("invalid package framing")?;
            let n = u16::from_be_bytes([size[0], size[1]]) as usize;
            let (packet, tail) = tail.split_at_checked(n).ok_or("invalid package length")?;
            let kp = KeyPackageIn::tls_deserialize_exact(packet)
                .map_err(invalid)?
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(invalid)?;
            let row = [
                kp.leaf_node().credential().serialized_content(),
                kp.leaf_node().signature_key().as_slice(),
            ]
            .concat();
            if kp.ciphersuite() != SUITE || !expected.remove(&row) {
                return Err("unexpected device package".into());
            }
            packages.push(kp);
            input = tail;
        }
        if !expected.is_empty() {
            return Err("incomplete device roster".into());
        }
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .use_ratchet_tree_extension(true)
            .build();
        let mut group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &config,
            gid,
            self.credential(),
        )
        .map_err(invalid)?;
        let (_, welcome, _) = group
            .add_members(&self.provider, &self.signer, &packages)
            .map_err(invalid)?;
        welcome.tls_serialize_detached().map_err(invalid)
    }
    pub fn join_roster(&self, id: &[u8], packet: &[u8], members: &[u8]) -> Result<()> {
        let own = [self.identity.as_slice(), self.signer.public()].concat();
        let expected = roster(members, &own)?;
        let gid = self.new_group_id(id)?;
        let MlsMessageBodyIn::Welcome(welcome) = MlsMessageIn::tls_deserialize_exact(packet)
            .map_err(invalid)?
            .extract()
        else {
            return Err("expected welcome".into());
        };
        let staged = StagedWelcome::new_from_welcome(
            &self.provider,
            &MlsGroupJoinConfig::default(),
            welcome,
            None,
        )
        .map_err(invalid)?;
        if staged.group_context().group_id() != &gid
            || staged.group_context().ciphersuite() != SUITE
            || staged.members().count() != expected.len()
            || member_rows(staged.members()) != expected
        {
            return Err("unexpected group membership".into());
        }
        staged.into_group(&self.provider).map_err(invalid)?;
        Ok(())
    }
}
