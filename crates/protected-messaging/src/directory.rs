//! Check device authorization chains against the two account roots before
//! inviting or joining. The remote peer and pinned root come from local state.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Deserialize)]
struct Entry {
    device: Uuid,
    user: Uuid,
    root: Uuid,
    key: String,
    parent: Option<Uuid>,
    cert: Option<String>,
    active: bool,
}
impl Entry {
    fn identity(&self) -> Vec<u8> {
        [self.user.as_bytes().as_slice(), self.device.as_bytes()].concat()
    }
    fn key(&self) -> Result<Vec<u8>> {
        let k = B64.decode(&self.key).map_err(invalid)?;
        if k.len() != 32 {
            return Err("invalid signing key".into());
        }
        Ok(k)
    }
}
#[derive(Deserialize)]
struct Package {
    device: Uuid,
    packet: String,
}
#[derive(Deserialize)]
struct Channel {
    id: Uuid,
    peer: Uuid,
    creator: Uuid,
    directory: Vec<Entry>,
    members: Vec<Uuid>,
    packages: Vec<Package>,
    welcome: Option<String>,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl Device {
    pub fn open_channel(
        &self,
        state: &str,
        peer: &[u8],
        peer_pin: &[u8],
        own_pin: &[u8],
    ) -> Result<Vec<u8>> {
        let c: Channel = serde_json::from_str(state).map_err(invalid)?;
        if c.peer.as_bytes() != peer || peer == &self.identity[..16] || c.directory.len() > 1024 {
            return Err("invalid contact".into());
        }
        let by_id: BTreeMap<_, _> = c.directory.iter().map(|e| (e.device, e)).collect();
        let active: BTreeSet<_> = c
            .directory
            .iter()
            .filter(|e| e.active)
            .map(|e| e.device)
            .collect();
        if by_id.len() != c.directory.len()
            || active.len() != c.members.len()
            || active != c.members.iter().copied().collect()
            || !active.contains(&c.creator)
        {
            return Err("invalid membership".into());
        }
        let mut roster = Vec::new();
        for id in &active {
            let e = by_id[id];
            let mut node = e;
            let mut path = BTreeSet::new();
            let pin = if e.user.as_bytes() == peer {
                peer_pin
            } else if e.user.as_bytes() == &self.identity[..16] {
                own_pin
            } else {
                return Err("unexpected account".into());
            };
            loop {
                if !path.insert(node.device) || node.root != e.root || node.user != e.user {
                    return Err("invalid device chain".into());
                }
                if node.device == node.root {
                    if node.parent.is_some() || node.cert.is_some() || node.key()? != pin {
                        return Err("identity_changed".into());
                    }
                    break;
                }
                let parent = by_id
                    .get(&node.parent.ok_or("missing authorizer")?)
                    .ok_or("unknown authorizer")?;
                let cert = B64
                    .decode(node.cert.as_deref().ok_or("missing approval")?)
                    .map_err(invalid)?;
                self.verify_approval(
                    &parent.identity(),
                    &parent.key()?,
                    &node.identity(),
                    &node.key()?,
                    &cert,
                )?;
                node = parent;
            }
            roster.extend(e.identity());
            roster.extend(e.key()?);
        }
        if c.creator.as_bytes() == &self.identity[16..] {
            let mut framed = Vec::new();
            for p in c.packages {
                if !active.contains(&p.device) {
                    return Err("unrecognized device".into());
                }
                let packet = B64.decode(p.packet).map_err(invalid)?;
                framed.extend(u16::try_from(packet.len()).map_err(invalid)?.to_be_bytes());
                framed.extend(packet);
            }
            self.invite_roster(c.id.as_bytes(), &roster, &framed)
        } else {
            let welcome = B64
                .decode(c.welcome.ok_or("welcome pending")?)
                .map_err(invalid)?;
            self.join_roster(c.id.as_bytes(), &welcome, &roster)?;
            Ok(Vec::new())
        }
    }
}
