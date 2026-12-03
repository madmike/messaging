use mauri_protected_messaging::Device;
#[test]
fn pinned_join_restart_exchange_and_replay() {
    let alice = Device::create(&[1; 32]).unwrap();
    let bob = Device::create(&[2; 32]).unwrap();
    let group = [3; 16];
    let package = bob.key_package().unwrap();
    assert!(alice.invite(&group, &package, &[2; 32], &[4; 32]).is_err());
    let welcome = alice
        .invite(&group, &package, &[2; 32], &bob.public_key())
        .unwrap();
    let saved = bob.snapshot().unwrap();
    assert!(
        Device::restore(&saved)
            .unwrap()
            .join(&group, &welcome, &[1; 32], &[5; 32])
            .is_err()
    );
    let bob = Device::restore(&saved).unwrap();
    bob.join(&group, &welcome, &[1; 32], &alice.public_key())
        .unwrap();
    let alice = Device::restore(&alice.snapshot().unwrap()).unwrap();
    alice.confirm(&group).unwrap();
    let ct = alice.encrypt(&group, b"private marker").unwrap();
    assert!(!ct.windows(14).any(|w| w == b"private marker"));
    assert_eq!(bob.decrypt(&group, &ct).unwrap(), b"private marker");
    let bob = Device::restore(&bob.snapshot().unwrap()).unwrap();
    assert!(bob.decrypt(&group, &ct).is_err());
    let reply = bob.encrypt(&group, b"reply").unwrap();
    assert_eq!(
        Device::restore(&alice.snapshot().unwrap())
            .unwrap()
            .decrypt(&group, &reply)
            .unwrap(),
        b"reply"
    );
}

#[test]
fn signed_addition_and_rotation_exclude_old_device() {
    let alice = Device::create(&[1; 32]).unwrap();
    let bob = Device::create(&[2; 32]).unwrap();
    let mut second_id = [2; 32];
    second_id[31] = 3;
    let second = Device::create(&second_id).unwrap();
    let cert = bob
        .approve_device(&second_id, &second.public_key())
        .unwrap();
    alice
        .verify_approval(
            &[2; 32],
            &bob.public_key(),
            &second_id,
            &second.public_key(),
            &cert,
        )
        .unwrap();
    assert!(
        alice
            .verify_approval(
                &[2; 32],
                &bob.public_key(),
                &second_id,
                &alice.public_key(),
                &cert
            )
            .is_err()
    );
    let row = |id: &[u8], d: &Device| [id, d.public_key().as_slice()].concat();
    let frame = |d: &Device| {
        let kp = d.key_package().unwrap();
        [&(kp.len() as u16).to_be_bytes()[..], &kp].concat()
    };
    let roster = [
        row(&[1; 32], &alice),
        row(&[2; 32], &bob),
        row(&second_id, &second),
    ]
    .concat();
    let first = [4; 16];
    let welcome = alice
        .invite_roster(&first, &roster, &[frame(&bob), frame(&second)].concat())
        .unwrap();
    alice.confirm(&first).unwrap();
    bob.join_roster(&first, &welcome, &roster).unwrap();
    second.join_roster(&first, &welcome, &roster).unwrap();
    let packet = alice.encrypt(&first, b"three devices").unwrap();
    assert_eq!(second.decrypt(&first, &packet).unwrap(), b"three devices");
    let next = [5; 16];
    let remaining = [row(&[1; 32], &alice), row(&second_id, &second)].concat();
    let welcome = alice
        .invite_roster(&next, &remaining, &frame(&second))
        .unwrap();
    alice.confirm(&next).unwrap();
    second.join_roster(&next, &welcome, &remaining).unwrap();
    let packet = alice.encrypt(&next, b"after revocation").unwrap();
    assert!(bob.join_roster(&next, &welcome, &remaining).is_err());
    assert!(bob.decrypt(&first, &packet).is_err());
    assert_eq!(second.decrypt(&next, &packet).unwrap(), b"after revocation");
}
