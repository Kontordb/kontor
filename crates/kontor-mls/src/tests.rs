use kontor_client::group::{Change, Group as _};
use kontor_log::KvError;
use kontor_sim::{SimEntropy, SimRng};
use kontor_types::{AuthorId, DomainId};
use openmls_traits::crypto::OpenMlsCrypto as _;
use openmls_traits::types::HpkeCiphertext;

use crate::MlsMember;
use crate::crypto::{Crypto, SUITE};

const DOMAIN: DomainId = DomainId::from_bytes([7; 16]);

fn entropy(seed: u64) -> SimEntropy {
    SimEntropy::new(SimRng::from_seed(seed))
}

/// Opens what hpke-rs 0.7.0 sealed to a key derived from the same input.
#[test]
fn opens_another_implementations_hpke() {
    let c = Crypto::new(entropy(1));
    let ikm = b"some input key material";
    let keys = c.derive_hpke_keypair(SUITE.hpke_config(), ikm).unwrap();
    let sealed = include_bytes!("../testdata/hpke.bin");
    let (enc, text) = sealed.split_at(1568);
    let m = HpkeCiphertext {
        kem_output: enc.to_vec().into(),
        ciphertext: text.to_vec().into(),
    };
    let open = |aad: &[u8]| c.hpke_open(SUITE.hpke_config(), &m, &keys.private, b"info", aad);
    assert_eq!(open(b"aad").unwrap(), b"there");
    assert!(open(b"other").is_err());
}

fn id(n: u8) -> AuthorId {
    AuthorId::from_bytes([n; 16])
}

/// Nothing one member sends can stop the others, and nobody gets in or speaks
/// as someone else.
#[test]
fn members_ignore_what_is_not_valid() {
    let everyone = |_: &AuthorId| true;
    let mut a = MlsMember::found(DOMAIN, id(1), entropy(1)).unwrap();
    let (mut b, application) = MlsMember::apply(DOMAIN, id(2), entropy(2)).unwrap();
    // A package for someone else, or for someone in the group already.
    assert_eq!(
        a.change(Change::Add(id(3), &application)),
        Err(KvError::Unauthorized)
    );
    let (_, again) = MlsMember::apply(DOMAIN, id(1), entropy(5)).unwrap();
    assert_eq!(
        a.change(Change::Add(id(1), &again)),
        Err(KvError::Unauthorized)
    );
    let add = a.change(Change::Add(id(2), &application)).unwrap();
    a.follow(id(1), &add, &everyone);
    b.follow(id(1), &add, &everyone);

    let (message, secret) = a.seal().unwrap();
    assert!(b.open(id(2), &message).is_none());
    let (message2, secret2) = a.seal().unwrap();
    assert!(b.open(id(1), &message2).unwrap().ct_eq(&secret2));
    assert!(!secret.ct_eq(&secret2));
    // A message counts once.
    assert!(b.open(id(1), &message2).is_none());

    // Rubbish, and a change that brings in a stranger.
    for rubbish in [&b""[..], b"\0\0\0\x01x", &message2] {
        b.follow(id(1), rubbish, &everyone);
        assert!(b.open(id(1), rubbish).is_none());
    }
    let (_, stranger) = MlsMember::apply(DOMAIN, id(3), entropy(3)).unwrap();
    let add = a.change(Change::Add(id(3), &stranger)).unwrap();
    b.follow(id(1), &add, &|x| *x != id(3));
    let (message, secret) = a.seal().unwrap();
    assert!(b.open(id(1), &message).unwrap().ct_eq(&secret));

    // A restart continues, and a removed member is out.
    let mut b = MlsMember::load(&b.save().unwrap(), entropy(4)).unwrap();
    let (message, secret) = b.seal().unwrap();
    assert!(a.open(id(2), &message).unwrap().ct_eq(&secret));
    let remove = a.change(Change::Remove(id(2))).unwrap();
    a.follow(id(1), &remove, &everyone);
    b.follow(id(1), &remove, &everyone);
    assert!(b.seal().is_err());
    let (message, _) = a.seal().unwrap();
    assert!(b.open(id(1), &message).is_none());
}

/// What a device that is not Kontor's might send: a package that expires.
fn expiring(n: u8) -> Vec<u8> {
    use openmls::prelude::{KeyPackage, Lifetime};
    use tls_codec::Serialize as _;
    let m = MlsMember::new(DOMAIN, id(n), entropy(u64::from(n))).unwrap();
    let signer = crate::DeviceKey {
        crypto: &m.provider.crypto,
        secret: &m.secret,
    };
    let package = KeyPackage::builder()
        .leaf_node_capabilities(crate::capabilities())
        .key_package_lifetime(Lifetime::new(60))
        .build(SUITE, &m.provider, &signer, m.credential())
        .unwrap();
    package.key_package().tls_serialize_detached().unwrap()
}

/// Dependency review (D-243): OpenMLS checked a new member's package against
/// each member's clock as it followed, so a package that expired split the
/// group. Now packages last, and one that does not is refused.
#[test]
fn packages_that_expire_are_refused() {
    let mut a = MlsMember::found(DOMAIN, id(1), entropy(1)).unwrap();
    let short = expiring(2);
    assert_eq!(
        a.change(Change::Add(id(2), &short)),
        Err(KvError::Unauthorized)
    );
    let (_, lasting) = MlsMember::apply(DOMAIN, id(2), entropy(2)).unwrap();
    assert!(a.change(Change::Add(id(2), &lasting)).is_ok());
}

/// Every change a group of six makes, from the same entropy.
fn six() -> Vec<Vec<u8>> {
    let everyone = |_: &AuthorId| true;
    let mut members = vec![MlsMember::found(DOMAIN, id(1), entropy(1)).unwrap()];
    let mut changes = Vec::new();
    for n in 2..=6 {
        let (m, application) = MlsMember::apply(DOMAIN, id(n), entropy(n.into())).unwrap();
        members.push(m);
        let add = members
            .first_mut()
            .unwrap()
            .change(Change::Add(id(n), &application))
            .unwrap();
        for m in &mut members {
            m.follow(id(1), &add, &everyone);
        }
        changes.push(add);
    }
    let refresh = members.first_mut().unwrap().change(Change::Refresh);
    changes.push(refresh.unwrap());
    changes
}

/// Dependency review (D-243): OpenMLS encrypts to the members of a large
/// group in parallel, and each encryption draws entropy, so the same
/// entropy made other changes. Now they are the same (D-99).
#[test]
fn the_same_entropy_makes_the_same_changes() {
    let first = six();
    for _ in 0..4 {
        let again = six();
        let differ: Vec<usize> = (0..first.len())
            .filter(|i| first.get(*i) != again.get(*i))
            .collect();
        assert!(differ.is_empty(), "{differ:?}");
    }
}
