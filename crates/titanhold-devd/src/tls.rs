use std::sync::Arc;

use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, GetRandomFailed, SharedSecret,
    SupportedKxGroup,
};
use rustls::{
    ClientConfig, Error as RustlsError, NamedGroup, PeerMisbehaved, ProtocolVersion, RootCertStore,
};
use zeroize::Zeroize;

/// Byte length of an X25519 public key or shared secret.
pub const X25519_KEY_LEN: usize = 32;
/// Byte length of a FIPS 203 ML-KEM-768 encapsulation key (`1184` bytes).
pub const MLKEM768_EK_LEN: usize = ml_kem_768::EK_LEN;
/// Byte length of a FIPS 203 ML-KEM-768 ciphertext (`1088` bytes).
pub const MLKEM768_CT_LEN: usize = ml_kem_768::CT_LEN;
/// Byte length of a `ClientHello` key share for `X25519MLKEM768` (`1216` bytes).
pub const X25519MLKEM768_CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_KEY_LEN;
/// Byte length of a `ServerHello` key share for `X25519MLKEM768` (`1120` bytes).
pub const X25519MLKEM768_SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_KEY_LEN;
/// Byte length of the combined `X25519MLKEM768` shared secret (`64` bytes).
pub const X25519MLKEM768_SHARED_SECRET_LEN: usize = fips203::SSK_LEN + X25519_KEY_LEN;

const INVALID_KEY_SHARE: RustlsError = RustlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// Pure-Rust `X25519MLKEM768` (`0x11ec`, `draft-ietf-tls-ecdhe-mlkem`) hybrid key exchange group.
///
/// Combines FIPS 203 `ML-KEM-768` (`fips203`) with `X25519` (`rustls::crypto::ring::kx_group::X25519`)
/// in `post_quantum_first` order without C/assembly FFI (`aws-lc-rs`) or `unsafe` code.
#[derive(Debug)]
pub struct X25519MlKem768Group;

/// Singleton [`SupportedKxGroup`] instance for `X25519MLKEM768`.
pub static X25519MLKEM768: X25519MlKem768Group = X25519MlKem768Group;

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let x25519 = rustls::crypto::ring::kx_group::X25519.start()?;
        let (ek, dk) =
            ml_kem_768::KG::try_keygen().map_err(|_| RustlsError::from(GetRandomFailed))?;
        let ek_bytes = ek.into_bytes();
        let combined_pub_key = encode_client_share(&ek_bytes, x25519.pub_key())?;

        Ok(Box::new(ActiveX25519MlKem768 {
            x25519,
            dk,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, RustlsError> {
        let (ek_bytes, x25519_peer) = split_client_share(client_share)?;
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_bytes).map_err(|_| INVALID_KEY_SHARE)?;
        let x25519_done = rustls::crypto::ring::kx_group::X25519.start_and_complete(x25519_peer)?;
        let (mlkem_ss, ct) = ek
            .try_encaps()
            .map_err(|_| RustlsError::from(GetRandomFailed))?;

        let ct_bytes = ct.into_bytes();
        let pub_key = encode_server_share(&ct_bytes, &x25519_done.pub_key)?;
        let mut mlkem_ss_bytes = mlkem_ss.into_bytes();
        let secret = combine_shared_secrets(&mlkem_ss_bytes, x25519_done.secret.secret_bytes())?;
        mlkem_ss_bytes.zeroize();

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret,
        })
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    x25519: Box<dyn ActiveKeyExchange>,
    dk: ml_kem_768::DecapsKey,
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        let (ct_bytes, x25519_peer) = split_server_share(peer_pub_key)?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes).map_err(|_| INVALID_KEY_SHARE)?;
        let x25519_ss = self.x25519.complete(x25519_peer)?;
        let mlkem_ss = self.dk.try_decaps(&ct).map_err(|_| INVALID_KEY_SHARE)?;

        let mut mlkem_ss_bytes = mlkem_ss.into_bytes();
        let secret = combine_shared_secrets(&mlkem_ss_bytes, x25519_ss.secret_bytes())?;
        mlkem_ss_bytes.zeroize();
        Ok(secret)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        // Never expose standalone X25519 fallback; classical fallback is strictly >= P-384.
        None
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// Encodes a `ClientHello` key share (`ML-KEM-768 EncapsulationKey || X25519 public key`).
pub(crate) fn encode_client_share(
    ek_bytes: &[u8; MLKEM768_EK_LEN],
    x25519_pub: &[u8],
) -> Result<Vec<u8>, RustlsError> {
    if x25519_pub.len() != X25519_KEY_LEN {
        return Err(INVALID_KEY_SHARE);
    }
    let mut out = Vec::with_capacity(X25519MLKEM768_CLIENT_SHARE_LEN);
    out.extend_from_slice(ek_bytes);
    out.extend_from_slice(x25519_pub);
    Ok(out)
}

/// Encodes a `ServerHello` key share (`ML-KEM-768 Ciphertext || X25519 public key`).
pub(crate) fn encode_server_share(
    ct_bytes: &[u8; MLKEM768_CT_LEN],
    x25519_pub: &[u8],
) -> Result<Vec<u8>, RustlsError> {
    if x25519_pub.len() != X25519_KEY_LEN {
        return Err(INVALID_KEY_SHARE);
    }
    let mut out = Vec::with_capacity(X25519MLKEM768_SERVER_SHARE_LEN);
    out.extend_from_slice(ct_bytes);
    out.extend_from_slice(x25519_pub);
    Ok(out)
}

/// Splits a `ClientHello` `X25519MLKEM768` share into `(ML-KEM-768 EK, X25519 public key)`.
pub(crate) fn split_client_share(
    share: &[u8],
) -> Result<([u8; MLKEM768_EK_LEN], &[u8]), RustlsError> {
    if share.len() != X25519MLKEM768_CLIENT_SHARE_LEN {
        return Err(INVALID_KEY_SHARE);
    }
    let (ek_slice, x25519_slice) = share.split_at(MLKEM768_EK_LEN);
    let ek_bytes: [u8; MLKEM768_EK_LEN] = ek_slice.try_into().map_err(|_| INVALID_KEY_SHARE)?;
    Ok((ek_bytes, x25519_slice))
}

/// Splits a `ServerHello` `X25519MLKEM768` share into `(ML-KEM-768 CT, X25519 public key)`.
pub(crate) fn split_server_share(
    share: &[u8],
) -> Result<([u8; MLKEM768_CT_LEN], &[u8]), RustlsError> {
    if share.len() != X25519MLKEM768_SERVER_SHARE_LEN {
        return Err(INVALID_KEY_SHARE);
    }
    let (ct_slice, x25519_slice) = share.split_at(MLKEM768_CT_LEN);
    let ct_bytes: [u8; MLKEM768_CT_LEN] = ct_slice.try_into().map_err(|_| INVALID_KEY_SHARE)?;
    Ok((ct_bytes, x25519_slice))
}

/// Concatenates `ML-KEM-768 shared secret (32B) || X25519 shared secret (32B)` into `SharedSecret`.
pub(crate) fn combine_shared_secrets(
    mlkem_ss: &[u8; fips203::SSK_LEN],
    x25519_ss: &[u8],
) -> Result<SharedSecret, RustlsError> {
    if x25519_ss.len() != X25519_KEY_LEN {
        return Err(INVALID_KEY_SHARE);
    }
    let mut combined = Vec::with_capacity(X25519MLKEM768_SHARED_SECRET_LEN);
    combined.extend_from_slice(mlkem_ss);
    combined.extend_from_slice(x25519_ss);
    Ok(SharedSecret::from(combined))
}

/// Returns the hardened `rustls` [`CryptoProvider`] for outbound TLS 1.3 connections.
///
/// Key exchange groups are strictly `[X25519MLKEM768, SECP384R1]` (omitting standalone
/// `X25519` and `SECP256R1`), and cipher suites are filtered to TLS 1.3 only.
pub fn tls_crypto_provider() -> CryptoProvider {
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![&X25519MLKEM768, rustls::crypto::ring::kx_group::SECP384R1];
    provider
        .cipher_suites
        .retain(|cs| cs.version() == &rustls::version::TLS13);
    provider
}

/// Builds the hardened TLS 1.3 `rustls::ClientConfig` using Mozilla `webpki-roots`.
pub fn build_hardened_tls_config() -> Result<ClientConfig, RustlsError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    build_hardened_tls_config_with_roots(roots)
}

/// Builds the hardened TLS 1.3 `rustls::ClientConfig` against a caller-supplied [`RootCertStore`].
pub fn build_hardened_tls_config_with_roots(
    roots: RootCertStore,
) -> Result<ClientConfig, RustlsError> {
    let config = ClientConfig::builder_with_provider(Arc::new(tls_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConnection, ServerConfig, ServerConnection};
    use std::io::{Read, Write};

    #[test]
    fn provider_enforces_pqc_and_p384_tls13_only() {
        let provider = tls_crypto_provider();
        let group_names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            group_names,
            vec![NamedGroup::X25519MLKEM768, NamedGroup::secp384r1]
        );
        assert!(!group_names.contains(&NamedGroup::X25519));
        assert!(!group_names.contains(&NamedGroup::secp256r1));

        assert!(!provider.cipher_suites.is_empty());
        assert!(provider
            .cipher_suites
            .iter()
            .all(|cs| cs.version() == &rustls::version::TLS13));

        assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(X25519MLKEM768.ffdhe_group().is_none());
        assert!(!X25519MLKEM768.fips());
    }

    #[test]
    fn deterministic_miri_safe_x25519mlkem768_share_encoding_and_validation() {
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed([0x11u8; 32], [0x22u8; 32]);
        let ek_bytes = ek.into_bytes();
        let fake_client_x25519 = [0x33u8; 32];

        let client_share = encode_client_share(&ek_bytes, &fake_client_x25519).unwrap();
        assert_eq!(client_share.len(), 1216);

        let (parsed_ek_bytes, parsed_client_x25519) = split_client_share(&client_share).unwrap();
        assert_eq!(parsed_ek_bytes, ek_bytes);
        assert_eq!(parsed_client_x25519, &fake_client_x25519);

        let parsed_ek = ml_kem_768::EncapsKey::try_from_bytes(parsed_ek_bytes).unwrap();
        let (ssk_server, ct) = parsed_ek.encaps_from_seed(&[0x44u8; 32]);
        let ct_bytes = ct.into_bytes();
        let fake_server_x25519 = [0x55u8; 32];

        let server_share = encode_server_share(&ct_bytes, &fake_server_x25519).unwrap();
        assert_eq!(server_share.len(), 1120);

        let (parsed_ct_bytes, parsed_server_x25519) = split_server_share(&server_share).unwrap();
        assert_eq!(parsed_ct_bytes, ct_bytes);
        assert_eq!(parsed_server_x25519, &fake_server_x25519);

        let parsed_ct = ml_kem_768::CipherText::try_from_bytes(parsed_ct_bytes).unwrap();
        let ssk_client = dk.try_decaps(&parsed_ct).unwrap();
        assert_eq!(ssk_client, ssk_server);

        let mut mlkem_ss_server = ssk_server.into_bytes();
        let mut mlkem_ss_client = ssk_client.into_bytes();
        let fake_x25519_ss = [0x66u8; 32];
        let combined_server = combine_shared_secrets(&mlkem_ss_server, &fake_x25519_ss).unwrap();
        let combined_client = combine_shared_secrets(&mlkem_ss_client, &fake_x25519_ss).unwrap();
        assert_eq!(combined_server.secret_bytes().len(), 64);
        assert_eq!(
            combined_server.secret_bytes(),
            combined_client.secret_bytes()
        );
        assert_eq!(&combined_server.secret_bytes()[..32], &mlkem_ss_server);
        assert_eq!(&combined_server.secret_bytes()[32..], &fake_x25519_ss);
        mlkem_ss_server.zeroize();
        mlkem_ss_client.zeroize();

        // Malformed lengths must fail closed.
        assert!(split_client_share(&client_share[..1215]).is_err());
        assert!(split_client_share(&[0u8; 1217]).is_err());
        assert!(split_server_share(&server_share[..1119]).is_err());
        assert!(split_server_share(&[0u8; 1121]).is_err());
        assert!(encode_client_share(&ek_bytes, &[0u8; 31]).is_err());
        assert!(encode_server_share(&ct_bytes, &[0u8; 33]).is_err());
        assert!(combine_shared_secrets(&[0u8; 32], &[0u8; 31]).is_err());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "OsRng / ring FFI unsupported under strict Miri isolation; verified natively"
    )]
    fn active_kx_rejects_malformed_shares_and_exposes_no_hybrid_component() {
        let kx = X25519MLKEM768.start().unwrap();
        assert_eq!(kx.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(kx.pub_key().len(), 1216);
        assert!(kx.hybrid_component().is_none());
        assert!(kx.ffdhe_group().is_none());

        assert!(X25519MLKEM768.start_and_complete(&[0u8; 32]).is_err());
        assert!(X25519MLKEM768.start_and_complete(&[0u8; 1215]).is_err());
        assert!(kx.complete(&[0u8; 1119]).is_err());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "OsRng / ring FFI unsupported under strict Miri isolation; verified natively"
    )]
    fn loopback_tls13_negotiates_x25519mlkem768_and_p384_fallback_while_rejecting_weak_groups() {
        let (roots, cert_chain, key_der) = build_ephemeral_localhost_pki();

        // 1. Server supporting X25519MLKEM768 + SECP384R1 negotiates X25519MLKEM768.
        let pqc_server_cfg = build_test_server_config(
            vec![&X25519MLKEM768, rustls::crypto::ring::kx_group::SECP384R1],
            &[&rustls::version::TLS13],
            cert_chain.clone(),
            key_der.clone_key(),
        );
        let client_cfg = Arc::new(build_hardened_tls_config_with_roots(roots.clone()).unwrap());
        let (client, server) = run_in_memory_handshake(client_cfg.clone(), pqc_server_cfg)
            .expect("PQC TLS 1.3 handshake must succeed");
        assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            server.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );

        // 2. Server supporting only SECP384R1 succeeds via HelloRetryRequest.
        let p384_server_cfg = build_test_server_config(
            vec![rustls::crypto::ring::kx_group::SECP384R1],
            &[&rustls::version::TLS13],
            cert_chain.clone(),
            key_der.clone_key(),
        );
        let (client, _) = run_in_memory_handshake(client_cfg.clone(), p384_server_cfg)
            .expect("P-384 HRR fallback must succeed");
        assert_eq!(
            client.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::secp384r1)
        );

        // 3. Server supporting only standalone X25519 must be rejected.
        let x25519_server_cfg = build_test_server_config(
            vec![rustls::crypto::ring::kx_group::X25519],
            &[&rustls::version::TLS13],
            cert_chain.clone(),
            key_der.clone_key(),
        );
        assert!(
            run_in_memory_handshake(client_cfg.clone(), x25519_server_cfg).is_err(),
            "standalone X25519 server must be rejected"
        );

        // 4. Server supporting only SECP256R1 must be rejected.
        let p256_server_cfg = build_test_server_config(
            vec![rustls::crypto::ring::kx_group::SECP256R1],
            &[&rustls::version::TLS13],
            cert_chain.clone(),
            key_der.clone_key(),
        );
        assert!(
            run_in_memory_handshake(client_cfg.clone(), p256_server_cfg).is_err(),
            "SECP256R1-only server must be rejected"
        );

        // 5. TLS 1.2-only server must be rejected.
        let tls12_server_cfg = build_test_server_config(
            vec![rustls::crypto::ring::kx_group::SECP384R1],
            &[&rustls::version::TLS12],
            cert_chain,
            key_der,
        );
        assert!(
            run_in_memory_handshake(client_cfg, tls12_server_cfg).is_err(),
            "TLS 1.2-only server must be rejected"
        );
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "OsRng / ring FFI unsupported under strict Miri isolation; verified natively"
    )]
    fn build_hardened_tls_config_uses_webpki_roots_without_error() {
        let cfg = build_hardened_tls_config();
        assert!(cfg.is_ok());
    }

    fn build_test_server_config(
        kx_groups: Vec<&'static dyn SupportedKxGroup>,
        versions: &[&'static rustls::SupportedProtocolVersion],
        cert_chain: Vec<CertificateDer<'static>>,
        key_der: PrivateKeyDer<'static>,
    ) -> Arc<ServerConfig> {
        #[allow(deprecated)]
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups = kx_groups;
        Arc::new(
            ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(cert_chain, key_der)
                .unwrap(),
        )
    }

    fn run_in_memory_handshake(
        client_cfg: Arc<ClientConfig>,
        server_cfg: Arc<ServerConfig>,
    ) -> Result<(ClientConnection, ServerConnection), RustlsError> {
        let server_name = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(client_cfg, server_name)?;
        let mut server = ServerConnection::new(server_cfg)?;

        let mut c_to_s = Vec::new();
        let mut s_to_c = Vec::new();

        for _ in 0..16 {
            let mut progressed = false;

            if client.wants_write() {
                client.write_tls(&mut c_to_s).unwrap();
                progressed = true;
            }
            if !c_to_s.is_empty() {
                let mut cursor = std::io::Cursor::new(&c_to_s);
                let read = server.read_tls(&mut cursor).unwrap();
                c_to_s.drain(..read);
                server.process_new_packets()?;
                progressed = true;
            }

            if server.wants_write() {
                server.write_tls(&mut s_to_c).unwrap();
                progressed = true;
            }
            if !s_to_c.is_empty() {
                let mut cursor = std::io::Cursor::new(&s_to_c);
                let read = client.read_tls(&mut cursor).unwrap();
                s_to_c.drain(..read);
                client.process_new_packets()?;
                progressed = true;
            }

            if !client.is_handshaking() && !server.is_handshaking() {
                client.writer().write_all(b"ping").unwrap();
                client.write_tls(&mut c_to_s).unwrap();
                let mut cursor = std::io::Cursor::new(&c_to_s);
                server.read_tls(&mut cursor).unwrap();
                server.process_new_packets()?;
                let mut buf = [0u8; 4];
                server.reader().read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"ping");
                return Ok((client, server));
            }

            if !progressed {
                break;
            }
        }

        Err(RustlsError::General(
            "TLS handshake failed to complete".into(),
        ))
    }

    pub(crate) fn build_ephemeral_localhost_pki() -> (
        RootCertStore,
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
    ) {
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P384_SHA384_ASN1_SIGNING};

        let rng = SystemRandom::new();
        let ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
        let ca_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, ca_pkcs8.as_ref(), &rng)
                .unwrap();

        let leaf_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
        let leaf_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, leaf_pkcs8.as_ref(), &rng)
                .unwrap();

        let ca_cert = sign_p384_x509(
            1,
            "TitanHold Test CA",
            "TitanHold Test CA",
            ca_pair.public_key().as_ref(),
            true,
            &ca_pair,
            &rng,
        );
        let leaf_cert = sign_p384_x509(
            2,
            "TitanHold Test CA",
            "localhost",
            leaf_pair.public_key().as_ref(),
            false,
            &ca_pair,
            &rng,
        );

        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.clone()).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8.as_ref().to_vec()));
        (roots, vec![leaf_cert, ca_cert], key)
    }

    fn sign_p384_x509(
        serial: u8,
        issuer_cn: &str,
        subject_cn: &str,
        pubkey_sec1: &[u8],
        is_ca: bool,
        signer: &ring::signature::EcdsaKeyPair,
        rng: &ring::rand::SystemRandom,
    ) -> CertificateDer<'static> {
        let sig_alg = der_seq(&[&der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03])]); // ecdsa-with-SHA384
        let version = der_explicit(0, &der_integer(&[2]));
        let serial_der = der_integer(&[serial]);
        let issuer = der_cn(issuer_cn);
        let subject = der_cn(subject_cn);
        let validity = der_seq(&[
            &der_tag(0x17, b"200101000000Z"),
            &der_tag(0x17, b"491231235959Z"),
        ]);
        let spki = der_seq(&[
            &der_seq(&[
                &der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]), // ecPublicKey
                &der_oid(&[0x2b, 0x81, 0x04, 0x00, 0x22]),             // secp384r1
            ]),
            &der_bit_string(pubkey_sec1),
        ]);

        let mut exts = Vec::new();
        // BasicConstraints (2.5.29.19), critical = true
        let bc_val = if is_ca {
            der_seq(&[&der_tag(0x01, &[0xff])])
        } else {
            der_seq(&[])
        };
        exts.push(der_ext(&[0x55, 0x1d, 0x13], true, &bc_val));

        // KeyUsage (2.5.29.15), critical = true
        let ku_bits = if is_ca {
            der_tag(0x03, &[0x01, 0x04]) // keyCertSign (bit 5 -> 0x04)
        } else {
            der_tag(0x03, &[0x07, 0x80]) // digitalSignature (bit 0 -> 0x80)
        };
        exts.push(der_ext(&[0x55, 0x1d, 0x0f], true, &ku_bits));

        if !is_ca {
            // ExtendedKeyUsage: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
            let eku = der_seq(&[&der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]);
            exts.push(der_ext(&[0x55, 0x1d, 0x25], false, &eku));

            // SubjectAltName: dNSName="localhost" + iPAddress=127.0.0.1
            let san = der_seq(&[
                &der_tag(0x82, b"localhost"),
                &der_tag(0x87, &[127, 0, 0, 1]),
            ]);
            exts.push(der_ext(&[0x55, 0x1d, 0x11], false, &san));
        }

        let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
        let extensions = der_explicit(3, &der_seq(&ext_refs));

        let tbs = der_seq(&[
            &version,
            &serial_der,
            &sig_alg,
            &issuer,
            &validity,
            &subject,
            &spki,
            &extensions,
        ]);
        let sig = signer.sign(rng, &tbs).unwrap();
        let cert_bytes = der_seq(&[&tbs, &sig_alg, &der_bit_string(sig.as_ref())]);
        CertificateDer::from(cert_bytes)
    }

    fn der_tag(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 4);
        out.push(tag);
        let len = body.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else if len <= 0xff {
            out.push(0x81);
            out.push(u8::try_from(len).unwrap());
        } else {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn der_seq(items: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for item in items {
            body.extend_from_slice(item);
        }
        der_tag(0x30, &body)
    }

    fn der_explicit(idx: u8, inner: &[u8]) -> Vec<u8> {
        der_tag(0xa0 | idx, inner)
    }

    fn der_integer(val: &[u8]) -> Vec<u8> {
        der_tag(0x02, val)
    }

    fn der_oid(oid: &[u8]) -> Vec<u8> {
        der_tag(0x06, oid)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(0x00);
        body.extend_from_slice(bytes);
        der_tag(0x03, &body)
    }

    fn der_cn(cn: &str) -> Vec<u8> {
        let atv = der_seq(&[&der_oid(&[0x55, 0x04, 0x03]), &der_tag(0x0c, cn.as_bytes())]);
        let rdn = der_tag(0x31, &atv);
        der_seq(&[&rdn])
    }

    fn der_ext(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let oid_der = der_oid(oid);
        let oct = der_tag(0x04, value);
        if critical {
            let crit = der_tag(0x01, &[0xff]);
            der_seq(&[&oid_der, &crit, &oct])
        } else {
            der_seq(&[&oid_der, &oct])
        }
    }
}
