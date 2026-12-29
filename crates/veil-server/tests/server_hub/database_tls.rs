//! Exercise the vendored driver's PostgreSQL TLS negotiation, including
//! the distinction between validating an issuer and matching a host name.
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use std::{path::Path, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn authority(name: &str, path: &Path) -> (CertificateParams, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    std::fs::write(path, params.self_signed(&key).unwrap().pem()).unwrap();
    (params, key)
}

enum Leaf {
    Valid,
    Expired,
    SelfSigned,
}

async fn query(mode: &str, leaf: Leaf, trust: &str) -> anyhow::Result<i64> {
    let dir = tempfile::tempdir().unwrap();
    let (ca, signer) = authority("Test CA", &dir.path().join("ca.pem"));
    authority("Wrong CA", &dir.path().join("wrong.pem"));
    std::fs::write(dir.path().join("empty.pem"), "").unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    if matches!(leaf, Leaf::Expired) {
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    }
    let cert = match leaf {
        Leaf::SelfSigned => params.self_signed(&key).unwrap(),
        _ => params.signed_by(&key, &Issuer::from_params(&ca, &signer)).unwrap(),
    };
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut url = reqwest::Url::parse(&std::env::var("VEIL_TEST_DATABASE_URL").unwrap()).unwrap();
    let database = url.socket_addrs(|| Some(5432)).unwrap();
    url.set_host(Some("127.0.0.1")).unwrap();
    url.set_port(Some(listener.local_addr().unwrap().port())).unwrap();
    url.query_pairs_mut().clear().append_pair("sslmode", mode)
        .append_pair("sslrootcert", dir.path().join(trust).to_str().unwrap());
    // Forward only after SSLRequest and a successful handshake. The positive
    // control must execute a real query through the same transport.
    let proxy = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 8];
        client.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47]);
        client.write_all(b"S").await.unwrap();
        if let Ok(mut tls) = acceptor.accept(client).await {
            let mut upstream = TcpStream::connect(&database[..]).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut tls, &mut upstream).await;
        }
    });
    let result = async {
        let db = veil_server::db::connect(url.as_str(), 1).await?;
        let value = sqlx::query_scalar("SELECT 1::BIGINT").fetch_one(&db).await?;
        db.close().await;
        Ok(value)
    }.await;
    proxy.abort();
    result
}

#[tokio::test]
async fn verify_ca_checks_the_chain_while_verify_full_also_checks_the_address() {
    assert_eq!(query("verify-ca", Leaf::Valid, "ca.pem").await.unwrap(), 1);
    for (mode, leaf, trust, expected) in [
        ("verify-full", Leaf::Valid, "ca.pem", "not valid for name"),
        ("verify-ca", Leaf::Valid, "wrong.pem", "UnknownIssuer"),
        ("verify-ca", Leaf::Expired, "ca.pem", "expired"),
        ("verify-ca", Leaf::SelfSigned, "ca.pem", "UnknownIssuer"),
        ("verify-ca", Leaf::Valid, "empty.pem", "no certificates"),
    ] {
        let err = query(mode, leaf, trust).await.unwrap_err();
        assert!(format!("{err:#}").contains(expected), "{mode} {trust}: {err:#}");
    }
}
