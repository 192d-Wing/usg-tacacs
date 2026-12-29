//! Tests of the EST provider against a small EST server on the loopback address.

use super::*;
use rcgen::{CertificateParams, CertificateSigningRequestParams, Issuer, KeyPair};
use rustls_pki_types::PrivateKeyDer;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use tempfile::TempDir;
use time::{Duration as Days, OffsetDateTime};

const CN: &str = "tacacs-01.example.mil";

/// What the test server issues: a usable certificate or one with a defect.
#[derive(Clone, Copy)]
enum Issued {
    Requested,
    Foreign,
    Expired,
    NotYetValid,
    ValidInSeconds,
}

struct TestCa {
    issuer: Issuer<'static, KeyPair>,
    pem: String,
    der: Vec<u8>,
}

impl TestCa {
    fn new() -> Self {
        Self::named("test CA", None)
    }

    fn named(name: &str, issuer: Option<&TestCa>) -> Self {
        let key = p384();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let cert = match issuer {
            Some(ca) => params.signed_by(&key, &ca.issuer).unwrap(),
            None => params.self_signed(&key).unwrap(),
        };
        Self {
            pem: cert.pem(),
            der: cert.der().to_vec(),
            issuer: Issuer::new(params, key),
        }
    }

    /// Certificate and key of a server, `age` days old and valid for `left` days more.
    fn pair(&self, name: &str, age: i64, left: i64) -> (String, KeyPair) {
        let key = p384();
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.not_before = OffsetDateTime::now_utc() - Days::days(age);
        params.not_after = OffsetDateTime::now_utc() + Days::days(left);
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        (cert.pem(), key)
    }

    fn issue(&self, csr_der: &[u8], issued: Issued) -> Vec<u8> {
        if matches!(issued, Issued::Foreign) {
            let (pem, _) = self.pair(CN, 0, 100);
            return CertificateDer::from_pem_slice(pem.as_bytes())
                .unwrap()
                .to_vec();
        }
        let mut csr = CertificateSigningRequestParams::from_der(&csr_der.into()).unwrap();
        let (start, end) = match issued {
            Issued::Expired => (-10, -1),
            Issued::NotYetValid => (1, 100),
            _ => (-1, 100),
        };
        csr.params.not_before = OffsetDateTime::now_utc() + Days::days(start);
        csr.params.not_after = OffsetDateTime::now_utc() + Days::days(end);
        if matches!(issued, Issued::ValidInSeconds) {
            csr.params.not_before = OffsetDateTime::now_utc() + Days::seconds(3);
        }
        csr.signed_by(&self.issuer).unwrap().der().to_vec()
    }
}

fn parse(pem: &str) -> Certificate {
    x509_cert::der::DecodePem::from_pem(pem).unwrap()
}

fn p384() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap()
}

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let [high, low] = u16::try_from(body.len()).unwrap().to_be_bytes();
    let head = match (high, low) {
        (0, 0..=0x7f) => vec![tag, low],
        (0, _) => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    [head, body].concat()
}

/// PKCS #7 message that only carries a certificate (RFC 7030 section 4.1.3).
fn certs_only(certificate: &[u8]) -> Vec<u8> {
    const SIGNED_DATA: &[u8] = &[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
    const DATA: &[u8] = &[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1];
    let signed = der(
        0x30,
        &[
            &[2, 1, 1],
            &der(0x31, &[]),
            &der(0x30, &[DATA]),
            &der(0xa0, &[certificate]),
            &der(0x31, &[]),
        ],
    );
    der(0x30, &[SIGNED_DATA, &der(0xa0, &[&signed])])
}

fn base64(data: &[u8]) -> String {
    let pem = pem_rfc7468::encode_string("X", pem_rfc7468::LineEnding::LF, data).unwrap();
    pem.lines().filter(|line| !line.starts_with('-')).collect()
}

fn unbase64(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    let pem = format!("-----BEGIN X-----\n{}\n-----END X-----\n", lines.join("\n"));
    pem_rfc7468::decode_vec(pem.as_bytes()).unwrap().1
}

#[derive(Clone)]
struct TestServer {
    url: String,
    ca: Arc<TestCa>,
    paths: Arc<Mutex<Vec<String>>>,
    csrs: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Replies to send instead of a certificate, the last one first.
    replies: Arc<Mutex<Vec<&'static str>>>,
}

/// Reply of an EST server that waits for a manual approval.
const PENDING: &str = "202 Accepted\r\nRetry-After: 0";

impl TestServer {
    fn start(issued: Issued) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ca = Arc::new(TestCa::new());
        let (cert, key) = ca.pair("127.0.0.1", 1, 100);
        let crypto = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(crypto)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let paths = Arc::new(Mutex::new(Vec::new()));
        let server = Self {
            url,
            ca,
            paths,
            csrs: Arc::default(),
            replies: Arc::default(),
        };
        let (tls, thread) = (Arc::new(tls), server.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                // A client that refuses the server certificate ends in an error here.
                let _ = thread.answer(stream, &tls, issued);
            }
        });
        server
    }

    fn paths(&self) -> Vec<String> {
        self.paths.lock().unwrap().clone()
    }

    fn config(&self, dir: &TempDir) -> EstConfig {
        let ca_file = dir.path().join("est-server-ca.pem");
        std::fs::write(&ca_file, &self.ca.pem).unwrap();
        EstConfig {
            server_url: self.url.clone(),
            server_ca_path: Some(ca_file),
            common_name: CN.to_owned(),
            cert_path: dir.path().join("server.crt"),
            key_path: dir.path().join("server.key"),
            ca_cert_path: dir.path().join("ca.crt"),
            ..EstConfig::default()
        }
    }

    /// Provider as after a restart, with a certificate of the given age on disk.
    async fn restarted(&self, dir: &TempDir, age: i64, left: i64) -> EstProvider {
        let config = self.config(dir);
        let (cert, key) = self.ca.pair(CN, age, left);
        std::fs::write(&config.cert_path, cert).unwrap();
        std::fs::write(&config.key_path, key.serialize_pem()).unwrap();
        let provider = EstProvider::new(config).await.unwrap();
        provider.bootstrap_enrollment().await.unwrap();
        provider
    }

    fn answer(
        &self,
        tcp: TcpStream,
        tls: &Arc<rustls::ServerConfig>,
        issued: Issued,
    ) -> std::io::Result<()> {
        let session = rustls::ServerConnection::new(tls.clone()).unwrap();
        let mut stream = BufReader::new(rustls::StreamOwned::new(session, tcp));
        let mut line = String::new();
        stream.read_line(&mut line)?;
        let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
        let mut length = 0;
        while !line.trim().is_empty() {
            line.clear();
            stream.read_line(&mut line)?;
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body)?;
        let mut other_reply = None;
        let certificate = if path.ends_with("cacerts") {
            self.ca.der.clone()
        } else {
            let csr = unbase64(std::str::from_utf8(&body).unwrap());
            self.csrs.lock().unwrap().push(csr.clone());
            other_reply = self.replies.lock().unwrap().pop();
            self.ca.issue(&csr, issued)
        };
        self.paths.lock().unwrap().push(path);
        let reply = base64(&certs_only(&certificate));
        let stream = stream.get_mut();
        if let Some(head) = other_reply {
            write!(
                stream,
                "HTTP/1.1 {head}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )?;
            stream.conn.send_close_notify();
            return stream.flush();
        }
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/pkcs7-mime; smime-type=certs-only\r\n\
         Content-Transfer-Encoding: base64\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        )?;
        stream.conn.send_close_notify();
        stream.flush()
    }
}

fn read_bundle(config: &EstConfig) -> Result<CertificateBundle> {
    let key = std::fs::read(&config.key_path)?;
    CertificateBundle::from_pem(std::fs::read(&config.cert_path)?, key.into(), None)
}

#[tokio::test]
async fn enrollment_uses_the_ca_label_and_stores_a_matching_pair() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let mut config = server.config(&dir);
    config.ca_label = Some("tacacs-ca".to_owned());
    let provider = EstProvider::new(config).await.unwrap();

    let bundle = provider.bootstrap_enrollment().await.unwrap();

    let stored = read_bundle(&provider.config).unwrap();
    assert_eq!(stored.serial_number, bundle.serial_number);
    assert_eq!(
        server.paths(),
        [
            "/.well-known/est/tacacs-ca/simpleenroll",
            "/.well-known/est/tacacs-ca/cacerts"
        ]
    );
}

#[tokio::test]
async fn a_certificate_from_disk_is_renewed_after_a_restart() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let provider = server.restarted(&dir, 71, 29).await;
    let before = read_bundle(&provider.config).unwrap();
    assert!(server.paths().is_empty(), "loading must not enroll");
    let mut changes = provider.subscribe();

    let renewed = provider.refresh().await.unwrap();

    assert_eq!(renewed.len(), 1);
    assert!(matches!(
        changes.try_recv(),
        Ok(SecretChange::TlsCertificates { .. })
    ));
    let after = read_bundle(&provider.config).unwrap();
    assert_ne!(after.serial_number, before.serial_number);
    assert_ne!(after.key_pem, before.key_pem);
    assert_eq!(server.paths()[0], "/.well-known/est/simplereenroll");
    // The new certificate is the current one, so nothing more is due.
    assert!(provider.refresh().await.unwrap().is_empty());
}

#[tokio::test]
async fn the_renewal_loop_checks_at_once_and_reports_the_change() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let provider = Arc::new(server.restarted(&dir, 71, 29).await);
    let mut changes = provider.subscribe();

    provider.start_renewal_loop();

    let change = tokio::time::timeout(Duration::from_secs(20), changes.recv()).await;
    assert!(matches!(
        change,
        Ok(Ok(SecretChange::TlsCertificates { .. }))
    ));
    provider.shutdown();
}

#[tokio::test]
async fn a_certificate_before_the_threshold_is_kept() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let provider = server.restarted(&dir, 69, 31).await;
    assert!(provider.refresh().await.unwrap().is_empty());
    assert!(server.paths().is_empty());
}

#[tokio::test]
async fn a_certificate_for_another_key_is_refused() {
    let server = TestServer::start(Issued::Foreign);
    let dir = TempDir::new().unwrap();
    let provider = EstProvider::new(server.config(&dir)).await.unwrap();
    let error = provider.bootstrap_enrollment().await.unwrap_err();
    assert!(error.to_string().contains("public key"), "{error}");
    assert!(!provider.config.cert_path.exists());
    assert!(!provider.config.key_path.exists());

    let provider = server.restarted(&dir, 71, 29).await;
    let before = read_bundle(&provider.config).unwrap();
    let mut changes = provider.subscribe();
    assert!(provider.refresh().await.is_err());
    let after = read_bundle(&provider.config).unwrap();
    assert_eq!(after.serial_number, before.serial_number);
    assert!(changes.try_recv().is_err());
}

#[tokio::test]
async fn a_certificate_that_is_not_valid_now_is_refused() {
    for issued in [Issued::Expired, Issued::NotYetValid] {
        let server = TestServer::start(issued);
        let dir = TempDir::new().unwrap();
        let provider = server.restarted(&dir, 71, 29).await;
        let before = read_bundle(&provider.config).unwrap();
        let error = provider.refresh().await.unwrap_err();
        assert!(error.to_string().contains("not valid now"), "{error}");
        let after = read_bundle(&provider.config).unwrap();
        assert_eq!(after.serial_number, before.serial_number);
    }
}

#[tokio::test]
async fn a_ca_clock_that_is_slightly_ahead_only_delays_the_certificate() {
    let server = TestServer::start(Issued::ValidInSeconds);
    let dir = TempDir::new().unwrap();
    let provider = server.restarted(&dir, 71, 29).await;
    assert_eq!(provider.refresh().await.unwrap().len(), 1);
    let stored = read_bundle(&provider.config).unwrap();
    assert!(stored.lifetime().is_valid_now());
}

/// The start of the server must not depend on the clean-up.
#[tokio::test]
async fn a_leftover_that_cannot_be_removed_does_not_stop_the_start() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let config = server.config(&dir);
    std::fs::create_dir(dir.path().join("server.key.new")).unwrap();
    let (cert, key) = server.ca.pair(CN, 1, 99);
    std::fs::write(&config.cert_path, cert).unwrap();
    std::fs::write(&config.key_path, key.serialize_pem()).unwrap();
    let provider = EstProvider::new(config).await.unwrap();
    provider.bootstrap_enrollment().await.unwrap();
}

/// A CA with a new key can keep its name.
#[test]
fn the_intermediate_with_the_right_key_is_chosen() {
    let root = TestCa::named("root", None);
    let old = TestCa::named("issuing", Some(&root));
    let new = TestCa::named("issuing", Some(&root));
    let key = p384();
    let mut params = CertificateParams::new(vec![CN.to_owned()]).unwrap();
    params.use_authority_key_identifier_extension = true;
    let leaf = params.signed_by(&key, &new.issuer).unwrap().pem();
    let others = [&old, &new].map(|ca| parse(&ca.pem));
    let chain = chain_pem(&parse(&leaf), &others).unwrap();
    assert_eq!(
        Certificate::load_pem_chain(&chain).unwrap(),
        [parse(&leaf), parse(&new.pem)]
    );
}

#[test]
fn intermediates_follow_the_certificate_in_order_and_without_the_root() {
    let root = TestCa::named("root", None);
    let middle = TestCa::named("middle", Some(&root));
    let issuing = TestCa::named("issuing", Some(&middle));
    let (leaf, _) = issuing.pair(CN, 1, 99);
    let others = [&root, &middle, &issuing].map(|ca| parse(&ca.pem));

    let chain = String::from_utf8(chain_pem(&parse(&leaf), &others).unwrap()).unwrap();

    let expected = [&leaf, &issuing.pem, &middle.pem].map(|pem| parse(pem));
    let stored = Certificate::load_pem_chain(chain.as_bytes()).unwrap();
    assert_eq!(stored, expected);
}

#[tokio::test]
async fn the_renewal_check_loads_files_that_the_start_could_not_load() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let config = server.config(&dir);
    let (cert, key) = server.ca.pair(CN, 71, 29);
    std::fs::write(&config.cert_path, "incomplete").unwrap();
    std::fs::write(&config.key_path, key.serialize_pem()).unwrap();
    let provider = EstProvider::new(config).await.unwrap();
    assert!(provider.bootstrap_enrollment().await.is_err());

    std::fs::write(&provider.config.cert_path, cert).unwrap();
    assert_eq!(provider.refresh().await.unwrap().len(), 1);
}

#[tokio::test]
async fn no_certificate_is_requested_when_the_files_cannot_be_written() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let mut config = server.config(&dir);
    config.ca_cert_path = dir.path().join("missing").join("ca.crt");
    let provider = EstProvider::new(config).await.unwrap();
    assert!(provider.bootstrap_enrollment().await.is_err());
    assert!(server.paths().is_empty());
}

#[tokio::test]
async fn a_pair_on_disk_that_does_not_match_is_refused_and_kept() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let config = server.config(&dir);
    let (cert, _) = server.ca.pair(CN, 1, 99);
    let other_key = p384().serialize_pem();
    std::fs::write(&config.cert_path, &cert).unwrap();
    std::fs::write(&config.key_path, &other_key).unwrap();

    let provider = EstProvider::new(config).await.unwrap();
    let error = format!("{:#}", provider.bootstrap_enrollment().await.unwrap_err());

    assert!(error.contains("does not belong"), "{error}");
    assert!(server.paths().is_empty());
    let kept = std::fs::read_to_string(&provider.config.key_path).unwrap();
    assert_eq!(kept, other_key);
}

#[tokio::test]
async fn only_the_configured_cas_are_trusted_for_the_est_server() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let config = server.config(&dir);
    let ca_file = config.server_ca_path.clone().unwrap();

    std::fs::write(&ca_file, TestCa::new().pem).unwrap();
    let provider = EstProvider::new(config.clone()).await.unwrap();
    assert!(provider.bootstrap_enrollment().await.is_err());
    assert!(server.paths().is_empty(), "no request may be sent");

    // The right CA counts at any place in the file.
    std::fs::write(&ca_file, TestCa::new().pem + &server.ca.pem).unwrap();
    let provider = EstProvider::new(config).await.unwrap();
    provider.bootstrap_enrollment().await.unwrap();
}

#[tokio::test]
async fn an_unusable_server_ca_file_is_an_error() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = TempDir::new().unwrap();
    let ca_file = dir.path().join("cas.pem");
    let config = EstConfig {
        server_url: "https://est.example.mil".to_owned(),
        server_ca_path: Some(ca_file.clone()),
        ..EstConfig::default()
    };
    assert!(EstProvider::new(config.clone()).await.is_err(), "missing");
    let too_many = TestCa::new().pem.repeat(MAX_SERVER_CAS + 1);
    for content in ["", "not PEM", too_many.as_str()] {
        std::fs::write(&ca_file, content).unwrap();
        assert!(EstProvider::new(config.clone()).await.is_err());
    }
}

#[test]
fn settings_that_break_renewal_or_the_request_path_are_refused() {
    let with = |change: fn(&mut EstConfig)| {
        let mut config = EstConfig::default();
        change(&mut config);
        validate_config(&config)
    };
    assert!(with(|_| ()).is_ok());
    assert!(with(|c| c.ca_label = Some("ca-1".into())).is_ok());
    assert!(with(|c| c.renewal_threshold_percent = 0).is_err());
    assert!(with(|c| c.renewal_threshold_percent = 100).is_err());
    assert!(with(|c| c.renewal_check_interval_secs = 0).is_err());
    assert!(with(|c| c.server_ca_path = Some(c.ca_cert_path.clone())).is_err());
    assert!(with(|c| c.key_path = c.cert_path.clone()).is_err());
    assert!(with(|c| c.ca_label = Some(String::new())).is_err());
    assert!(with(|c| c.ca_label = Some("..".into())).is_err());
    assert!(with(|c| c.ca_label = Some("a/../b".into())).is_err());
}

/// `EstClient` 3.0.0 and later: credentials never leave over plain HTTP.
#[tokio::test]
async fn est_provider_refuses_a_server_url_without_https() {
    let provider = |url: &str| {
        EstProvider::new(EstConfig {
            server_url: url.to_owned(),
            ..EstConfig::default()
        })
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    assert!(provider("http://est.example.mil").await.is_err());
    assert!(provider("https://est.example.mil").await.is_ok());
    let error = provider("https://user:pass-1@est.example.mil").await.err();
    let error = format!("{:#}", error.unwrap());
    assert!(!error.contains("pass-1"), "{error}");
}

fn names(csr: &[u8]) -> (String, Vec<rcgen::SanType>) {
    let request = x509_cert::request::CertReq::from_der(csr).unwrap();
    let params = CertificateSigningRequestParams::from_der(&csr.into()).unwrap();
    let names = params.params.subject_alt_names;
    (request.info.subject.to_string(), names)
}

/// Fails also if the signature of the request is wrong.
#[test]
fn a_new_request_has_a_p384_key_and_the_common_name_as_alternative_name() {
    let request = |name: &str| {
        Request::enrollment(&EstConfig {
            common_name: name.to_owned(),
            ..EstConfig::default()
        })
        .unwrap()
    };
    let new = request(CN);
    let key = KeyPair::from_pem(std::str::from_utf8(&new.key_pem).unwrap()).unwrap();
    assert!(key.is_compatible(&rcgen::PKCS_ECDSA_P384_SHA384));
    let dns = rcgen::SanType::DnsName(CN.try_into().unwrap());
    assert_eq!(names(&new.csr_der), (format!("CN={CN}"), vec![dns]));
    let address = rcgen::SanType::IpAddress("192.0.2.1".parse().unwrap());
    assert_eq!(names(&request("192.0.2.1").csr_der).1, [address]);
    assert!(names(&request("TACACS server 1").csr_der).1.is_empty());
}

/// RFC 7030 section 4.2.2.
#[tokio::test]
async fn a_renewal_requests_the_names_of_the_current_certificate() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let config = server.config(&dir);
    let key = p384();
    let alternative_names = vec![CN.to_owned(), "aaa.example.mil".to_owned()];
    let mut params = CertificateParams::new(alternative_names).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    for (kind, value) in [
        (rcgen::DnType::OrganizationName, "Set by the CA"),
        (rcgen::DnType::CommonName, CN),
    ] {
        params.distinguished_name.push(kind, value);
    }
    params.not_before = OffsetDateTime::now_utc() - Days::days(71);
    params.not_after = OffsetDateTime::now_utc() + Days::days(29);
    let expected = params.subject_alt_names.clone();
    let cert = params.signed_by(&key, &server.ca.issuer).unwrap().pem();
    std::fs::write(&config.cert_path, &cert).unwrap();
    std::fs::write(&config.key_path, key.serialize_pem()).unwrap();

    let provider = EstProvider::new(config).await.unwrap();
    provider.bootstrap_enrollment().await.unwrap();
    assert_eq!(provider.refresh().await.unwrap().len(), 1);

    let subject = parse(&cert).tbs_certificate().subject().to_string();
    assert_eq!(names(&server.csrs.lock().unwrap()[0]), (subject, expected));
    assert_eq!(server.paths()[0], "/.well-known/est/simplereenroll");
}

#[tokio::test]
async fn another_common_name_leads_to_a_new_enrollment() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let mut provider = server.restarted(&dir, 71, 29).await;
    provider.config.common_name = "tacacs-02.example.mil".to_owned();
    assert_eq!(provider.refresh().await.unwrap().len(), 1);
    assert_eq!(server.paths()[0], "/.well-known/est/simpleenroll");
    assert!(
        names(&server.csrs.lock().unwrap()[0])
            .0
            .contains("tacacs-02")
    );
}

#[tokio::test]
async fn a_pending_enrollment_is_collected_with_the_same_request() {
    let server = TestServer::start(Issued::Requested);
    server.replies.lock().unwrap().extend([PENDING, PENDING]);
    let dir = TempDir::new().unwrap();
    let provider = EstProvider::new(server.config(&dir)).await.unwrap();
    provider.bootstrap_enrollment().await.unwrap();

    let csrs = server.csrs.lock().unwrap().clone();
    assert_eq!(csrs.len(), 3);
    assert!(csrs.iter().all(|csr| *csr == csrs[0]));
    assert!(read_bundle(&provider.config).is_ok());
    assert!(!dir.path().join("server.key.pending").exists());
}

#[tokio::test]
async fn a_pending_renewal_survives_a_restart_and_keeps_its_key_private() {
    let server = TestServer::start(Issued::Requested);
    server.replies.lock().unwrap().push(PENDING);
    let dir = TempDir::new().unwrap();
    let provider = server.restarted(&dir, 71, 29).await;
    assert!(provider.refresh().await.unwrap().is_empty());
    assert!(provider.refresh().await.unwrap().is_empty(), "too early");
    assert_eq!(server.paths().len(), 1);
    let pending = dir.path().join("server.key.pending");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&pending).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let restarted = EstProvider::new(provider.config.clone()).await.unwrap();
    restarted.bootstrap_enrollment().await.unwrap();
    assert_eq!(restarted.refresh().await.unwrap().len(), 1);

    let csrs = server.csrs.lock().unwrap().clone();
    assert_eq!(csrs[0], csrs[1]);
    assert!(read_bundle(&restarted.config).is_ok());
    assert!(!pending.exists());
}

/// Renewal whose request is pending, with the server ready to be asked again.
async fn pending_renewal(server: &TestServer, dir: &TempDir, next: &'static str) -> EstProvider {
    server.replies.lock().unwrap().extend([next, PENDING]);
    let provider = server.restarted(dir, 71, 29).await;
    assert!(provider.refresh().await.unwrap().is_empty());
    *provider.retry_at.lock().await = None;
    provider
}

/// Make the pending request older than the limit.
fn make_old(pending: &Path) {
    let time = std::time::SystemTime::now() - MAX_PENDING_AGE - Duration::from_secs(60);
    let file = std::fs::File::options().write(true).open(pending).unwrap();
    file.set_modified(time).unwrap();
}

#[tokio::test]
async fn a_pending_request_is_kept_unless_the_server_refuses_it() {
    for (reply, old, kept) in [
        ("503 Busy", false, true),
        ("403 Forbidden", false, true),
        ("400 Bad Request", false, false),
        ("403 Forbidden", true, false),
        ("404 Not Found", true, false),
        ("401 Unauthorized", true, true),
    ] {
        let server = TestServer::start(Issued::Requested);
        let dir = TempDir::new().unwrap();
        let provider = pending_renewal(&server, &dir, reply).await;
        let pending = dir.path().join("server.key.pending");
        if old {
            make_old(&pending);
        }
        assert!(provider.refresh().await.is_err());
        assert_eq!(pending.exists(), kept, "{reply} {old}");
        assert_eq!(provider.refresh().await.unwrap().len(), 1);
        let csrs = server.csrs.lock().unwrap().clone();
        assert_eq!(csrs[1] == csrs[2], kept, "{reply} {old}");
    }
}

/// An approval can take longer than the limit.
#[tokio::test]
async fn the_age_of_a_pending_request_counts_from_the_last_pending_answer() {
    let server = TestServer::start(Issued::Requested);
    server.replies.lock().unwrap().push("503 Busy");
    let dir = TempDir::new().unwrap();
    let provider = pending_renewal(&server, &dir, PENDING).await;
    let pending = dir.path().join("server.key.pending");
    make_old(&pending);
    assert!(provider.refresh().await.unwrap().is_empty());
    *provider.retry_at.lock().await = None;
    assert!(provider.refresh().await.is_err());
    assert!(pending.exists());
}

/// Nothing was sent, so the EST server can still approve the request.
#[tokio::test]
async fn a_local_error_keeps_the_pending_request() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let mut provider = pending_renewal(&server, &dir, PENDING).await;
    let pending = dir.path().join("server.key.pending");
    make_old(&pending);
    provider.config.username = Some("user".to_owned());
    provider.config.password_file = Some(dir.path().join("absent"));
    assert!(provider.refresh().await.is_err());
    assert!(pending.exists());
}

#[tokio::test]
async fn a_pending_answer_without_a_usable_time_keeps_the_request() {
    for reply in [
        "202 Accepted",
        "202 Accepted\r\nRetry-After: soon",
        "202 Accepted\r\nRetry-After: Wed, 21 Oct 2015 07:28:00 GMT",
    ] {
        let server = TestServer::start(Issued::Requested);
        server.replies.lock().unwrap().push(reply);
        let dir = TempDir::new().unwrap();
        let provider = server.restarted(&dir, 71, 29).await;
        assert!(provider.refresh().await.unwrap().is_empty(), "{reply}");
        assert!(dir.path().join("server.key.pending").exists(), "{reply}");
    }
}

#[tokio::test]
async fn a_very_long_retry_time_is_limited() {
    let server = TestServer::start(Issued::Requested);
    let reply = "202 Accepted\r\nRetry-After: 315360000";
    server.replies.lock().unwrap().push(reply);
    let dir = TempDir::new().unwrap();
    let provider = server.restarted(&dir, 71, 29).await;
    assert!(provider.refresh().await.unwrap().is_empty());
    let retry_at = provider.retry_at.lock().await.unwrap();
    assert!(retry_at <= Instant::now() + MAX_POLL_PAUSE);
}

#[tokio::test]
async fn the_start_removes_key_copies_that_a_crash_left_behind() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let provider = pending_renewal(&server, &dir, PENDING).await;
    let pending = dir.path().join("server.key.pending");
    let staged = dir.path().join("server.key.pending.new");
    let copy = std::fs::read(&pending).unwrap();
    std::fs::write(&staged, &copy).unwrap();
    let restarted = EstProvider::new(provider.config.clone()).await.unwrap();
    restarted.bootstrap_enrollment().await.unwrap();
    assert!(!staged.exists());
    assert!(pending.exists(), "its key is not in use yet");

    // As if the server had stopped between storing the pair and removing the request.
    server.replies.lock().unwrap().clear();
    assert_eq!(restarted.refresh().await.unwrap().len(), 1);
    std::fs::write(&pending, &copy).unwrap();
    let restarted = EstProvider::new(provider.config.clone()).await.unwrap();
    restarted.bootstrap_enrollment().await.unwrap();
    assert!(!pending.exists());
}

#[tokio::test]
async fn an_empty_password_file_is_refused() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), " \n").unwrap();
    let config = EstConfig {
        password_file: Some(file.path().to_owned()),
        ..EstConfig::default()
    };
    assert!(read_password(&config).await.is_err());
}

/// The client certificate can be the one that EST renews.
#[tokio::test]
async fn the_client_identity_is_read_for_each_request() {
    let server = TestServer::start(Issued::Requested);
    let dir = TempDir::new().unwrap();
    let mut provider = server.restarted(&dir, 71, 29).await;
    let path = dir.path().join("client.pem");
    provider.config.client_cert_path = Some(path.clone());
    provider.config.client_key_path = Some(provider.config.key_path.clone());
    assert!(provider.refresh().await.is_err(), "no client certificate");
    assert!(server.paths().is_empty());
    std::fs::copy(&provider.config.cert_path, &path).unwrap();
    assert_eq!(provider.refresh().await.unwrap().len(), 1);
}
