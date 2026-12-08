use std::net::SocketAddr;
use std::time::Duration;

use ldapgate::{Directory, DirectoryError, LdapConfig, LdapDirectory};
use tempfile::TempDir;
use yamldap::{Config as YamlConfig, Server, ServerHandle};

struct MockLdap {
    handle: ServerHandle,
    _dir: TempDir,
    url: String,
}

impl MockLdap {
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("directory.yaml");
        std::fs::write(&path, DIRECTORY).unwrap();
        let config =
            YamlConfig::new(&path).with_bind_address(SocketAddr::from(([127, 0, 0, 1], 0)));
        let server = Server::new(config).await.unwrap();
        let handle = server.start().await.unwrap();
        let url = format!("ldap://{}", handle.local_addr());
        Self {
            handle,
            _dir: dir,
            url,
        }
    }
}

const DIRECTORY: &str = r#"
directory:
  base_dn: "dc=example,dc=com"
entries:
  - dn: "dc=example,dc=com"
    objectClass: ["top", "domain"]
    dc: "example"
  - dn: "cn=svc-app,dc=example,dc=com"
    objectClass: ["top", "person", "inetOrgPerson"]
    cn: "svc-app"
    sn: "Service"
    userPassword: "service-password"
  - dn: "ou=users,dc=example,dc=com"
    objectClass: ["top", "organizationalUnit"]
    ou: "users"
  - dn: "uid=alice,ou=users,dc=example,dc=com"
    objectClass: ["top", "person", "inetOrgPerson"]
    uid: "alice"
    cn: "Alice Example"
    displayName: "Alice Example"
    sn: "Example"
    userPassword: "alice-secret"
  - dn: "uid=bob,ou=users,dc=example,dc=com"
    objectClass: ["top", "person", "inetOrgPerson"]
    uid: "bob"
    cn: "Bob Example"
    sn: "Example"
    userPassword: "bob-secret"
  - dn: "cn=app-users,dc=example,dc=com"
    objectClass: ["top", "groupOfNames"]
    cn: "app-users"
    member: ["uid=alice,ou=users,dc=example,dc=com"]
"#;

fn config(url: &str) -> LdapConfig {
    serde_norway::from_str(&format!(
        r#"
url: {url}
bind_dn: "cn=svc-app,dc=example,dc=com"
bind_password: "service-password"
base_dn: "dc=example,dc=com"
user_filter: "(uid={{username}})"
group_dn: "cn=app-users,dc=example,dc=com"
timeout: 5
block_plaintext_ldap: false
pool_size: 2
"#
    ))
    .unwrap()
}

fn directory(server: &MockLdap) -> LdapDirectory {
    LdapDirectory::new(config(&server.url)).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticates_against_a_real_directory_and_checks_groups() {
    let server = MockLdap::start().await;
    let directory = directory(&server);
    let user = directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap();
    assert_eq!(user.username, "alice");
    assert_eq!(user.display_name.as_deref(), Some("Alice Example"));
    assert!(user.dn.as_deref().unwrap().contains("uid=alice"));

    let user = directory
        .authenticate("ALICE", "alice-secret")
        .await
        .unwrap();
    assert_eq!(user.username, "alice");

    assert!(matches!(
        directory.authenticate("alice", "wrong").await,
        Err(DirectoryError::InvalidCredentials)
    ));
    assert!(matches!(
        directory.authenticate("missing", "alice-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
    assert!(matches!(
        directory.authenticate("bob", "bob-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowlist_blocks_before_the_directory() {
    let server = MockLdap::start().await;
    let mut config = config(&server.url);
    config.group_dn = None;
    config.allowed_users = vec!["alice".to_string()];
    let directory = LdapDirectory::new(config).unwrap();
    directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap();
    assert!(matches!(
        directory.authenticate("bob", "bob-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_allowlist_can_change_without_a_restart() {
    let server = MockLdap::start().await;
    let mut config = config(&server.url);
    config.group_dn = None;
    config.allowed_users = vec!["alice".to_string()];
    let directory = LdapDirectory::new(config).unwrap();
    directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap();
    assert!(matches!(
        directory.authenticate("bob", "bob-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));

    directory
        .replace_allowed_users(&["bob".to_string()])
        .unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
    directory.authenticate("bob", "bob-secret").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ambiguous_filter_is_rejected() {
    let server = MockLdap::start().await;
    let mut config = config(&server.url);
    config.group_dn = None;
    config.allowed_users = vec!["alice".to_string()];
    config.user_filter = "(|(uid={username})(uid=*))".to_string();
    let directory = LdapDirectory::new(config).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_input_and_missing_groups_are_rejected() {
    let server = MockLdap::start().await;
    let directory = directory(&server);
    assert!(matches!(
        directory.authenticate("", "secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
    assert!(matches!(
        directory.authenticate("alice", "").await,
        Err(DirectoryError::InvalidCredentials)
    ));
    let mut config = config(&server.url);
    config.group_dn = Some("cn=missing,dc=example,dc=com".to_string());
    let directory = LdapDirectory::new(config).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_configuration_errors_are_reported() {
    let mut ldap = config("ldaps://127.0.0.1:636");
    ldap.tls_ca_cert_file = Some(std::path::PathBuf::from("/definitely/missing.pem"));
    assert!(matches!(
        LdapDirectory::new(ldap),
        Err(DirectoryError::Configuration(_))
    ));
    let mut ldap = config("ldaps://127.0.0.1:636");
    ldap.tls_validate = "NONE".to_string();
    ldap.block_tls_verify_none = false;
    assert!(LdapDirectory::new(ldap).is_ok());

    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("client.pem");
    std::fs::write(&cert, b"not a certificate").unwrap();
    let mut ldap = config("ldaps://127.0.0.1:636");
    ldap.tls_client_cert_file = Some(cert.clone());
    assert!(matches!(
        LdapDirectory::new(ldap),
        Err(DirectoryError::Configuration(_))
    ));

    let ca = dir.path().join("ca.pem");
    std::fs::write(
        &ca,
        b"-----BEGIN CERTIFICATE-----\nnotbase64!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let mut ldap = config("ldaps://127.0.0.1:636");
    ldap.tls_ca_cert_file = Some(ca);
    assert!(matches!(
        LdapDirectory::new(ldap),
        Err(DirectoryError::Configuration(_))
    ));

    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
    let mut ldap = config("ldaps://localhost:636");
    ldap.tls_ca_cert_file = Some(cert_path.clone());
    ldap.tls_client_cert_file = Some(cert_path);
    ldap.tls_client_key_file = Some(key_path);
    assert!(LdapDirectory::new(ldap).is_ok());

    let mut ldap = config("ldaps://localhost:636");
    ldap.tls_client_cert_file = Some(dir.path().join("cert.pem"));
    ldap.tls_client_key_file = Some(dir.path().join("cert.pem"));
    assert!(matches!(
        LdapDirectory::new(ldap),
        Err(DirectoryError::Configuration(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_referral_connection_is_rejected() {
    let referral =
        ReferralServer::start("ldap://127.0.0.1:1/ou=users,dc=example,dc=com".to_string()).await;
    let mut ldap = config(&referral.url);
    ldap.follow_referrals = true;
    ldap.referral_allowed_hosts = vec!["127.0.0.1".to_string()];
    ldap.group_dn = None;
    ldap.allowed_users = vec!["alice".to_string()];
    let directory = LdapDirectory::new(ldap).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_directory_is_reported_as_unavailable() {
    let server = MockLdap::start().await;
    let directory = directory(&server);
    directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap();
    server.handle.shutdown().await.unwrap();
    let error = directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap_err();
    assert!(matches!(error, DirectoryError::Unavailable(_)), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_logins_share_the_bounded_pool() {
    let server = MockLdap::start().await;
    let directory = std::sync::Arc::new(directory(&server));
    let tasks = (0..8)
        .map(|_| {
            let directory = directory.clone();
            tokio::spawn(async move { directory.authenticate("alice", "alice-secret").await })
        })
        .collect::<Vec<_>>();
    for task in tasks {
        let user = task.await.unwrap().unwrap();
        assert_eq!(user.username, "alice");
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
}

struct ReferralServer {
    url: String,
}

impl ReferralServer {
    async fn start(referral_url: String) -> Self {
        Self::start_with_options(referral_url, false, false, false, false).await
    }

    async fn start_with_failure(referral_url: String, fail_first_search: bool) -> Self {
        Self::start_with_options(referral_url, fail_first_search, false, false, false).await
    }

    async fn start_with_options(
        referral_url: String,
        fail_first_search: bool,
        fail_all_searches: bool,
        fail_user_bind: bool,
        fail_service_bind: bool,
    ) -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let searches = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let binds = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let referral = referral_url.clone();
                let searches = searches.clone();
                let binds = binds.clone();
                tokio::spawn(async move {
                    loop {
                        let Some((tag, body)) = read_ldap_message(&mut stream).await else {
                            break;
                        };
                        if tag != 0x30 {
                            break;
                        }
                        let Some(message_id) = ldap_message_id(&body) else {
                            break;
                        };
                        let Some(operation) = ldap_operation_tag(&body) else {
                            break;
                        };
                        match operation {
                            0x60 => {
                                let bind_number =
                                    binds.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                                let failed =
                                    fail_service_bind || (fail_user_bind && bind_number > 1);
                                let rc = if failed { 0x32 } else { 0x00 };
                                let response = ldap_response(
                                    message_id,
                                    0x61,
                                    &[0x0a, 0x01, rc, 0x04, 0x00, 0x04, 0x00],
                                );
                                if stream.write_all(&response).await.is_err() {
                                    break;
                                }
                            }
                            0x63 => {
                                let search_number =
                                    searches.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                                if fail_all_searches || (fail_first_search && search_number == 1) {
                                    let failed = ldap_response(
                                        message_id,
                                        0x65,
                                        &[0x0a, 0x01, 0x32, 0x04, 0x00, 0x04, 0x00],
                                    );
                                    if stream.write_all(&failed).await.is_err() {
                                        break;
                                    }
                                    continue;
                                }
                                let reference = tlv(0x73, &tlv(0x04, referral.as_bytes()));
                                let response = ldap_message(message_id, &reference);
                                if stream.write_all(&response).await.is_err() {
                                    break;
                                }
                                let done = ldap_response(
                                    message_id,
                                    0x65,
                                    &[0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00],
                                );
                                if stream.write_all(&done).await.is_err() {
                                    break;
                                }
                            }
                            0x42 => break,
                            _ => {}
                        }
                    }
                });
            }
        });
        Self {
            url: format!("ldap://{address}"),
        }
    }
}

async fn read_ldap_message(stream: &mut tokio::net::TcpStream) -> Option<(u8, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let mut header = [0_u8; 2];
    stream.read_exact(&mut header).await.ok()?;
    let tag = header[0];
    let mut length = header[1] as usize;
    if header[1] & 0x80 != 0 {
        let count = (header[1] & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let mut bytes = vec![0_u8; count];
        stream.read_exact(&mut bytes).await.ok()?;
        length = bytes
            .iter()
            .fold(0_usize, |value, byte| (value << 8) | *byte as usize);
    }
    let mut body = vec![0_u8; length];
    stream.read_exact(&mut body).await.ok()?;
    Some((tag, body))
}

fn ldap_message_id(body: &[u8]) -> Option<u64> {
    if body.first() != Some(&0x02) {
        return None;
    }
    let (length, start) = ldap_length(body, 1)?;
    let bytes = body.get(start..start + length)?;
    Some(
        bytes
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | *byte as u64),
    )
}

fn ldap_operation_tag(body: &[u8]) -> Option<u8> {
    if body.first() != Some(&0x02) {
        return None;
    }
    let (length, start) = ldap_length(body, 1)?;
    body.get(start + length).copied()
}

fn ldap_response(message_id: u64, operation: u8, contents: &[u8]) -> Vec<u8> {
    ldap_message(message_id, &tlv(operation, contents))
}

fn ldap_message(message_id: u64, operation: &[u8]) -> Vec<u8> {
    let mut integer = Vec::new();
    let mut value = message_id;
    loop {
        integer.insert(0, (value & 0xff) as u8);
        value >>= 8;
        if value == 0 {
            break;
        }
    }
    if integer.first().is_some_and(|byte| byte & 0x80 != 0) {
        integer.insert(0, 0);
    }
    let mut body = tlv(0x02, &integer);
    body.extend_from_slice(operation);
    tlv(0x30, &body)
}

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut output = vec![tag];
    output.extend(encode_ldap_length(contents.len()));
    output.extend_from_slice(contents);
    output
}

fn encode_ldap_length(length: usize) -> Vec<u8> {
    if length < 0x80 {
        return vec![length as u8];
    }
    let bytes = length.to_be_bytes();
    let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(7);
    let significant = &bytes[first..];
    let mut output = vec![0x80 | significant.len() as u8];
    output.extend_from_slice(significant);
    output
}

fn ldap_length(body: &[u8], offset: usize) -> Option<(usize, usize)> {
    let first = *body.get(offset)? as usize;
    if first & 0x80 == 0 {
        return Some((first, offset + 1));
    }
    let count = first & 0x7f;
    if count == 0 || count > 4 {
        return None;
    }
    let bytes = body.get(offset + 1..offset + 1 + count)?;
    let length = bytes
        .iter()
        .fold(0_usize, |value, byte| (value << 8) | *byte as usize);
    Some((length, offset + 1 + count))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follows_an_allowed_referral() {
    let server = MockLdap::start().await;
    let referral =
        ReferralServer::start(format!("{}/ou=users,dc=example,dc=com", server.url)).await;
    let mut config = config(&referral.url);
    config.follow_referrals = true;
    config.referral_allowed_hosts = vec!["127.0.0.1".to_string()];
    config.group_dn = None;
    config.allowed_users = vec!["alice".to_string()];
    let directory = LdapDirectory::new(config).unwrap();
    let user = directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap();
    assert_eq!(user.username, "alice");
    assert!(user.dn.as_deref().unwrap().contains("uid=alice"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retries_a_failed_search_once() {
    let server = MockLdap::start().await;
    let referral =
        ReferralServer::start_with_failure(format!("{}/dc=example,dc=com", server.url), true).await;
    let mut ldap = config(&referral.url);
    ldap.follow_referrals = true;
    ldap.referral_allowed_hosts = vec!["127.0.0.1".to_string()];
    ldap.group_dn = None;
    ldap.allowed_users = vec!["alice".to_string()];
    let directory = LdapDirectory::new(ldap).unwrap();
    let user = directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap();
    assert_eq!(user.username, "alice");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reports_bind_failures_and_repeated_search_failures() {
    let server = MockLdap::start().await;
    let referral = ReferralServer::start_with_options(
        format!("{}/dc=example,dc=com", server.url),
        false,
        false,
        false,
        true,
    )
    .await;
    let mut ldap = config(&referral.url);
    ldap.group_dn = None;
    ldap.allowed_users = vec!["alice".to_string()];
    let directory = LdapDirectory::new(ldap).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::Unavailable(_))
    ));

    let referral = ReferralServer::start_with_options(
        format!("{}/dc=example,dc=com", server.url),
        false,
        false,
        true,
        false,
    )
    .await;
    let mut ldap = config(&referral.url);
    ldap.follow_referrals = true;
    ldap.referral_allowed_hosts = vec!["127.0.0.1".to_string()];
    ldap.group_dn = None;
    ldap.allowed_users = vec!["alice".to_string()];
    let directory = LdapDirectory::new(ldap).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::Unavailable(_))
    ));

    let referral = ReferralServer::start_with_options(
        format!("{}/dc=example,dc=com", server.url),
        false,
        true,
        false,
        false,
    )
    .await;
    let mut ldap = config(&referral.url);
    ldap.group_dn = None;
    ldap.allowed_users = vec!["alice".to_string()];
    let directory = LdapDirectory::new(ldap).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::Unavailable(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follows_a_group_referral() {
    let server = MockLdap::start().await;
    let referral = ReferralServer::start(format!("{}/dc=example,dc=com", server.url)).await;
    let mut ldap = config(&referral.url);
    ldap.follow_referrals = true;
    ldap.referral_allowed_hosts = vec!["127.0.0.1".to_string()];
    ldap.allowed_users = vec!["alice".to_string()];
    let directory = LdapDirectory::new(ldap).unwrap();
    let user = directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap();
    assert_eq!(user.username, "alice");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_a_referral_outside_the_allowlist() {
    let server = MockLdap::start().await;
    let host = server
        .url
        .strip_prefix("ldap://")
        .unwrap()
        .split(':')
        .next()
        .unwrap();
    let referral = ReferralServer::start(format!(
        "ldap://localhost:{}/ou=users,dc=example,dc=com",
        server.url.rsplit(':').next().unwrap()
    ))
    .await;
    assert_eq!(host, "127.0.0.1");
    let mut config = config(&referral.url);
    config.follow_referrals = true;
    config.referral_allowed_hosts = vec!["127.0.0.1".to_string()];
    config.group_dn = None;
    config.allowed_users = vec!["alice".to_string()];
    let directory = LdapDirectory::new(config).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
}

use tokio::io::AsyncWriteExt;

#[derive(Clone)]
struct ScriptedEntry {
    dn: String,
    attributes: Vec<(String, Vec<String>)>,
}

impl ScriptedEntry {
    fn new(dn: &str, attributes: &[(&str, &[&str])]) -> Self {
        Self {
            dn: dn.to_string(),
            attributes: attributes
                .iter()
                .map(|(name, values)| {
                    (
                        (*name).to_string(),
                        values.iter().map(|value| (*value).to_string()).collect(),
                    )
                })
                .collect(),
        }
    }
}

enum Reply {
    Entries(Vec<ScriptedEntry>),
    Empty,
    Referral(String),
    Error(u8),
    Drop,
}

struct ScriptedLdap {
    url: String,
}

impl ScriptedLdap {
    async fn start(replies: Vec<Reply>) -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let replies = std::sync::Arc::new(tokio::sync::Mutex::new(
            std::collections::VecDeque::from(replies),
        ));
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let replies = replies.clone();
                tokio::spawn(async move {
                    loop {
                        let Some((tag, body)) = read_ldap_message(&mut stream).await else {
                            break;
                        };
                        if tag != 0x30 {
                            break;
                        }
                        let Some(message_id) = ldap_message_id(&body) else {
                            break;
                        };
                        let Some(operation) = ldap_operation_tag(&body) else {
                            break;
                        };
                        match operation {
                            0x60 => {
                                let response = ldap_response(
                                    message_id,
                                    0x61,
                                    &[0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00],
                                );
                                if stream.write_all(&response).await.is_err() {
                                    break;
                                }
                            }
                            0x63 => {
                                let reply =
                                    replies.lock().await.pop_front().unwrap_or(Reply::Empty);
                                let mut messages = Vec::new();
                                match reply {
                                    Reply::Entries(entries) => {
                                        for entry in entries {
                                            messages.push(scripted_entry(message_id, &entry));
                                        }
                                        messages.push(ldap_response(
                                            message_id,
                                            0x65,
                                            &[0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00],
                                        ));
                                    }
                                    Reply::Empty => messages.push(ldap_response(
                                        message_id,
                                        0x65,
                                        &[0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00],
                                    )),
                                    Reply::Referral(url) => {
                                        messages.push(ldap_message(
                                            message_id,
                                            &tlv(0x73, &tlv(0x04, url.as_bytes())),
                                        ));
                                        messages.push(ldap_response(
                                            message_id,
                                            0x65,
                                            &[0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00],
                                        ));
                                    }
                                    Reply::Error(rc) => messages.push(ldap_response(
                                        message_id,
                                        0x65,
                                        &[0x0a, 0x01, rc, 0x04, 0x00, 0x04, 0x00],
                                    )),
                                    Reply::Drop => break,
                                }
                                let mut failed = false;
                                for message in messages {
                                    if stream.write_all(&message).await.is_err() {
                                        failed = true;
                                        break;
                                    }
                                }
                                if failed {
                                    break;
                                }
                            }
                            0x42 => break,
                            _ => {}
                        }
                    }
                });
            }
        });
        Self {
            url: format!("ldap://{address}"),
        }
    }
}

fn scripted_entry(message_id: u64, entry: &ScriptedEntry) -> Vec<u8> {
    let mut attributes = Vec::new();
    for (name, values) in &entry.attributes {
        let mut encoded = tlv(0x04, name.as_bytes());
        let mut values_tlv = Vec::new();
        for value in values {
            values_tlv.extend(tlv(0x04, value.as_bytes()));
        }
        encoded.extend(tlv(0x31, &values_tlv));
        attributes.extend(tlv(0x30, &encoded));
    }
    let mut contents = tlv(0x04, entry.dn.as_bytes());
    contents.extend(tlv(0x30, &attributes));
    ldap_response(message_id, 0x64, &contents)
}

fn alice_entry() -> ScriptedEntry {
    ScriptedEntry::new(
        "uid=alice,ou=users,dc=example,dc=com",
        &[
            ("cn", &["Alice Example"]),
            ("displayName", &["Alice Example"]),
            ("memberOf", &["cn=app-users,dc=example,dc=com"]),
        ],
    )
}

fn scripted_config(url: &str) -> LdapConfig {
    let mut config = config(url);
    config.group_dn = None;
    config.allowed_users = vec!["alice".to_string()];
    config.pool_size = 2;
    config
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn search_transport_failures_are_retried_and_reported() {
    let server = ScriptedLdap::start(vec![Reply::Drop, Reply::Drop]).await;
    let directory = LdapDirectory::new(scripted_config(&server.url)).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::Unavailable(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ambiguous_search_warns_and_rejects() {
    let bob = ScriptedEntry::new(
        "uid=bob,ou=users,dc=example,dc=com",
        &[("cn", &["Bob Example"])],
    );
    let server = ScriptedLdap::start(vec![Reply::Entries(vec![alice_entry(), bob])]).await;
    let directory = LdapDirectory::new(scripted_config(&server.url)).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_group_search_reports_unavailable() {
    let server = ScriptedLdap::start(vec![
        Reply::Entries(vec![alice_entry()]),
        Reply::Error(0x52),
    ])
    .await;
    let mut config = scripted_config(&server.url);
    config.group_dn = Some("cn=app-users,dc=example,dc=com".to_string());
    let directory = LdapDirectory::new(config).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::Unavailable(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_group_entry_is_not_a_membership() {
    let server = ScriptedLdap::start(vec![
        Reply::Entries(vec![alice_entry()]),
        Reply::Error(32),
        Reply::Error(34),
    ])
    .await;
    let mut config = scripted_config(&server.url);
    config.group_dn = Some("cn=app-users,dc=example,dc=com".to_string());
    let directory = LdapDirectory::new(config).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fallback_group_search_accepts_unique_member() {
    let group = ScriptedEntry::new(
        "cn=app-users,dc=example,dc=com",
        &[("uniqueMember", &["uid=alice,ou=users,dc=example,dc=com"])],
    );
    let server = ScriptedLdap::start(vec![
        Reply::Entries(vec![alice_entry()]),
        Reply::Empty,
        Reply::Entries(vec![group]),
    ])
    .await;
    let mut config = scripted_config(&server.url);
    config.group_dn = Some("cn=app-users,dc=example,dc=com".to_string());
    config.follow_referrals = true;
    config.referral_allowed_hosts = vec!["127.0.0.1".to_string()];
    let directory = LdapDirectory::new(config).unwrap();
    let user = directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap();
    assert_eq!(user.username, "alice");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_referral_can_supply_the_membership_entry() {
    let target = ScriptedLdap::start(vec![Reply::Entries(vec![ScriptedEntry::new(
        "cn=app-users,dc=example,dc=com",
        &[("member", &["uid=alice,ou=users,dc=example,dc=com"])],
    )])])
    .await;
    let server = ScriptedLdap::start(vec![
        Reply::Entries(vec![alice_entry()]),
        Reply::Referral("ldap://not-allowed.invalid/dc=example,dc=com".to_string()),
        Reply::Referral(format!("{}/cn=app-users,dc=example,dc=com", target.url)),
    ])
    .await;
    let mut config = scripted_config(&server.url);
    config.group_dn = Some("cn=app-users,dc=example,dc=com".to_string());
    config.follow_referrals = true;
    config.referral_allowed_hosts = vec!["127.0.0.1".to_string()];
    let directory = LdapDirectory::new(config).unwrap();
    let user = directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap();
    assert_eq!(user.username, "alice");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_idle_connection_is_replaced() {
    let server = MockLdap::start().await;
    let mut config = config(&server.url);
    config.group_dn = None;
    config.allowed_users = vec!["alice".to_string()];
    config.pool_keepalive = 0;
    let directory = LdapDirectory::new(config).unwrap();
    directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_credentials_are_rejected_before_searching() {
    let server = MockLdap::start().await;
    let directory = LdapDirectory::new(scripted_config(&server.url)).unwrap();
    assert!(matches!(
        directory.authenticate(&"a".repeat(257), "secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
    assert!(matches!(
        directory.authenticate("alice", &"p".repeat(1025)).await,
        Err(DirectoryError::InvalidCredentials)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_fallback_referral_still_rejects() {
    let server = ScriptedLdap::start(vec![
        Reply::Entries(vec![alice_entry()]),
        Reply::Empty,
        Reply::Referral("ldap://not-allowed.invalid/dc=example,dc=com".to_string()),
    ])
    .await;
    let mut config = scripted_config(&server.url);
    config.group_dn = Some("cn=app-users,dc=example,dc=com".to_string());
    config.follow_referrals = true;
    config.referral_allowed_hosts = vec!["127.0.0.1".to_string()];
    let directory = LdapDirectory::new(config).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_group_search_reports_unavailable() {
    let server = ScriptedLdap::start(vec![Reply::Entries(vec![alice_entry()]), Reply::Drop]).await;
    let mut config = scripted_config(&server.url);
    config.group_dn = Some("cn=app-users,dc=example,dc=com".to_string());
    let directory = LdapDirectory::new(config).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::Unavailable(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_referral_search_that_drops_is_ignored() {
    let target = ScriptedLdap::start(vec![Reply::Drop]).await;
    let server = ScriptedLdap::start(vec![
        Reply::Entries(vec![alice_entry()]),
        Reply::Referral(format!("{}/dc=example,dc=com", target.url)),
    ])
    .await;
    let mut config = scripted_config(&server.url);
    config.group_dn = Some("cn=app-users,dc=example,dc=com".to_string());
    config.follow_referrals = true;
    config.referral_allowed_hosts = vec!["127.0.0.1".to_string()];
    let directory = LdapDirectory::new(config).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_referral_search_with_an_error_is_ignored() {
    let target = ScriptedLdap::start(vec![Reply::Error(32)]).await;
    let server = ScriptedLdap::start(vec![
        Reply::Entries(vec![alice_entry()]),
        Reply::Referral(format!("{}/dc=example,dc=com", target.url)),
    ])
    .await;
    let mut config = scripted_config(&server.url);
    config.group_dn = Some("cn=app-users,dc=example,dc=com".to_string());
    config.follow_referrals = true;
    config.referral_allowed_hosts = vec!["127.0.0.1".to_string()];
    let directory = LdapDirectory::new(config).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::InvalidCredentials)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_fallback_group_search_reports_unavailable() {
    let server = ScriptedLdap::start(vec![
        Reply::Entries(vec![alice_entry()]),
        Reply::Empty,
        Reply::Drop,
    ])
    .await;
    let mut config = scripted_config(&server.url);
    config.group_dn = Some("cn=app-users,dc=example,dc=com".to_string());
    let directory = LdapDirectory::new(config).unwrap();
    assert!(matches!(
        directory.authenticate("alice", "alice-secret").await,
        Err(DirectoryError::Unavailable(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fallback_group_referral_supplies_membership() {
    let target = ScriptedLdap::start(vec![Reply::Entries(vec![ScriptedEntry::new(
        "cn=app-users,dc=example,dc=com",
        &[("member", &["uid=alice,ou=users,dc=example,dc=com"])],
    )])])
    .await;
    let server = ScriptedLdap::start(vec![
        Reply::Entries(vec![alice_entry()]),
        Reply::Empty,
        Reply::Referral(format!("{}/cn=app-users,dc=example,dc=com", target.url)),
    ])
    .await;
    let mut config = scripted_config(&server.url);
    config.group_dn = Some("cn=app-users,dc=example,dc=com".to_string());
    config.follow_referrals = true;
    config.referral_allowed_hosts = vec!["127.0.0.1".to_string()];
    let directory = LdapDirectory::new(config).unwrap();
    let user = directory
        .authenticate("alice", "alice-secret")
        .await
        .unwrap();
    assert_eq!(user.username, "alice");
}
