//! Private, local-only client for the separately reviewed management identity
//! resolver. Called only for encrypted, opt-in direct negotiation.
//! A successful response proves only the existing login/device binding;
//! recipient authorization and verified endpoint/session evidence are separate.

#![cfg(unix)]

#[cfg(test)]
use hbb_common::tokio;
use hbb_common::tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::{timeout, Duration},
};
use serde::Deserialize;
use std::{fs, os::unix::fs::{FileTypeExt, PermissionsExt}, path::Path};

const MAX_REPLY: usize = 8192;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct P2pDeviceIdentity {
    pub(crate) user_id: u64,
    pub(crate) device_id: String,
    pub(crate) device_uuid: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum IdentityError {
    PrivateSocketRequired,
    InvalidToken,
    Unavailable,
    Rejected,
    Malformed,
    TimedOut,
}

fn check_private_socket(path: &Path) -> Result<(), IdentityError> {
    if !path.is_absolute() { return Err(IdentityError::PrivateSocketRequired); }
    let dir=path.parent().ok_or(IdentityError::PrivateSocketRequired)?;
    let resolved=dir.canonicalize().map_err(|_|IdentityError::PrivateSocketRequired)?;
    if resolved!=dir { return Err(IdentityError::PrivateSocketRequired); }
    let dm=fs::symlink_metadata(dir).map_err(|_|IdentityError::PrivateSocketRequired)?;
    let sm=fs::symlink_metadata(path).map_err(|_|IdentityError::PrivateSocketRequired)?;
    if !dm.is_dir() || dm.permissions().mode()&0o077!=0 || !sm.file_type().is_socket()
        || sm.permissions().mode()&0o077!=0
    {
        return Err(IdentityError::PrivateSocketRequired);
    }
    Ok(())
}

fn safe_token(token: &str) -> bool {
    !token.is_empty() && token.len()<=4096 &&
        token.bytes().all(|b| b.is_ascii_graphic())
}

fn parse_reply(raw:&[u8]) -> Result<P2pDeviceIdentity,IdentityError> {
    let split=raw.windows(4).position(|x|x==b"\r\n\r\n").ok_or(IdentityError::Malformed)?;
    let header=std::str::from_utf8(&raw[..split]).map_err(|_|IdentityError::Malformed)?;
    let mut lines=header.split("\r\n");
    let line=lines.next().ok_or(IdentityError::Malformed)?;
    let status=line.split_ascii_whitespace().nth(1).ok_or(IdentityError::Malformed)?;
    if status!="200" {return Err(IdentityError::Rejected);}
    // The bounded local Go handler sends a small fixed-length JSON response.
    // Do not follow redirects or accept transfer-encoded/unbounded payloads.
    let mut length=None;
    for l in lines {
        let (name,value)=l.split_once(':').ok_or(IdentityError::Malformed)?;
        if name.eq_ignore_ascii_case("transfer-encoding"){return Err(IdentityError::Malformed);}
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some(){return Err(IdentityError::Malformed);}
            length=Some(value.trim().parse::<usize>().map_err(|_|IdentityError::Malformed)?);
        }
    }
    let body=&raw[split+4..];
    if length!=Some(body.len()) || body.len()>4096{return Err(IdentityError::Malformed);}
    let identity: P2pDeviceIdentity=serde_json::from_slice(body).map_err(|_|IdentityError::Malformed)?;
    if identity.user_id==0 || identity.device_id.is_empty() || identity.device_id.len()>256
        || identity.device_uuid.is_empty() || identity.device_uuid.len()>256 {
        return Err(IdentityError::Malformed);
    }
    Ok(identity)
}

/// Send the stock client's existing token only to a configured private Unix
/// socket. Neither request nor credentials are logged. Fail closed on any
/// timeout, rejected identity, or invalid reply. This method does not grant
/// a network destination, endpoint proof, or direct access.
pub(crate) async fn resolve_local_identity(path:&Path,token:&str)->Result<P2pDeviceIdentity,IdentityError>{
    check_private_socket(path)?;
    if !safe_token(token){return Err(IdentityError::InvalidToken);}
    let result=timeout(Duration::from_secs(3),async{
        let mut stream=UnixStream::connect(path).await.map_err(|_|IdentityError::Unavailable)?;
        #[cfg(any(target_os="linux", target_os="macos"))]
        if stream.peer_cred().map_err(|_|IdentityError::PrivateSocketRequired)?.uid()
            != unsafe { hbb_common::libc::geteuid() } {
            return Err(IdentityError::PrivateSocketRequired);
        }
        let req=format!("POST /identity HTTP/1.1\r\nHost: local-private\r\nAuthorization: Bearer {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",token);
        stream.write_all(req.as_bytes()).await.map_err(|_|IdentityError::Unavailable)?;
        let mut raw=Vec::new();
        stream.take((MAX_REPLY+1) as u64).read_to_end(&mut raw).await.map_err(|_|IdentityError::Unavailable)?;
        if raw.len()>MAX_REPLY{return Err(IdentityError::Malformed);}
        parse_reply(&raw)
    }).await;
    result.map_err(|_|IdentityError::TimedOut)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::{Read, Write}, os::unix::{fs::DirBuilderExt,net::UnixListener},path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
    static NEXT:AtomicU64=AtomicU64::new(0);

    struct PrivateDir(PathBuf);
    impl PrivateDir {
        fn new()->Self{
            let path=std::env::temp_dir().canonicalize().unwrap()
                .join(format!("rd-p2p-identity-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::SeqCst)));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for PrivateDir {
        fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}
    }

    fn response(status:&str,body:&str)->Vec<u8>{
        format!("HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",status,body.len(),body).into_bytes()
    }

    #[test]
    fn strict_reply_parsing(){
        let body=r#"{"user_id":5,"device_id":"synthetic-device","device_uuid":"synthetic-uuid"}"#;
        let got=parse_reply(&response("200 OK",body)).unwrap();
        assert_eq!(got.user_id,5);
        assert_eq!(got.device_id,"synthetic-device");
        assert_eq!(parse_reply(&response("401 Unauthorized","")),Err(IdentityError::Rejected));
        assert_eq!(parse_reply(&response("200 OK","{}")),Err(IdentityError::Malformed));
        assert_eq!(parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n{}"),Err(IdentityError::Malformed));
        assert!(!safe_token("synthetic\r\ninvalid"));
        assert!(!safe_token("invalid token"));
    }

    #[tokio::test]
    async fn private_socket_identity_roundtrip(){
        let dir=PrivateDir::new();
        let path=dir.0.join("identity.sock");
        let listener=UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
        let server=std::thread::spawn(move||{
            let(mut stream,_)=listener.accept().unwrap();
            stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            let mut received=Vec::new();
            let mut b=[0u8;512];
            while !received.windows(4).any(|w|w==b"\r\n\r\n"){
                let n=stream.read(&mut b).unwrap();
                assert!(n>0);
                received.extend_from_slice(&b[..n]);
                assert!(received.len()<=4096);
            }
            assert!(String::from_utf8_lossy(&received).contains("Authorization: Bearer synthetic-test-only"));
            stream.write_all(&response("200 OK",r#"{"user_id":5,"device_id":"synthetic-device","device_uuid":"synthetic-uuid"}"#)).unwrap();
        });
        let got=resolve_local_identity(&path,"synthetic-test-only").await.unwrap();
        assert_eq!(got.device_uuid,"synthetic-uuid");
        server.join().unwrap();
    }

    #[test]
    fn ordinary_file_and_non_private_directory_denied(){
        let dir=PrivateDir::new();
        let path=dir.0.join("not-a-socket");
        fs::write(&path,b"synthetic").unwrap();
        assert_eq!(check_private_socket(&path),Err(IdentityError::PrivateSocketRequired));
        let path=dir.0.join("identity.sock");
        let _listener=UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path,fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(check_private_socket(&path),Err(IdentityError::PrivateSocketRequired));
    }
}
