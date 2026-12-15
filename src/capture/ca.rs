//! Certificate authority trusted by the phone, with one leaf certificate per intercepted host.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use base64::engine::general_purpose::STANDARD;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::crypto::ring::sign;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

/// A certificate authority that caches issued certificates by hostname. Its `Debug` output
/// omits keys, while satisfying rustls's trait requirement.
#[derive(Debug)]
pub struct CertificateAuthority {
    cert: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    leaves: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl CertificateAuthority {
    pub fn generate() -> Result<Self> {
        let mut params = CertificateParams::new(vec![])?;
        params
            .distinguished_name
            .push(DnType::CommonName, "capture-proxy CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
        ];
        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        Self::load(cert.der(), &key.serialize_der())
    }

    /// Restores a certificate authority from [`Self::cert_der`] and [`Self::key_der`].
    pub fn load(cert: &[u8], key: &[u8]) -> Result<Self> {
        let cert = CertificateDer::from(cert.to_vec());
        let key = KeyPair::try_from(&PrivateKeyDer::Pkcs8(key.into()))?;
        Ok(Self {
            issuer: Issuer::from_ca_cert_der(&cert, key)?,
            cert,
            leaves: Mutex::default(),
        })
    }

    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert
    }

    /// The CA key in PKCS#8 DER.
    #[must_use]
    pub fn key_der(&self) -> Vec<u8> {
        self.issuer.key().serialize_der()
    }

    /// The CA certificate in PEM format for installation on the phone.
    #[must_use]
    pub fn pem(&self) -> String {
        use base64::Engine;

        let encoded = STANDARD.encode(&self.cert);
        let lines: Vec<_> = encoded
            .as_bytes()
            .chunks(64)
            .map(String::from_utf8_lossy)
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
    }

    /// Returns the certificate for `host`, issuing it on first use.
    fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        let mut leaves = self.leaves.lock().expect("the leaf cache lock");
        if let Some(leaf) = leaves.get(host) {
            return Ok(Arc::clone(leaf));
        }
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.to_owned()])?;
        params.distinguished_name.push(DnType::CommonName, host);
        let cert = params.signed_by(&key, &self.issuer)?;
        let signing = sign::any_supported_type(&PrivateKeyDer::Pkcs8(key.serialize_der().into()))?;
        let leaf = Arc::new(CertifiedKey::new(vec![cert.der().clone()], signing));
        leaves.insert(host.to_owned(), Arc::clone(&leaf));
        Ok(leaf)
    }
}

/// Atomically persists a CA private key with owner-only permissions. The temporary file is
/// created in the destination directory so replacement never crosses filesystems.
pub fn write_private_key(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path.parent().context("CA private key path has no parent")?;
    let name = path
        .file_name()
        .context("CA private key path has no filename")?;
    let temporary = parent.join(format!(
        ".{}.tmp-{}-{:?}",
        name.to_string_lossy(),
        std::process::id(),
        std::thread::current().id()
    ));
    let result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        restrict_private_key(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        replace_private_key(&temporary, path)?;
        restrict_private_key(path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result.with_context(|| format!("writing CA private key {}", path.display()))
}

#[cfg(not(windows))]
fn replace_private_key(temporary: &Path, path: &Path) -> Result<()> {
    std::fs::rename(temporary, path)?;
    Ok(())
}

#[cfg(windows)]
fn replace_private_key(temporary: &Path, path: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let from: Vec<u16> = temporary.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both paths are NUL terminated and remain alive for the call.
    if unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("replacing CA private key");
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_private_key(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(windows)]
fn restrict_private_key(path: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR,
    };

    // The current user's SID is substituted by Windows. Disable inherited and broad ACEs;
    // retain full control for that user, SYSTEM and Administrators only.
    let sddl: Vec<u16> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)\0"
        .encode_utf16()
        .collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `sddl` is NUL terminated and descriptor is a valid out pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("creating private-key ACL");
    }
    let result = (|| -> Result<()> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl = std::ptr::null_mut();
        // SAFETY: descriptor remains allocated for this closure and all outputs are valid.
        if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }
            == 0
            || present == 0
        {
            return Err(std::io::Error::last_os_error()).context("reading private-key ACL");
        }
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: path and DACL are valid for the duration of this call.
        let status = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32))
                .context("restricting private-key ACL");
        }
        Ok(())
    })();
    // SAFETY: descriptor was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(descriptor) };
    result
}

#[cfg(not(any(unix, windows)))]
fn restrict_private_key(_path: &Path) -> Result<()> {
    anyhow::bail!("secure CA private-key permissions are unsupported on this platform")
}

impl ResolvesServerCert for CertificateAuthority {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name()?.to_lowercase();
        self.leaf(&host)
            .inspect_err(|error| eprintln!("issuing a leaf for {host}: {error:#}"))
            .ok()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn private_key_replaces_an_existing_file_atomically() {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!(
                "cfsolve-ca-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("ca-key.der");
        super::write_private_key(&path, b"old").unwrap();
        super::write_private_key(&path, b"new-complete-key").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new-complete-key");
        std::fs::remove_dir_all(directory).unwrap();
    }
}
