//! The emergency kit (spec §4.2). A plain-text rendering: PDF output is left
//! to graphical clients.

use std::path::Path;

use klav_core::crypto::secret_key::EmergencyKit;
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::error::{ClientError, ClientResult};

/// The kit as text. Contains the Secret Key: write it only to a private
/// file or the user's terminal, never to logs.
pub fn render(kit: &EmergencyKit) -> Zeroizing<String> {
    let secret = kit.secret_key().to_text();
    Zeroizing::new(format!(
        "KLAV EMERGENCY KIT\n\
         ===================\n\
         \n\
         Keep this somewhere safe (printed, or in a place only you can open).\n\
         You need it, together with your master password, to log in on a new\n\
         device. Nobody can recover your account without it, not even the\n\
         server operator.\n\
         \n\
         Server:     {server}\n\
         E-mail:     {email}\n\
         Account ID: {account}\n\
         Secret Key: {secret}\n\
         \n\
         Master password: ______________________________ (write it here if\n\
         you keep this kit offline)\n",
        server = kit.server_url,
        email = kit.email,
        account = kit.account_id,
        secret = secret.expose_secret(),
    ))
}

/// Writes the kit to a **new** file that only the owner can open (mode 0600
/// on Unix, an owner-only access list on Windows, set when the file is
/// created); never overwrites.
pub fn write_new(kit: &EmergencyKit, path: &Path) -> ClientResult<()> {
    use std::io::Write;
    let mut file = crate::home::create_private_new(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            ClientError::Invalid(format!("{} already exists", path.display()))
        } else {
            e.into()
        }
    })?;
    file.write_all(render(kit).as_bytes())?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use klav_core::crypto::secret_key::SecretKey;
    use klav_core::ids::AccountId;

    use super::*;

    fn kit() -> EmergencyKit {
        EmergencyKit::new(
            "ana@example.com".to_owned(),
            AccountId::generate(),
            "https://klav.example".to_owned(),
            SecretKey::generate(),
        )
    }

    #[test]
    fn write_new_never_overwrites_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Año nuevo ñandú").join("kit.txt");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let kit = kit();
        write_new(&kit, &path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            render(&kit).as_str()
        );
        match write_new(&kit, &path) {
            Err(ClientError::Invalid(message)) => {
                assert!(message.ends_with("already exists"), "{message}");
            }
            other => panic!("expected Invalid(already exists), got {other:?}"),
        }
    }

    /// P4: the kit holds the Secret Key, so on Windows nobody else may open it.
    #[cfg(windows)]
    #[test]
    fn write_new_leaves_a_file_only_the_owner_can_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kit.txt");
        write_new(&kit(), &path).unwrap();
        crate::home::check_private(&path).unwrap();
    }
}
