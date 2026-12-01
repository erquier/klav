//! `klavd` on a system without a supported transport: it never serves
//! (fail closed).

use crate::config::Config;

/// Refuses: the transport and the protections are not built for this
/// system.
pub async fn serve(
    _config: Config,
    _stop: impl std::future::Future<Output = ()>,
) -> Result<(), String> {
    Err("klavd is not available on Windows yet: its protections are not built".into())
}

/// Nothing to set up where `klavd` never serves.
pub fn forbid_same_user_debuggers() -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use klav_client::Home;

    use super::*;
    use crate::config::{Config, SYNC_AFTER};

    #[tokio::test]
    async fn klavd_refuses_to_serve() {
        let dir = tempfile::tempdir().expect("temp dir");
        let config = Config {
            home: Home::at(dir.path()),
            idle_lock: Duration::from_secs(60),
            touch_id: false,
            sync_after: SYNC_AFTER,
            build: None,
        };
        let error = serve(config, std::future::pending())
            .await
            .expect_err("must refuse");
        assert!(error.contains("not available on Windows"), "{error}");
        assert_eq!(
            std::fs::read_dir(dir.path()).expect("read").count(),
            0,
            "nothing is left behind"
        );
    }
}
