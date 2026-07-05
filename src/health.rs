//! Point-in-time health evaluation: healthy = recent handshake AND verified public IP.
//!
//! Continuous freshness tracking lives in the monitor; this module provides
//! the one-shot evaluation reused at boot (first transition to healthy).

use std::time::Duration;

use crate::state::{self, SharedState};
use crate::wireguard;

/// Updates the IP cache as a side effect.
pub async fn evaluate(state: &SharedState, stale: Duration) -> bool {
    let fresh = matches!(
        wireguard::last_handshake_age().await,
        Ok(Some(age)) if age < stale
    );
    if !fresh {
        return false;
    }
    if let Some(ip) = state::fetch_public_ip().await {
        state.store_ip(ip).await;
        true
    } else {
        false
    }
}
