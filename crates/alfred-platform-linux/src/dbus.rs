//! D-Bus integrations for Linux: MPRIS media control and freedesktop desktop notifications.

use std::collections::HashMap;
use std::time::Duration;

use alfred_platform::{MediaAction, PlatformError};
use zbus::Connection;
use zbus::zvariant::Value;

const DBUS_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn session_bus_available() -> bool {
    std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
}

pub async fn media_control(action: MediaAction) -> Result<(), PlatformError> {
    tokio::time::timeout(DBUS_TIMEOUT, async move {
        let conn = Connection::session()
            .await
            .map_err(|e| PlatformError::ActionFailed(format!("D-Bus session error: {e}")))?;

        let dbus_proxy = zbus::fdo::DBusProxy::new(&conn)
            .await
            .map_err(|e| PlatformError::ActionFailed(format!("D-Bus proxy error: {e}")))?;
        let names = dbus_proxy
            .list_names()
            .await
            .map_err(|e| PlatformError::ActionFailed(format!("D-Bus ListNames error: {e}")))?;

        let player = names
            .into_iter()
            .find(|n| n.as_str().starts_with("org.mpris.MediaPlayer2."))
            .ok_or_else(|| {
                PlatformError::NotFound(
                    "no active MPRIS media player found on session D-Bus".to_string(),
                )
            })?;

        let method = match action {
            MediaAction::Play => "Play",
            MediaAction::Pause => "Pause",
            MediaAction::PlayPause => "PlayPause",
            MediaAction::Next => "Next",
            MediaAction::Previous => "Previous",
            MediaAction::Stop => "Stop",
        };

        conn.call_method(
            Some(player.as_str()),
            "/org/mpris/MediaPlayer2",
            Some("org.mpris.MediaPlayer2.Player"),
            method,
            &(),
        )
        .await
        .map_err(|e| PlatformError::ActionFailed(format!("MPRIS {method} failed: {e}")))?;

        Ok(())
    })
    .await
    .map_err(|_| PlatformError::ActionFailed("D-Bus MPRIS request timed out".to_string()))?
}

pub async fn send_notification(summary: &str, body: Option<&str>) -> Result<(), PlatformError> {
    let summary = summary.to_string();
    let body = body.unwrap_or("").to_string();

    tokio::time::timeout(DBUS_TIMEOUT, async move {
        let conn = Connection::session()
            .await
            .map_err(|e| PlatformError::ActionFailed(format!("D-Bus session error: {e}")))?;

        let actions: Vec<&str> = Vec::new();
        let hints: HashMap<&str, Value<'_>> = HashMap::new();

        conn.call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &("Alfred", 0u32, "", summary, body, actions, hints, 5000i32),
        )
        .await
        .map_err(|e| {
            PlatformError::ActionFailed(format!("org.freedesktop.Notifications.Notify failed: {e}"))
        })?;

        Ok(())
    })
    .await
    .map_err(|_| PlatformError::ActionFailed("D-Bus notification timed out".to_string()))?
}
