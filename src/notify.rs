use std::process::{Command, Stdio};

/// Best-effort desktop notification helper.
///
/// Never panics, never returns an error, and never blocks hook execution on
/// environments where desktop notification binaries are absent or headless.
pub fn send_desktop_alert(enabled: bool, title: &str, message: &str) {
    if !enabled {
        return;
    }

    let _ = std::panic::catch_unwind(|| {
        dispatch_os_notification(title, message);
    });
}

#[cfg(target_os = "macos")]
fn dispatch_os_notification(title: &str, message: &str) {
    let esc_title = title.replace('\\', "\\\\").replace('"', "\\\"");
    let esc_msg = message.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!(
        "display notification \"{}\" with title \"{}\"",
        esc_msg, esc_title
    );
    let _ = Command::new("osascript")
        .args(["-e", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[cfg(target_os = "linux")]
fn dispatch_os_notification(title: &str, message: &str) {
    let _ = Command::new("notify-send")
        .args(["-u", "critical", title, message])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[cfg(target_os = "windows")]
fn dispatch_os_notification(title: &str, message: &str) {
    let esc_title = title.replace('\'', "''");
    let esc_msg = message.replace('\'', "''");
    let script = format!(
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; \
         $tpl = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
         $nodes = $tpl.GetElementsByTagName('text'); \
         $nodes.Item(0).AppendChild($tpl.CreateTextNode('{esc_title}')) > $null; \
         $nodes.Item(1).AppendChild($tpl.CreateTextNode('{esc_msg}')) > $null; \
         $toast = [Windows.UI.Notifications.ToastNotification]::new($tpl); \
         [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('VeriGuard').Show($toast)"
    );
    let _ = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn dispatch_os_notification(_title: &str, _message: &str) {}
