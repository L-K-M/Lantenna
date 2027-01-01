//! Lightweight "is there a newer release on GitHub?" check.
//!
//! Mirrors the in-app update notice used by the sibling apps: it only *tells* the user
//! a newer version exists and links them to the GitHub release page — it never
//! downloads or installs anything (no Tauri updater plugin). The check runs in Rust so
//! it needs no CSP/`connect-src` changes and no extra dependency (reuses `reqwest`).
//!
//! To reuse in another app, copy this file, set `OWNER`/`REPO`, register
//! `updates::check_for_update` in the Tauri `invoke_handler`, and add the frontend
//! `updateChecker.ts` + `UpdateNotice.svelte`.

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// The GitHub repository whose releases are checked.
const OWNER: &str = "L-K-M";
const REPO: &str = "Lantenna";
/// A release payload is only a few kilobytes; cap it so a slow or hostile
/// response cannot hold memory or the request open.
const MAX_RELEASE_BYTES: usize = 512 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The page opened from an update notice. GitHub redirects it if the
/// repository has moved, so a moved repository does not hide updates.
const RELEASES_URL: &str = "https://github.com/L-K-M/Lantenna/releases";

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    body: Option<String>,
    #[serde(default)]
    draft: bool,
}

/// What the frontend needs to show the notice. `None` from the command means "no newer
/// release" (or the check couldn't run); the UI then shows nothing.
#[derive(Serialize)]
pub struct UpdateInfo {
    pub version: String,
    pub url: String,
    pub notes: Option<String>,
}

/// Queries the repo's latest published release and returns it only when it's newer than
/// the running app (`CARGO_PKG_VERSION`, kept in step with the release tag by
/// `scripts/release.sh`). A missing release or any network/parse failure is reported as
/// an error string; the frontend treats failures as "nothing to show".
#[tauri::command]
pub async fn check_self_update() -> Result<Option<UpdateInfo>, String> {
    let endpoint = format!("https://api.github.com/repos/{OWNER}/{REPO}/releases/latest");
    let client = reqwest::Client::builder()
        // GitHub's API requires a User-Agent.
        .user_agent(concat!(
            env!("CARGO_PKG_NAME"),
            "/",
            env!("CARGO_PKG_VERSION")
        ))
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .map_err(|e| e.to_string())?;

    let response = client
        .get(endpoint)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None); // the repo has no published release yet
    }
    if !response.status().is_success() {
        return Err(format!(
            "GitHub returned HTTP {}",
            response.status().as_u16()
        ));
    }

    let body = read_limited_body(response, MAX_RELEASE_BYTES).await?;
    let release: GitHubRelease = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    if release.draft {
        return Ok(None);
    }

    if is_newer(&release.tag_name, env!("CARGO_PKG_VERSION")) {
        Ok(Some(UpdateInfo {
            version: normalize(&release.tag_name),
            url: RELEASES_URL.to_string(),
            notes: release.body.filter(|b| !b.trim().is_empty()),
        }))
    } else {
        Ok(None)
    }
}

async fn read_limited_body(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(length) = response.content_length() {
        if length > max_bytes as u64 {
            return Err("The release response is too large".to_string());
        }
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err("The release response is too large".to_string());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// True only for Lantenna's own release pages over HTTPS, so a release
/// payload or direct invoke cannot make the app open an arbitrary site.
fn parse_release_url(url: &str) -> Option<reqwest::Url> {
    if url
        .chars()
        .any(|character| character.is_ascii_control() || character.is_whitespace())
    {
        return None;
    }
    let parsed = reqwest::Url::parse(url).ok()?;
    if parsed.scheme() != "https" || parsed.host_str() != Some("github.com") {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let root = format!("/{OWNER}/{REPO}/releases");
    let allowed_path = parsed.path() == root
        || parsed
            .path()
            .strip_prefix(&root)
            .is_some_and(|rest| rest.starts_with('/'));
    allowed_path.then_some(parsed)
}

/// Opens a release page in the user's default browser. Restricted to HTTPS
/// pages of this repository's releases. Bundled here so this update feature
/// is a self-contained drop-in (no dependency on the app's own URL-opener
/// command).
#[tauri::command]
pub fn open_release_url(url: String) -> Result<(), String> {
    let parsed = parse_release_url(&url)
        .ok_or_else(|| "Only Lantenna release pages on GitHub may be opened".to_string())?;
    open::that(parsed.as_str())
        .map_err(|e| e.to_string())
        .map(|_| ())
}

/// Drops a leading `v`/`V` (Git tags) leaving the bare version.
fn normalize(version: &str) -> String {
    version.trim_start_matches(['v', 'V']).to_string()
}

/// Numeric, component-wise "is `latest` a higher version than `current`?" — so `1.10`
/// beats `1.9`, `1.2` equals `1.2.0`, and any `-pre`/`+build` suffix is ignored.
fn is_newer(latest: &str, current: &str) -> bool {
    fn parts(v: &str) -> Vec<u64> {
        normalize(v)
            .split(['-', '+'])
            .next()
            .unwrap_or("")
            .split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    }
    let (a, b) = (parts(latest), parts(current));
    for i in 0..a.len().max(b.len()) {
        let (l, r) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if l != r {
            return l > r;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{is_newer, parse_release_url, RELEASES_URL};

    #[test]
    fn only_repository_release_pages_are_allowed() {
        assert!(
            parse_release_url("https://github.com/L-K-M/Lantenna/releases/tag/v1.1.0").is_some()
        );
        assert!(parse_release_url(RELEASES_URL).is_some());
        assert!(parse_release_url("https://github.com/someone/else/releases/tag/v1.1.0").is_none());
        assert!(
            parse_release_url("https://evil.example/L-K-M/Lantenna/releases/tag/v1.1.0").is_none()
        );
        assert!(
            parse_release_url("http://github.com/L-K-M/Lantenna/releases/tag/v1.1.0").is_none()
        );
        assert!(parse_release_url("file:///etc/passwd").is_none());
        assert!(
            parse_release_url("https://github.com/L-K-M/Lantenna/releases/../../other").is_none()
        );
        assert!(
            parse_release_url("https://user@github.com/L-K-M/Lantenna/releases/tag/v1.1.0")
                .is_none()
        );
        assert!(
            parse_release_url("https://github.com/L-K-M/Lantenna/releases\t/tag/v1.1.0").is_none()
        );
        assert!(parse_release_url("https://github.com/L-K-M/Lantenna/releases\n").is_none());
    }

    #[test]
    fn compares_versions_numerically() {
        assert!(is_newer("v1.10.0", "1.9.0"));
        assert!(is_newer("0.2.0", "0.1.0"));
        assert!(is_newer("1.0.1", "1.0.0"));
        assert!(!is_newer("1.2", "1.2.0")); // equal
        assert!(!is_newer("1.0.0", "1.0.0"));
        assert!(!is_newer("0.9.0", "1.0.0"));
    }
}
