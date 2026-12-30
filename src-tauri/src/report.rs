use anyhow::{bail, Context, Result};
use chrono::Local;
use std::fs;
use std::path::{Path, PathBuf};

/// A survey of a large network is still well under this; refuse anything
/// larger so a bad caller cannot fill the disk.
const MAX_REPORT_BYTES: usize = 5 * 1024 * 1024;

/// Writes `html` as a printable network survey in the user's Downloads
/// folder and returns the path written. Outside a Flatpak it falls back to
/// the home folder when Downloads is unknown; inside one it does not,
/// because a sandbox without Downloads access has a private, discarded home
/// folder. Existing files are never overwritten: a second report in the same
/// minute gets a `-2`, `-3`, ... suffix.
pub fn save_report(html: &str) -> Result<String> {
    validate_size(html)?;

    let in_flatpak = Path::new("/.flatpak-info").exists();
    let dir = report_directory(dirs::download_dir(), dirs::home_dir(), in_flatpak)?;
    let stamp = Local::now().format("%Y-%m-%d-%H%M").to_string();
    let path = write_report(&dir, html, &stamp)?;
    Ok(path.to_string_lossy().into_owned())
}

fn report_directory(
    downloads: Option<PathBuf>,
    home: Option<PathBuf>,
    in_flatpak: bool,
) -> Result<PathBuf> {
    if let Some(downloads) = downloads {
        return Ok(downloads);
    }
    if in_flatpak {
        bail!("Lantenna is not allowed to write to the Downloads folder.");
    }
    home.context("Failed to find a Downloads or home folder")
}

fn validate_size(html: &str) -> Result<()> {
    if html.len() > MAX_REPORT_BYTES {
        bail!("The network survey is too large to save");
    }
    Ok(())
}

fn write_report(dir: &Path, html: &str, stamp: &str) -> Result<PathBuf> {
    write_report_with(dir, html, stamp, |file, bytes| {
        use std::io::Write;
        file.write_all(bytes)
    })
}

fn write_report_with<F>(dir: &Path, html: &str, stamp: &str, write: F) -> Result<PathBuf>
where
    F: Fn(&mut fs::File, &[u8]) -> std::io::Result<()>,
{
    fs::create_dir_all(dir).with_context(|| format!("Failed to create {}", dir.display()))?;

    for suffix in 1.. {
        let name = if suffix == 1 {
            format!("Lantenna Network Survey {stamp}.html")
        } else {
            format!("Lantenna Network Survey {stamp}-{suffix}.html")
        };
        let path = dir.join(name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                let result = write(&mut file, html.as_bytes());
                drop(file);
                if let Err(error) = result {
                    // A report that failed half way must not stay in
                    // Downloads looking like a complete file.
                    let _ = fs::remove_file(&path);
                    return Err(error)
                        .with_context(|| format!("Failed to write {}", path.display()));
                }
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("Failed to create {}", path.display()))
            }
        }
    }

    unreachable!("the suffix loop always returns or fails")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "lantenna-report-test-{}-{}",
            std::process::id(),
            stamp
        ))
    }

    #[test]
    fn chooses_downloads_or_home_and_refuses_home_in_a_flatpak() {
        let downloads = PathBuf::from("/home/person/Downloads");
        let home = PathBuf::from("/home/person");

        assert_eq!(
            report_directory(Some(downloads.clone()), Some(home.clone()), true).unwrap(),
            downloads
        );
        assert_eq!(
            report_directory(None, Some(home.clone()), false).unwrap(),
            home
        );
        assert_eq!(
            report_directory(None, Some(home.clone()), true)
                .unwrap_err()
                .to_string(),
            "Lantenna is not allowed to write to the Downloads folder."
        );
        assert_eq!(
            report_directory(None, None, false).unwrap_err().to_string(),
            "Failed to find a Downloads or home folder"
        );
    }

    #[test]
    fn writes_the_report_without_overwriting_earlier_ones() {
        let dir = temp_dir();
        let html = "<!doctype html><title>Lantenna</title>";
        let first = write_report(&dir, html, "2026-12-30-0653").expect("first report writes");
        let second = write_report(&dir, html, "2026-12-30-0653").expect("second report writes");

        assert_eq!(
            first.file_name().unwrap(),
            "Lantenna Network Survey 2026-12-30-0653.html"
        );
        assert_eq!(
            second.file_name().unwrap(),
            "Lantenna Network Survey 2026-12-30-0653-2.html"
        );
        assert_eq!(fs::read_to_string(&first).unwrap(), html);
        assert_eq!(fs::read_to_string(&second).unwrap(), html);

        fs::remove_dir_all(&dir).expect("temp dir removed");
    }

    #[test]
    fn removes_a_partial_report_when_writing_fails() {
        let dir = temp_dir();
        let html = "<!doctype html><title>Lantenna</title>";
        let result = write_report_with(&dir, html, "2026-12-30-0653", |file, bytes| {
            use std::io::Write;
            file.write_all(&bytes[..bytes.len() / 2])?;
            Err(std::io::Error::other("disk full"))
        });

        assert!(result.is_err());
        assert_eq!(
            fs::read_dir(&dir).expect("temp dir exists").count(),
            0,
            "no partial report may stay behind"
        );
        fs::remove_dir_all(&dir).expect("temp dir removed");
    }

    #[test]
    fn refuses_a_report_over_the_size_limit() {
        let html = "x".repeat(MAX_REPORT_BYTES + 1);
        assert!(validate_size(&html).is_err());
        assert!(validate_size(&"x".repeat(MAX_REPORT_BYTES)).is_ok());
    }
}
