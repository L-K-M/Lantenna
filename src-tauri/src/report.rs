use anyhow::{bail, Context, Result};
use chrono::Local;
use std::fs;
use std::path::Path;

/// A survey of a large network is still well under this; refuse anything
/// larger so a bad caller cannot fill the disk.
const MAX_REPORT_BYTES: usize = 5 * 1024 * 1024;

// Only the native chooser can supply a path. No filesystem permissions
// or arbitrary destination paths are exposed to the webview.
pub fn save_report(html: &str) -> Result<Option<String>> {
    validate_size(html)?;
    let stamp = Local::now().format("%Y-%m-%d-%H%M");
    let Some(path) = rfd::FileDialog::new()
        .set_title("Save Network Survey")
        .set_file_name(format!("Lantenna Network Survey {stamp}.html"))
        .add_filter("HTML", &["html", "htm"])
        .save_file()
    else {
        return Ok(None);
    };
    write_report_with(&path, html, |file, bytes| {
        use std::io::Write;
        file.write_all(bytes)
    })?;
    Ok(Some(path.to_string_lossy().into_owned()))
}

fn validate_size(html: &str) -> Result<()> {
    if html.len() > MAX_REPORT_BYTES {
        bail!("The network survey is too large to save");
    }
    Ok(())
}

fn write_report_with<F>(path: &Path, html: &str, write: F) -> Result<()>
where
    F: FnOnce(&mut fs::File, &[u8]) -> std::io::Result<()>,
{
    let mut file = fs::File::create_new(path).with_context(|| {
        format!(
            "Could not create {}. Choose a new file name in a writable folder.",
            path.display()
        )
    })?;
    let result = write(&mut file, html.as_bytes());
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(path);
        return Err(error).with_context(|| format!("Failed to write {}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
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
    fn writes_only_the_selected_file_and_never_overwrites() {
        use std::io::Write;
        let dir = temp_dir();
        fs::create_dir(&dir).unwrap();
        let path = dir.join("chosen.html");
        write_report_with(&path, "first", fs::File::write_all).unwrap();
        assert!(write_report_with(&path, "second", fs::File::write_all).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "first");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn removes_a_partial_report_when_writing_fails() {
        let dir = temp_dir();
        let html = "<!doctype html><title>Lantenna</title>";
        fs::create_dir(&dir).unwrap();
        let result = write_report_with(&dir.join("chosen.html"), html, |file, bytes| {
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
