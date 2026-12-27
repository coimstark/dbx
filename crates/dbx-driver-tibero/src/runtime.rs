use serde::{Deserialize, Serialize};
use std::path::Path;

/// What to do when a connection asks for the vendor's client library and it cannot be used.
pub const VENDOR_CLIENT_GUIDANCE: &str =
    "Clear `Native Lib Dir`: the built-in client connects without the vendor's library.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TiberoRuntimeState {
    Ready,
    MissingNativeLibrary,
    InvalidEnvironment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TiberoRuntimeStatus {
    pub state: TiberoRuntimeState,
    pub platform: String,
    pub native_library: Option<String>,
    pub dsn_file: Option<String>,
    pub summary: String,
    pub guidance: String,
}

impl TiberoRuntimeStatus {
    pub fn is_ready(&self) -> bool {
        self.state == TiberoRuntimeState::Ready
    }
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

/// Checks the settings that name files, without loading anything. The built-in client needs none
/// of them; the vendor's library is used only by a connection that names its directory.
pub fn detect_runtime_status(
    config_native_lib_dir: Option<&str>,
    config_dsn_file: Option<&str>,
) -> TiberoRuntimeStatus {
    let dsn_file = non_empty(config_dsn_file).map(str::to_string).or_else(crate::dsn::inherited_dsn_file);
    let library = non_empty(config_native_lib_dir)
        .map(|directory| tibero::client::locate(Some(Path::new(directory))))
        .transpose();
    let missing_dsn = dsn_file.clone().filter(|file| !Path::new(file).is_file());
    let (state, summary, guidance) = match (&library, missing_dsn) {
        (Err(error), _) => {
            (TiberoRuntimeState::MissingNativeLibrary, format!("{error}."), VENDOR_CLIENT_GUIDANCE.to_string())
        }
        (Ok(_), Some(file)) => (
            TiberoRuntimeState::InvalidEnvironment,
            format!("The Tibero DSN file does not exist: {file}."),
            "Choose an existing tbdsn.tbr file, or leave the field empty to connect with host, port and database."
                .to_string(),
        ),
        (Ok(Some(library)), None) => {
            (TiberoRuntimeState::Ready, format!("Tibero client library: {}.", library.display()), String::new())
        }
        (Ok(None), None) => (
            TiberoRuntimeState::Ready,
            "Built-in Tibero client. Nothing has to be installed.".to_string(),
            String::new(),
        ),
    };
    TiberoRuntimeStatus {
        state,
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        native_library: library.ok().flatten().map(|path| path.display().to_string()),
        dsn_file,
        summary,
        guidance,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_names_what_is_missing() {
        assert!(detect_runtime_status(Some(" "), None).is_ready(), "the built-in client needs nothing");

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().to_str();
        let missing = detect_runtime_status(path, None);
        assert_eq!(missing.state, TiberoRuntimeState::MissingNativeLibrary);
        assert!(missing.summary.contains(path.unwrap()), "{}", missing.summary);

        // Only its presence is looked at here; the SDK checks the file when it loads it.
        for name in ["libtbcli.so", "libtbcli.dylib", "libtbcli.dll", "tbcli.dll"] {
            std::fs::write(directory.path().join(name), b"").unwrap();
        }
        assert_eq!(
            detect_runtime_status(path, Some("/no/such/tbdsn.tbr")).state,
            TiberoRuntimeState::InvalidEnvironment
        );
        let dsn = tempfile::NamedTempFile::new().unwrap();
        assert!(detect_runtime_status(path, dsn.path().to_str()).is_ready());
    }
}
