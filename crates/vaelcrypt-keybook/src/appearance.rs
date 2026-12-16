//! Shared WCAG contrast and zero-cyan color validation, [`TerminalTheme`],
//! and atomic non-secret [`AppearanceFile`] storage.

use std::{
    fmt, fs,
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
    str::FromStr,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use unicode_normalization::UnicodeNormalization as _;

use crate::{
    config_file::open_setting,
    error::{Error, ErrorCode, Result},
};

const MAX_BYTES: usize = 128;

/// Minimum WCAG contrast ratio required for custom terminal text/background pairs.
pub const MIN_WCAG_CONTRAST: f64 = 4.5;

/// Vaelcrypt `vellum-plum` light terminal accent (`#752976`, zero-cyan).
const LIGHT_ACCENT: Rgb = Rgb([0x75, 0x29, 0x76]);
/// Vaelcrypt `obsidian-plum` dark terminal accent (`#DCA0EE`, zero-cyan).
const DARK_ACCENT: Rgb = Rgb([0xDC, 0xA0, 0xEE]);

/// An opaque sRGB color expressed as `[red, green, blue]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rgb(pub [u8; 3]);

impl Serialize for Rgb {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Rgb {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse::<Self>().map_err(de::Error::custom)
    }
}

impl Rgb {
    /// Returns the WCAG 2.x relative-luminance contrast ratio (`1.0..=21.0`) against `other`.
    #[must_use]
    pub fn contrast(self, other: Self) -> f64 {
        fn luminance(Rgb(channels): Rgb) -> f64 {
            let [r, g, b] = channels.map(|byte| {
                let component = f64::from(byte) / 255.0;
                if component <= 0.04045 {
                    component / 12.92
                } else {
                    ((component + 0.055) / 1.055).powf(2.4)
                }
            });
            0.2126 * r + 0.7152 * g + 0.0722 * b
        }
        let (left, right) = (luminance(self), luminance(other));
        (left.max(right) + 0.05) / (left.min(right) + 0.05)
    }

    /// Returns `true` if this color falls in the disallowed cyan/teal/sky band
    /// (`HSL 165°..=205°` with `saturation >= 15%`), per `standards/vael-themes.md`.
    #[must_use]
    pub fn is_cyan_hue(self) -> bool {
        let [r, g, b] = self.0.map(|byte| f64::from(byte) / 255.0);
        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let delta = max - min;
        if delta <= f64::EPSILON {
            return false;
        }
        let lightness = f64::midpoint(max, min);
        let denom = 1.0 - (2.0 * lightness - 1.0).abs();
        let saturation = if denom <= f64::EPSILON {
            0.0
        } else {
            delta / denom
        };
        if saturation < 0.15 {
            return false;
        }
        let mut hue = if (max - r).abs() <= f64::EPSILON {
            60.0 * (((g - b) / delta) % 6.0)
        } else if (max - g).abs() <= f64::EPSILON {
            60.0 * (((b - r) / delta) + 2.0)
        } else {
            60.0 * (((r - g) / delta) + 4.0)
        };
        if hue < 0.0 {
            hue += 360.0;
        }
        (165.0..=205.0).contains(&hue)
    }
}

impl FromStr for Rgb {
    type Err = Error;

    /// Parses `#RRGGBB` (six ASCII hex digits).
    fn from_str(value: &str) -> Result<Self> {
        let hex = value.strip_prefix('#').ok_or_else(|| {
            Error::new(
                ErrorCode::AppearanceInvalid,
                "use colors in #RRGGBB format, such as #DCA0EE",
            )
        })?;
        if hex.len() != 6 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::new(
                ErrorCode::AppearanceInvalid,
                "use colors in #RRGGBB format, such as #DCA0EE",
            ));
        }
        let number = u32::from_str_radix(hex, 16).map_err(|_| {
            Error::new(
                ErrorCode::AppearanceInvalid,
                "use colors in #RRGGBB format, such as #DCA0EE",
            )
        })?;
        let [_, red, green, blue] = number.to_be_bytes();
        Ok(Self([red, green, blue]))
    }
}

impl fmt::Display for Rgb {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [red, green, blue] = self.0;
        write!(formatter, "#{red:02x}{green:02x}{blue:02x}")
    }
}

/// Validated zero-cyan terminal theme preference.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum TerminalTheme {
    /// Uncolored output (default).
    #[default]
    Plain,
    /// Light background terminal styling (`vellum-plum` `#752976`).
    Light,
    /// Dark background terminal styling (`obsidian-plum` `#DCA0EE`).
    Dark,
    /// User-supplied `#RRGGBB` text color and optional background color,
    /// validated for zero-cyan compliance and `>= 4.5:1` WCAG contrast.
    Custom {
        /// Foreground text color.
        text: Rgb,
        /// Optional background color.
        background: Option<Rgb>,
    },
}

impl TerminalTheme {
    /// Constructs and validates a custom theme from `#RRGGBB` strings.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AppearanceInvalid`] if either color is malformed,
    /// falls in the disallowed cyan hue range (`HSL 165°–205°`), or fails the
    /// `4.5:1` WCAG contrast check when `background` is provided.
    pub fn custom(text: &str, background: Option<&str>) -> Result<Self> {
        let text_rgb: Rgb = text.parse()?;
        if text_rgb.is_cyan_hue() {
            return Err(Error::new(
                ErrorCode::AppearanceInvalid,
                "cyan/teal/sky hues (HSL 165-205 deg) are disallowed",
            ));
        }
        let bg_rgb = match background {
            Some(raw) => {
                let bg: Rgb = raw.parse()?;
                if bg.is_cyan_hue() {
                    return Err(Error::new(
                        ErrorCode::AppearanceInvalid,
                        "cyan/teal/sky hues (HSL 165-205 deg) are disallowed",
                    ));
                }
                if text_rgb.contrast(bg) < MIN_WCAG_CONTRAST {
                    return Err(Error::new(
                        ErrorCode::AppearanceInvalid,
                        "text and background require at least 4.5:1 WCAG contrast",
                    ));
                }
                Some(bg)
            }
            None => None,
        };
        Ok(Self::Custom {
            text: text_rgb,
            background: bg_rgb,
        })
    }

    /// Parses a persisted theme preference line (`plain`, `light`, `dark`,
    /// `custom #rrggbb`, or `custom #rrggbb #rrggbb`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AppearanceInvalid`] if the syntax, contrast, or hue check fails.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(raw);
        let tokens: Vec<&str> = trimmed.split(' ').collect();
        match tokens.as_slice() {
            ["plain"] => Ok(Self::Plain),
            ["light"] => Ok(Self::Light),
            ["dark"] => Ok(Self::Dark),
            ["custom", text] => Self::custom(text, None),
            ["custom", text, bg] => Self::custom(text, Some(bg)),
            _ => Err(Error::new(
                ErrorCode::AppearanceInvalid,
                "invalid terminal theme value",
            )),
        }
    }

    /// Encodes this theme into its canonical single-line configuration representation.
    #[must_use]
    pub fn encode(self) -> String {
        match self {
            Self::Plain => "plain".to_owned(),
            Self::Light => "light".to_owned(),
            Self::Dark => "dark".to_owned(),
            Self::Custom {
                text,
                background: None,
            } => format!("custom {text}"),
            Self::Custom {
                text,
                background: Some(bg),
            } => format!("custom {text} {bg}"),
        }
    }

    /// Returns `(text_rgb, optional_background_rgb)` for colored themes, or `None` for `Plain`.
    #[must_use]
    pub const fn colors(self) -> Option<(Rgb, Option<Rgb>)> {
        match self {
            Self::Plain => None,
            Self::Light => Some((LIGHT_ACCENT, None)),
            Self::Dark => Some((DARK_ACCENT, None)),
            Self::Custom { text, background } => Some((text, background)),
        }
    }

    /// Loads and validates a [`TerminalTheme`] from `file` (missing file returns `Plain`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AppearanceInvalid`] or [`ErrorCode::AppearanceIo`].
    pub fn load_from(file: &AppearanceFile) -> Result<Self> {
        match file.load()? {
            Some(text) => Self::parse(&text),
            None => Ok(Self::Plain),
        }
    }

    /// Persists this [`TerminalTheme`] atomically to `file`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AppearanceInvalid`] or [`ErrorCode::AppearanceIo`].
    pub fn save_to(self, file: &AppearanceFile) -> Result<()> {
        file.save(&self.encode())
    }

    /// Serializes this theme to JSON (`--json` output).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AppearanceInvalid`] if serialization fails.
    pub fn to_json(self) -> Result<String> {
        serde_json::to_string(&self).map_err(|err| {
            Error::with_source(
                ErrorCode::AppearanceInvalid,
                "failed to serialize terminal theme",
                err,
            )
        })
    }
}

/// Selects which client's appearance preference file to target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Client {
    /// The CLI's terminal decorations (`terminal-theme`).
    Terminal,
    /// Future desktop palette (`desktop-theme`).
    Desktop,
}

/// A single appearance preference file separate from sender and keybook state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppearanceFile(PathBuf);

impl AppearanceFile {
    /// Selects the client's preference file under the native per-user config directory.
    /// Does not touch the filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AppearanceIo`] if no per-user config directory is available.
    pub fn for_user(client: Client) -> Result<Self> {
        let dirs = directories::ProjectDirs::from("", "", "vaelcrypt").ok_or_else(|| {
            Error::new(
                ErrorCode::AppearanceIo,
                "per-user config directory unavailable",
            )
        })?;
        let name = match client {
            Client::Desktop => "desktop-theme",
            Client::Terminal => "terminal-theme",
        };
        Ok(Self::at(dirs.config_dir().join(name)))
    }

    /// Selects an explicit preference file path without accessing it.
    #[must_use]
    pub const fn at(path: PathBuf) -> Self {
        Self(path)
    }

    /// Returns the configured path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Reads at most 128 bytes of UTF-8, preserving any trailing LF (`None` if missing).
    /// Rejects symlinks and non-regular files.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AppearanceIo`] on read errors or
    /// [`ErrorCode::AppearanceInvalid`] if oversized or invalid UTF-8.
    pub fn load(&self) -> Result<Option<String>> {
        let file = match open_setting(&self.0) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(Error::with_source(
                    ErrorCode::AppearanceIo,
                    "could not open appearance preference file",
                    error,
                ));
            }
        };
        let mut text = String::new();
        file.take((MAX_BYTES + 1) as u64)
            .read_to_string(&mut text)
            .map_err(|error| {
                Error::with_source(
                    ErrorCode::AppearanceIo,
                    "could not read appearance preference file",
                    error,
                )
            })?;
        if text.len() > MAX_BYTES {
            return Err(Error::new(
                ErrorCode::AppearanceInvalid,
                "appearance preference exceeds 128 bytes",
            ));
        }
        Ok(Some(text))
    }

    /// Atomically replaces this preference file, creating missing parent directories (`0700`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AppearanceInvalid`] if `value` is >= 128 bytes or contains
    /// control characters, or [`ErrorCode::AppearanceIo`] on filesystem failure.
    pub fn save(&self, value: &str) -> Result<()> {
        let normalized: String = value.nfc().collect();
        if normalized.len() >= MAX_BYTES || normalized.chars().any(char::is_control) {
            return Err(Error::new(
                ErrorCode::AppearanceInvalid,
                "appearance value exceeds length bound or contains control characters",
            ));
        }
        let parent = self
            .0
            .parent()
            .ok_or_else(|| Error::new(ErrorCode::AppearanceIo, "appearance path has no parent"))?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder.create(parent).map_err(|err| {
            Error::with_source(
                ErrorCode::AppearanceIo,
                "could not create appearance directory",
                err,
            )
        })?;
        let mut file = tempfile::NamedTempFile::new_in(parent).map_err(|err| {
            Error::with_source(
                ErrorCode::AppearanceIo,
                "could not create temporary appearance file",
                err,
            )
        })?;
        writeln!(file, "{normalized}").map_err(|err| {
            Error::with_source(
                ErrorCode::AppearanceIo,
                "could not write appearance preference",
                err,
            )
        })?;
        file.as_file().sync_all().map_err(|err| {
            Error::with_source(
                ErrorCode::AppearanceIo,
                "could not sync appearance preference",
                err,
            )
        })?;
        file.persist(&self.0).map_err(|err| {
            Error::with_source(
                ErrorCode::AppearanceIo,
                "could not persist appearance preference",
                err.error,
            )
        })?;
        Ok(())
    }
}
