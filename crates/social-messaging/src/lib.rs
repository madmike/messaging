//! Rules for one-to-one contact requests and standard text messages.
use serde::{Deserialize, Serialize};

pub const MAX_TEXT_BYTES: usize = 16_384;
pub const MAX_REQUEST_CHARS: usize = 150;
/// PostgreSQL char_length and both clients count Unicode scalar values, not
/// UTF-8 bytes. Never reject or split a multibyte character at the boundary.
pub fn request_body(body: &str) -> String {
    body.trim().chars().take(MAX_REQUEST_CHARS).collect()
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Standard,
    Protected,
}
pub fn validate_mode(mode: &Mode) -> Result<(), &'static str> {
    match mode {
        Mode::Standard => Ok(()),
        Mode::Protected => Err("mode_unavailable"),
    }
}
pub fn validate_text(body: &str) -> Result<(), &'static str> {
    if body.trim().is_empty() || body.len() > MAX_TEXT_BYTES {
        Err("invalid_body")
    } else {
        Ok(())
    }
}
pub fn ordered_pair<T: Ord>(a: T, b: T) -> (T, T) {
    if a < b {
        (a, b)
    } else {
        (b, a)
    }
}
pub fn validate_receipt(delivered: i64, read: i64, last: i64) -> bool {
    read >= 0 && delivered >= read && delivered <= last
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mode_001_no_silent_fallback() {
        assert_eq!(validate_mode(&Mode::Protected), Err("mode_unavailable"));
        assert!(validate_mode(&Mode::Standard).is_ok());
    }
    #[test]
    fn text_utf8_byte_limit() {
        assert!(validate_text("  ").is_err());
        assert!(validate_text(&"я".repeat(8192)).is_ok());
        assert!(validate_text(&"я".repeat(8193)).is_err());
    }
    #[test]
    fn request_text_is_trimmed_and_forcibly_bounded() {
        assert_eq!(request_body("  Hello  "), "Hello");
        assert_eq!(request_body(" \n "), "");
        assert_eq!(request_body(&"🙂я".repeat(100)), "🙂я".repeat(75));
        assert_eq!(request_body(&"a".repeat(151)).chars().count(), 150);
    }
    #[test]
    fn receipt_bounds() {
        assert!(validate_receipt(5, 3, 5));
        assert!(!validate_receipt(3, 5, 5));
        assert!(!validate_receipt(6, 3, 5));
        assert!(!validate_receipt(0, -1, 5));
    }
    #[test]
    fn pair_is_direction_independent() {
        let (a, b) = (7, 9);
        assert_eq!(ordered_pair(a, b), ordered_pair(b, a));
    }
}
