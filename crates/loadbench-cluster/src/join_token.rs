use crate::ClusterError;

/// Parsed join token supporting either a raw secret or CA-pinned `ca256:<hex>:<secret>`.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedJoinToken {
    pub ca_pin_sha256: Option<String>,
    pub secret: String,
}

impl std::fmt::Debug for ParsedJoinToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedJoinToken")
            .field("ca_pin_sha256", &self.ca_pin_sha256)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl ParsedJoinToken {
    /// Parse a join token string.
    ///
    /// Supports `ca256:<64-hex-sha256>:<secret>` for CA-pinned join tokens,
    /// or a plain `<secret>` string.
    pub fn parse(raw: &str) -> Result<Self, ClusterError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ClusterError::InvalidToken(
                "join token must not be empty".to_string(),
            ));
        }
        if let Some(rest) = trimmed.strip_prefix("ca256:") {
            let Some((pin, secret)) = rest.split_once(':') else {
                return Err(ClusterError::InvalidToken(
                    "expected ca256:<sha256_hex>:<secret>".to_string(),
                ));
            };
            let normalized_pin = pin.trim().to_ascii_lowercase();
            if normalized_pin.len() != 64 || !normalized_pin.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(ClusterError::InvalidToken(
                    "ca256 pin must be 64 lowercase/uppercase hex characters".to_string(),
                ));
            }
            if secret.is_empty() {
                return Err(ClusterError::InvalidToken(
                    "join token secret must not be empty".to_string(),
                ));
            }
            return Ok(Self {
                ca_pin_sha256: Some(normalized_pin),
                secret: secret.to_string(),
            });
        }
        Ok(Self {
            ca_pin_sha256: None,
            secret: trimmed.to_string(),
        })
    }
}
