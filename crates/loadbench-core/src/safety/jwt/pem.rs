//! Minimal in-module private-key PEM decoder with zeroizing DER output.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use super::types::JwtError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PemKeyKind {
    Pkcs8,
    Pkcs1Rsa,
}

/// Locate the first private-key PEM block and decode it into a zeroizing buffer.
pub(super) fn decode_private_key_pem(
    pem: &[u8],
) -> Result<(PemKeyKind, Zeroizing<Vec<u8>>), JwtError> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| JwtError::InvalidKey("PEM is not valid UTF-8".to_string()))?;
    let mut rest = text;
    while let Some(begin) = rest.find("-----BEGIN ") {
        let after_begin = &rest[begin + "-----BEGIN ".len()..];
        let label_end = after_begin
            .find("-----")
            .ok_or_else(|| JwtError::InvalidKey("unterminated PEM BEGIN line".to_string()))?;
        let label = &after_begin[..label_end];
        let body_start = &after_begin[label_end + "-----".len()..];
        let end_marker = format!("-----END {label}-----");
        let body_end = body_start
            .find(&end_marker)
            .ok_or_else(|| JwtError::InvalidKey(format!("missing PEM END line for '{label}'")))?;
        let body = &body_start[..body_end];
        rest = &body_start[body_end + end_marker.len()..];

        let kind = match label {
            "PRIVATE KEY" => PemKeyKind::Pkcs8,
            "RSA PRIVATE KEY" => PemKeyKind::Pkcs1Rsa,
            "EC PRIVATE KEY" => return Err(JwtError::Sec1EcKeyUnsupported),
            "ENCRYPTED PRIVATE KEY" => {
                return Err(JwtError::InvalidKey(
                    "encrypted PKCS#8 keys are not supported; decrypt to an unencrypted \
                     PKCS#8 'PRIVATE KEY' PEM"
                        .to_string(),
                ));
            }
            _ => continue,
        };
        if body.contains(':') {
            return Err(JwtError::InvalidKey(
                "PEM headers (e.g. legacy encrypted keys) are not supported".to_string(),
            ));
        }
        let compact: Zeroizing<String> =
            Zeroizing::new(body.chars().filter(|c| !c.is_ascii_whitespace()).collect());
        let der = Zeroizing::new(
            STANDARD
                .decode(compact.as_bytes())
                .map_err(|_| JwtError::InvalidKey("invalid base64 in PEM body".to_string()))?,
        );
        return Ok((kind, der));
    }
    Err(JwtError::InvalidKey(
        "no 'PRIVATE KEY' or 'RSA PRIVATE KEY' PEM block found".to_string(),
    ))
}
