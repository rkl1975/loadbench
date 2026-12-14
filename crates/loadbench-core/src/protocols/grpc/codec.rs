use bytes::Buf;
use prost::Message as ProstMessage;
use prost_reflect::{DynamicMessage, MessageDescriptor, MethodDescriptor, ReflectMessage};
use serde::de::DeserializeSeed;
use tonic::Status;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};

use crate::protocols::ProtocolError;

/// Custom [`tonic::codec::Encoder`] for [`DynamicMessage`].
#[derive(Debug, Clone)]
pub struct DynamicEncoder {
    desc: MessageDescriptor,
}

impl Encoder for DynamicEncoder {
    type Item = DynamicMessage;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        if item.descriptor() != self.desc {
            return Err(Status::internal(format!(
                "request message descriptor mismatch: expected '{}', got '{}'",
                self.desc.full_name(),
                item.descriptor().full_name()
            )));
        }
        item.encode(dst)
            .map_err(|e| Status::internal(format!("failed to encode protobuf message: {e}")))
    }
}

/// Custom [`tonic::codec::Decoder`] for [`DynamicMessage`].
#[derive(Debug, Clone)]
pub struct DynamicDecoder {
    desc: MessageDescriptor,
}

impl Decoder for DynamicDecoder {
    type Item = DynamicMessage;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        let len = src.remaining();
        let bytes = src.copy_to_bytes(len);
        let msg = DynamicMessage::decode(self.desc.clone(), bytes)
            .map_err(|e| Status::internal(format!("failed to decode protobuf message: {e}")))?;
        Ok(Some(msg))
    }
}

/// Custom [`tonic::codec::Codec`] encoding and decoding [`DynamicMessage`] payloads
/// without build-time `tonic-build` codegen.
#[derive(Debug, Clone)]
pub struct DynamicCodec {
    input_desc: MessageDescriptor,
    output_desc: MessageDescriptor,
}

impl DynamicCodec {
    /// Create a [`DynamicCodec`] from a [`MethodDescriptor`].
    #[must_use]
    pub fn from_method(method: &MethodDescriptor) -> Self {
        Self {
            input_desc: method.input(),
            output_desc: method.output(),
        }
    }

    /// Create a [`DynamicCodec`] from explicit input and output [`MessageDescriptor`]s.
    #[must_use]
    pub fn new(input_desc: MessageDescriptor, output_desc: MessageDescriptor) -> Self {
        Self {
            input_desc,
            output_desc,
        }
    }
}

impl Codec for DynamicCodec {
    type Encode = DynamicMessage;
    type Decode = DynamicMessage;
    type Encoder = DynamicEncoder;
    type Decoder = DynamicDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        DynamicEncoder {
            desc: self.input_desc.clone(),
        }
    }

    fn decoder(&mut self) -> Self::Decoder {
        DynamicDecoder {
            desc: self.output_desc.clone(),
        }
    }
}

/// Convert a [`serde_json::Value`] into a [`DynamicMessage`] matching `desc`.
pub fn json_to_dynamic_message(
    desc: &MessageDescriptor,
    value: &serde_json::Value,
) -> Result<DynamicMessage, ProtocolError> {
    let json_str = serde_json::to_string(value)
        .map_err(|e| ProtocolError::Proto(format!("failed to serialize JSON input: {e}")))?;
    let mut deserializer = serde_json::Deserializer::from_str(&json_str);
    let msg = desc.clone().deserialize(&mut deserializer).map_err(|e| {
        ProtocolError::Proto(format!(
            "JSON payload does not match message '{}': {e}",
            desc.full_name()
        ))
    })?;
    deserializer.end().map_err(|e| {
        ProtocolError::Proto(format!(
            "trailing data in JSON payload for '{}': {e}",
            desc.full_name()
        ))
    })?;
    Ok(msg)
}

/// Convert a [`DynamicMessage`] into a [`serde_json::Value`].
pub fn dynamic_message_to_json(msg: &DynamicMessage) -> Result<serde_json::Value, ProtocolError> {
    serde_json::to_value(msg)
        .map_err(|e| ProtocolError::Proto(format!("failed to convert DynamicMessage to JSON: {e}")))
}
