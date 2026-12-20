use crate::ProtoError;
use bytes::{Buf, BytesMut};
use serde::{Deserialize, Serialize};

pub const BINARY_PROTOCOL_VERSION: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BinaryRequest {
    pub op: String,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub value: Option<Vec<u8>>,
    #[serde(default)]
    pub ttl_ms: Option<u64>,
    #[serde(default)]
    pub nx: bool,
    #[serde(default)]
    pub delta: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BinaryResponse {
    pub ok: bool,
    #[serde(default)]
    pub value: Option<Vec<u8>>,
    #[serde(default)]
    pub int_value: Option<i64>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Frame format: [4B big-endian payload len][1B version][MessagePack payload]
pub fn encode_request(req: &BinaryRequest) -> Result<Vec<u8>, ProtoError> {
    let payload = rmp_serde::to_vec_named(req).map_err(|e| ProtoError::MsgPack(e.to_string()))?;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.push(BINARY_PROTOCOL_VERSION);
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn try_decode_request(
    buf: &mut BytesMut,
    max_frame_bytes: usize,
) -> Result<Option<BinaryRequest>, ProtoError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > max_frame_bytes {
        return Err(ProtoError::FrameTooLarge(max_frame_bytes));
    }
    let version = buf[4];
    if version != BINARY_PROTOCOL_VERSION {
        return Err(ProtoError::Malformed(format!(
            "unsupported binary version: {version}"
        )));
    }
    if buf.len() < 5 + len {
        return Ok(None);
    }

    let payload = &buf[5..5 + len];
    let req: BinaryRequest =
        rmp_serde::from_slice(payload).map_err(|e| ProtoError::MsgPack(e.to_string()))?;
    buf.advance(5 + len);
    Ok(Some(req))
}

pub fn encode_response(resp: &BinaryResponse) -> Result<Vec<u8>, ProtoError> {
    let payload = rmp_serde::to_vec_named(resp).map_err(|e| ProtoError::MsgPack(e.to_string()))?;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.push(BINARY_PROTOCOL_VERSION);
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn try_decode_response(
    buf: &mut BytesMut,
    max_frame_bytes: usize,
) -> Result<Option<BinaryResponse>, ProtoError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > max_frame_bytes {
        return Err(ProtoError::FrameTooLarge(max_frame_bytes));
    }
    if buf.len() < 5 + len {
        return Ok(None);
    }
    let resp: BinaryResponse =
        rmp_serde::from_slice(&buf[5..5 + len]).map_err(|e| ProtoError::MsgPack(e.to_string()))?;
    buf.advance(5 + len);
    Ok(Some(resp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_messagepack_roundtrip_and_partial_read() {
        let req = BinaryRequest {
            op: "SET".to_string(),
            tenant: Some("tenant_a".to_string()),
            token: Some("tok".to_string()),
            key: Some("item:42".to_string()),
            field: None,
            value: Some(b"149.90".to_vec()),
            ttl_ms: Some(60_000),
            nx: false,
            delta: None,
        };
        let encoded = encode_request(&req).unwrap();
        let mut buf = BytesMut::from(&encoded[..7]);
        assert!(try_decode_request(&mut buf, 4096).unwrap().is_none());

        buf.extend_from_slice(&encoded[7..]);
        let decoded = try_decode_request(&mut buf, 4096).unwrap().unwrap();
        assert_eq!(decoded, req);
    }
}
