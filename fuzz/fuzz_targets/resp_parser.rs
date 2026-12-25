#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use qorkv_proto::resp::try_parse_command;

fuzz_target!(|data: &[u8]| {
    let mut buf = BytesMut::from(data);
    let _ = try_parse_command(&mut buf, 65_536);
});
