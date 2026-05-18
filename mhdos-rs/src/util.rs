//! Small helpers: random strings, spoof headers.

const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub fn rand_str(len: usize) -> String {
    (0..len)
        .map(|_| ALNUM[fastrand::usize(..ALNUM.len())] as char)
        .collect()
}

/// Lowercase hex string of `byte_len` random bytes (2 * byte_len chars). O(n).
pub fn rand_hex_bytes(byte_len: usize) -> String {
    (0..byte_len)
        .map(|_| format!("{:02x}", fastrand::u8(..)))
        .collect()
}

pub fn rand_ipv4() -> String {
    format!(
        "{}.{}.{}.{}",
        fastrand::u8(1..=254),
        fastrand::u8(0..=255),
        fastrand::u8(0..=255),
        fastrand::u8(1..=254)
    )
}

/// X-Forwarded-* style block (legacy MHDDoS `SpoofIP`).
pub fn spoof_header_block(target_authority: &str) -> String {
    let spoof = rand_ipv4();
    format!(
        "X-Forwarded-Proto: Http\r\n\
         X-Forwarded-Host: {target_authority}, 1.1.1.1\r\n\
         Via: {spoof}\r\n\
         Client-IP: {spoof}\r\n\
         X-Forwarded-For: {spoof}\r\n\
         Real-IP: {spoof}\r\n"
    )
}
