use super::Http;

const FORM_TYPE: &str = "application/x-www-form-urlencoded";
// Bounds the work a hostile body can cause.
const MAX_PAIRS: usize = 64;

/// Decodes an `application/x-www-form-urlencoded` body into key/value pairs.
///
/// Returns `None` for any other content type. `+` and `%XX` escapes are decoded,
/// broken escapes are kept as typed, invalid UTF-8 is replaced, and at most 64
/// pairs are read.
pub fn form(http: &Http) -> Option<Vec<(String, String)>> {
    let content_type = http.content_type()?;
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case(FORM_TYPE) {
        return None;
    }

    let pairs = http
        .body()
        .split(|&byte| byte == b'&')
        .filter(|pair| !pair.is_empty())
        .take(MAX_PAIRS)
        .map(|pair| {
            let (key, value) = match pair.iter().position(|&byte| byte == b'=') {
                Some(at) => (&pair[..at], &pair[at + 1..]),
                None => (pair, &[][..]),
            };
            (urldecode(key), urldecode(value))
        })
        .collect();
    Some(pairs)
}

/// Decodes one urlencoded key or value: `+` becomes a space and `%XX` the byte
/// it names.
///
/// Broken escapes such as `%zz` are kept as typed, and invalid UTF-8 is replaced
/// with U+FFFD, so it never fails.
pub fn urldecode(bytes: &[u8]) -> String {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                if let (Some(high), Some(low)) = (
                    bytes.get(i + 1).and_then(|&byte| hex(byte)),
                    bytes.get(i + 2).and_then(|&byte| hex(byte)),
                ) {
                    out.push(high << 4 | low);
                    i += 3;
                    continue;
                }
                // A broken escape is kept as typed rather than dropped.
                out.push(b'%');
            }
            byte => out.push(byte),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).map(|digit| digit as u8)
}
