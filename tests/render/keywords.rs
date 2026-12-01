use crate::common;

use std::error::Error;
use std::path::Path;
use yeyo::error::YeyoError;
use yeyo::render::{
    BUILTIN_KEYWORDS, Keywords, MAX_KEYWORD_LEN, MAX_KEYWORDS, MAX_KEYWORDS_FILE_BYTES,
};

fn words(keywords: &Keywords) -> Vec<&str> {
    keywords.iter().collect()
}

fn with_builtin(extra: &[&str]) -> Vec<String> {
    BUILTIN_KEYWORDS
        .iter()
        .chain(extra)
        .map(|word| word.to_string())
        .collect()
}

fn reason(result: Result<(), YeyoError>) -> String {
    match result {
        Err(YeyoError::Keywords(reason)) => reason,
        other => panic!("expected a keywords error, got {other:?}"),
    }
}

fn parse_err(list: &str) -> String {
    reason(list.parse::<Keywords>().map(|_| ()))
}

fn file_err(name: &str, bytes: &[u8]) -> Result<String, Box<dyn Error>> {
    let path = common::temp_file(name, bytes)?;
    let mut keywords = Keywords::default();
    let result = keywords.add_file(&path);
    std::fs::remove_file(&path)?;
    assert_eq!(
        keywords,
        Keywords::default(),
        "a failed add changed the list"
    );
    Ok(reason(result))
}

fn from_file(name: &str, bytes: &[u8]) -> Result<Keywords, Box<dyn Error>> {
    let path = common::temp_file(name, bytes)?;
    let mut keywords = Keywords::default();
    let result = keywords.add_file(&path);
    std::fs::remove_file(&path)?;
    result?;
    Ok(keywords)
}

#[test]
fn test_keywords_default_is_builtin_ok() {
    let keywords = Keywords::default();
    assert_eq!(words(&keywords), BUILTIN_KEYWORDS);
    assert_eq!(keywords.len(), BUILTIN_KEYWORDS.len());
    assert!(!keywords.is_empty());
}

#[test]
fn test_keywords_list_adds_after_builtin_ok() -> Result<(), Box<dyn Error>> {
    let keywords: Keywords = " pin , user,PIN,Pass,TOKEN ".parse()?;
    assert_eq!(words(&keywords), with_builtin(&["pin", "user"]));
    Ok(())
}

#[test]
fn test_keywords_add_list_twice_ok() -> Result<(), Box<dyn Error>> {
    let mut keywords = Keywords::default();
    keywords.add_list("pin")?;
    keywords.add_list("otp,pin")?;
    assert_eq!(words(&keywords), with_builtin(&["pin", "otp"]));
    Ok(())
}

#[test]
fn test_keywords_symbols_allowed_ok() -> Result<(), Box<dyn Error>> {
    let keywords: Keywords = "card[cvc],x-id,a.b_c".parse()?;
    assert_eq!(
        words(&keywords),
        with_builtin(&["card[cvc]", "x-id", "a.b_c"])
    );
    Ok(())
}

#[test]
fn test_keywords_empty_list_err() {
    assert_eq!(parse_err(""), "keyword 1 is empty");
}

#[test]
fn test_keywords_empty_entry_err() {
    assert_eq!(parse_err("pin,,user"), "keyword 2 is empty");
    assert_eq!(parse_err("pin, "), "keyword 2 is empty");
}

#[test]
fn test_keywords_bad_characters_err() {
    for list in ["my pin", "pin=", "a&b", "pin\u{7}", "pin\u{e9}"] {
        assert!(parse_err(list).contains("printable ASCII"), "list {list:?}");
    }
}

#[test]
fn test_keywords_length_boundary_ok() {
    let longest = "k".repeat(MAX_KEYWORD_LEN);
    assert!(longest.parse::<Keywords>().is_ok());
    assert_eq!(
        parse_err(&format!("{longest}k")),
        format!("keyword 1 is longer than {MAX_KEYWORD_LEN} bytes")
    );
}

#[test]
fn test_keywords_count_boundary_ok() -> Result<(), Box<dyn Error>> {
    let room = MAX_KEYWORDS - BUILTIN_KEYWORDS.len();
    let list: Vec<String> = (0..=room).map(|i| format!("k{i}")).collect();

    let full: Keywords = list[..room].join(",").parse()?;
    assert_eq!(full.len(), MAX_KEYWORDS);
    assert_eq!(
        parse_err(&list.join(",")),
        format!("more than {MAX_KEYWORDS} keywords")
    );
    Ok(())
}

#[test]
fn test_keywords_failed_list_adds_nothing_ok() -> Result<(), Box<dyn Error>> {
    let mut keywords: Keywords = "pin".parse()?;
    let before = keywords.clone();
    assert!(keywords.add_list("otp,,x").is_err());
    assert_eq!(keywords, before);
    Ok(())
}

#[test]
fn test_keywords_file_ok() -> Result<(), Box<dyn Error>> {
    let text = b"# wordlist\n\npin\n  otp  \r\nPIN\n#not this\nsession_id\n";
    let keywords = from_file("kw_ok", text)?;
    assert_eq!(
        words(&keywords),
        with_builtin(&["pin", "otp", "session_id"])
    );
    Ok(())
}

#[test]
fn test_keywords_file_empty_ok() -> Result<(), Box<dyn Error>> {
    assert_eq!(from_file("kw_empty", b"")?, Keywords::default());
    assert_eq!(
        from_file("kw_comments", b"# a\n\n  \n")?,
        Keywords::default()
    );
    Ok(())
}

#[test]
fn test_keywords_file_combines_with_list_ok() -> Result<(), Box<dyn Error>> {
    let path = common::temp_file("kw_combine", b"otp\npin\n")?;
    let mut keywords: Keywords = "pin,pam".parse()?;
    let result = keywords.add_file(&path);
    std::fs::remove_file(&path)?;
    result?;
    assert_eq!(words(&keywords), with_builtin(&["pin", "pam", "otp"]));
    Ok(())
}

#[test]
fn test_keywords_file_bad_line_err() -> Result<(), Box<dyn Error>> {
    let reason = file_err("kw_bad", b"pin\n\n# note\nmy pin\n")?;
    assert!(
        reason.contains("line 4 may only use printable ASCII"),
        "{reason}"
    );
    Ok(())
}

#[test]
fn test_keywords_file_long_line_err() -> Result<(), Box<dyn Error>> {
    let line = "k".repeat(MAX_KEYWORD_LEN + 1);
    let reason = file_err("kw_long", line.as_bytes())?;
    assert!(
        reason.contains(&format!("line 1 is longer than {MAX_KEYWORD_LEN} bytes")),
        "{reason}"
    );
    Ok(())
}

#[test]
fn test_keywords_file_not_utf8_err() -> Result<(), Box<dyn Error>> {
    let reason = file_err("kw_utf8", b"pin\n\xff\xfe\n")?;
    assert!(reason.starts_with("cannot read"), "{reason}");
    Ok(())
}

#[test]
fn test_keywords_file_missing_err() {
    let mut keywords = Keywords::default();
    let reason = reason(keywords.add_file(Path::new("/nonexistent/yeyo-words.txt")));
    assert!(
        reason.starts_with("cannot read /nonexistent/yeyo-words.txt"),
        "{reason}"
    );
}

#[test]
fn test_keywords_file_size_boundary_ok() -> Result<(), Box<dyn Error>> {
    let limit = usize::try_from(MAX_KEYWORDS_FILE_BYTES)?;
    let mut exact = b"pin\n".to_vec();
    exact.resize(limit, b'\n');
    assert_eq!(
        words(&from_file("kw_exact", &exact)?),
        with_builtin(&["pin"])
    );

    exact.push(b'\n');
    let reason = file_err("kw_big", &exact)?;
    assert!(reason.ends_with("is larger than 10 MiB"), "{reason}");
    Ok(())
}

#[test]
fn test_keywords_file_too_many_err() -> Result<(), Box<dyn Error>> {
    let text: String = (0..MAX_KEYWORDS).map(|i| format!("k{i}\n")).collect();
    let reason = file_err("kw_many", text.as_bytes())?;
    assert_eq!(reason, format!("more than {MAX_KEYWORDS} keywords"));
    Ok(())
}
