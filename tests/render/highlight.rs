use std::error::Error;
use yeyo::error::YeyoError;
use yeyo::render::{Keywords, Mark};

fn marks(text: &str) -> Vec<(Mark, &str)> {
    yeyo::render::marks(text, &Keywords::default())
}

fn with<'a>(text: &'a str, list: &str) -> Result<Vec<(Mark, &'a str)>, YeyoError> {
    Ok(yeyo::render::marks(text, &list.parse()?))
}

fn only(pieces: &[(Mark, &str)], mark: Mark) -> Vec<String> {
    pieces
        .iter()
        .filter(|(got, _)| *got == mark)
        .map(|(_, piece)| piece.to_string())
        .collect()
}

fn joined(pieces: &[(Mark, &str)]) -> String {
    pieces.iter().map(|(_, text)| *text).collect()
}

fn marked(text: &str, mark: Mark) -> Vec<String> {
    only(&marks(text), mark)
}

#[test]
fn test_marks_request_line_ok() {
    assert_eq!(
        marks("GET /index.html HTTP/1.1"),
        [
            (Mark::Method, "GET"),
            (Mark::Plain, " /index.html HTTP/1.1")
        ]
    );
}

#[test]
fn test_marks_every_method_ok() {
    for method in [
        "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE",
    ] {
        let line = format!("{method} / HTTP/1.1");
        assert_eq!(marked(&line, Mark::Method), [method]);
    }
}

#[test]
fn test_marks_status_line_ok() {
    assert_eq!(
        marks("HTTP/1.1 404 Not Found"),
        [(Mark::Method, "HTTP/1.1 404"), (Mark::Plain, " Not Found")]
    );
    assert_eq!(marked("HTTP/1.0 200", Mark::Method), ["HTTP/1.0 200"]);
}

#[test]
fn test_marks_not_a_start_line_ok() {
    for text in [
        "GETX / HTTP/1.1",
        "get / HTTP/1.1",
        "say GET / HTTP/1.1",
        "GET",
        "HTTP/1.1 20 OK",
        "HTTP/1.1 2000",
        "HTTP/2 200",
    ] {
        assert!(marked(text, Mark::Method).is_empty(), "text {text:?}");
    }
}

#[test]
fn test_marks_headers_after_start_line_ok() {
    let text = "GET / HTTP/1.1\nHost: a.com\nAccept: */*\n\nbody: not a header";

    assert_eq!(marked(text, Mark::Header), ["Host", "Accept"]);
}

#[test]
fn test_marks_no_headers_without_start_line_ok() {
    assert!(marked("Host: a.com\nnote: hi", Mark::Header).is_empty());
}

#[test]
fn test_marks_header_without_value_ok() {
    let text = "GET / HTTP/1.1\nX-Empty:\nCookie:";

    assert_eq!(marked(text, Mark::Header), ["X-Empty", "Cookie"]);
    assert!(marked(text, Mark::Secret).is_empty());
}

#[test]
fn test_marks_bad_header_name_is_plain_ok() {
    let text = "GET / HTTP/1.1\nbad name: x\n: x";

    assert!(marked(text, Mark::Header).is_empty());
}

#[test]
fn test_marks_secret_headers_ok() {
    let text = "GET / HTTP/1.1\nAuthorization: Basic Ym9iOnB3\nCOOKIE: sid=abc\nproxy-authorization: x\nHost: a.com";

    assert_eq!(
        marked(text, Mark::Secret),
        ["Basic Ym9iOnB3", "sid=abc", "x"]
    );
}

#[test]
fn test_marks_set_cookie_in_response_ok() {
    let text = "HTTP/1.1 200 OK\nSet-Cookie: sid=xyz; HttpOnly";

    assert_eq!(marked(text, Mark::Secret), ["sid=xyz; HttpOnly"]);
}

#[test]
fn test_marks_form_body_ok() {
    let text = "POST /login HTTP/1.1\nContent-Type: x\n\nuser=bob&password=hunter2&remember=1";

    assert_eq!(marked(text, Mark::Key), ["user", "word", "remember"]);
    assert_eq!(marked(text, Mark::Found), ["pass"]);
    assert_eq!(marked(text, Mark::Secret), ["hunter2"]);
}

#[test]
fn test_marks_secret_key_names_ignore_case_ok() {
    let text = "a=1&Password=x1&PWD=x2&passwd=x3&access_token=x4&client_secret=x5&apiKey=x6&api_key=x7&auth=x8&author=me";

    assert_eq!(
        marked(text, Mark::Secret),
        ["x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "me"]
    );
}

#[test]
fn test_marks_query_string_ok() {
    let text = "GET /cb?code=1&token=abc HTTP/1.1";

    assert_eq!(marked(text, Mark::Key), ["code"]);
    assert_eq!(marked(text, Mark::Found), ["token"]);
    assert_eq!(marked(text, Mark::Secret), ["abc"]);
    assert_eq!(joined(&marks(text)), text);
}

#[test]
fn test_marks_empty_and_missing_values_ok() {
    let text = "password=&token&=v&&a=b=c";

    assert_eq!(marked(text, Mark::Key), ["word", "a"]);
    assert_eq!(marked(text, Mark::Found), ["pass", "token"]);
    assert_eq!(marked(text, Mark::Secret), Vec::<String>::new());
    assert_eq!(joined(&marks(text)), text);
}

#[test]
fn test_marks_prose_with_equals_is_plain_ok() {
    let text = "x = password = y";

    assert_eq!(
        marks(text),
        [
            (Mark::Plain, "x = "),
            (Mark::Found, "pass"),
            (Mark::Plain, "word = y")
        ]
    );
}

#[test]
fn test_marks_plain_text_is_one_piece_ok() {
    assert_eq!(marks("hello\nworld"), [(Mark::Plain, "hello\nworld")]);
    assert!(marks("").is_empty());
}

#[test]
fn test_marks_non_ascii_ok() {
    let text = "GET /é?ключ=значение&pass=пароль HTTP/1.1\nHöst: x\n\nname=é&pwd=日本";

    assert_eq!(marked(text, Mark::Secret), ["пароль", "日本"]);
    assert_eq!(marked(text, Mark::Header), Vec::<String>::new());
    assert_eq!(joined(&marks(text)), text);
}

#[test]
fn test_marks_always_rejoin_to_input_ok() {
    let samples = [
        "",
        "\n",
        "\n\n\n",
        "&&&",
        "===",
        "?",
        "GET ?",
        "GET /?",
        "GET /?& HTTP/1.1",
        "GET /a?b=c",
        "POST / HTTP/1.1\nCookie: a\n\npass=1\nGET / HTTP/1.1\nAuthorization: b",
        "HTTP/1.1 200 OK\n\n\nk=v",
        "日本=語&pass=..&\n",
    ];
    for text in samples {
        let pieces = marks(text);
        assert_eq!(joined(&pieces), text, "text {text:?}");
        assert!(
            pieces.iter().all(|(_, piece)| !piece.is_empty()),
            "text {text:?}"
        );
        assert!(
            pieces.windows(2).all(|pair| pair[0].0 != pair[1].0),
            "text {text:?}: {pieces:?}"
        );
    }
}

#[test]
fn test_keywords_found_anywhere_ok() -> Result<(), Box<dyn Error>> {
    let pieces = with("GET /pam HTTP/1.1\nHost: boom.io\n\nhello pam", "pam,boom")?;
    assert_eq!(only(&pieces, Mark::Found), ["pam", "boom", "pam"]);
    assert_eq!(only(&pieces, Mark::Method), ["GET"]);
    Ok(())
}

#[test]
fn test_keywords_any_case_inside_words_ok() -> Result<(), Box<dyn Error>> {
    let pieces = with("SPAM and Pamphlet", "PAM")?;
    assert_eq!(only(&pieces, Mark::Found), ["PAM", "Pam"]);
    Ok(())
}

#[test]
fn test_keywords_overlapping_merge_ok() -> Result<(), Box<dyn Error>> {
    assert_eq!(only(&with("xpamx", "pa,am")?, Mark::Found), ["pam"]);
    assert_eq!(only(&with("aaa b", "aa")?, Mark::Found), ["aaa"]);
    assert_eq!(only(&with("pampam", "pam")?, Mark::Found), ["pampam"]);
    Ok(())
}

#[test]
fn test_keywords_form_key_value_secret_ok() -> Result<(), Box<dyn Error>> {
    let pieces = with("user=ann&my_pin=4321&page=2", "pin")?;
    assert_eq!(only(&pieces, Mark::Found), ["pin"]);
    assert_eq!(only(&pieces, Mark::Key), ["user", "my_", "page"]);
    assert_eq!(only(&pieces, Mark::Secret), ["4321"]);
    Ok(())
}

#[test]
fn test_keywords_query_key_value_secret_ok() -> Result<(), Box<dyn Error>> {
    let pieces = with("GET /a?pin=42&page=2 HTTP/1.1", "pin")?;
    assert_eq!(only(&pieces, Mark::Secret), ["42"]);
    Ok(())
}

#[test]
fn test_keywords_builtin_secrets_kept_ok() -> Result<(), Box<dyn Error>> {
    let pieces = with("password=hunter2&auth=x&city=oslo", "city")?;
    assert_eq!(only(&pieces, Mark::Secret), ["hunter2", "x", "oslo"]);
    Ok(())
}

#[test]
fn test_keywords_builtin_by_default_ok() {
    assert_eq!(
        marked("GET /pam?passport=1 HTTP/1.1", Mark::Found),
        ["pass"]
    );
    assert!(marked("user=ann", Mark::Secret).is_empty());
}

#[test]
fn test_keywords_many_words_ok() -> Result<(), Box<dyn Error>> {
    let mut list: Vec<String> = (0..5000).map(|i| format!("word{i}")).collect();
    list.push("needle".to_string());
    let text = "hay\n".repeat(10_000) + "NEEDLE=found";
    let pieces = with(&text, &list.join(","))?;
    assert_eq!(only(&pieces, Mark::Found), ["NEEDLE"]);
    assert_eq!(only(&pieces, Mark::Secret), ["found"]);
    Ok(())
}

#[test]
fn test_keywords_beside_multibyte_text_ok() -> Result<(), Box<dyn Error>> {
    let text = "日本pam語=é&x";
    let pieces = with(text, "pam")?;
    assert_eq!(only(&pieces, Mark::Found), ["pam"]);
    assert_eq!(joined(&pieces), text);
    Ok(())
}

#[test]
fn test_keywords_rejoin_to_input_ok() -> Result<(), Box<dyn Error>> {
    let samples = [
        "",
        "pam",
        "GET /pam?pam=pam HTTP/1.1\nPam: pam\n\npam=pam&x=pam",
        "HTTP/1.1 200 OK\nSet-Cookie: pam\n\n",
        "ppaamm pa am",
    ];
    for text in samples {
        let pieces = with(text, "pam,pa,am")?;
        assert_eq!(joined(&pieces), text, "text {text:?}");
        assert!(pieces.iter().all(|(_, piece)| !piece.is_empty()));
        assert!(
            pieces.windows(2).all(|pair| pair[0].0 != pair[1].0),
            "text {text:?}: {pieces:?}"
        );
    }
    Ok(())
}

#[test]
fn test_keywords_symbols_allowed_ok() -> Result<(), Box<dyn Error>> {
    let pieces = with("card[cvc]=123&x-id=9", "card[cvc],x-id")?;
    assert_eq!(only(&pieces, Mark::Secret), ["123", "9"]);
    Ok(())
}

#[test]
fn test_marks_encoded_secret_key_ok() {
    let text = "user=bob&pa%73s=hunter2&%70wd=x2&page=2";

    assert_eq!(marked(text, Mark::Key), ["user", "pa%73s", "%70wd", "page"]);
    assert_eq!(marked(text, Mark::Secret), ["hunter2", "x2"]);
}

#[test]
fn test_marks_encoded_query_key_ok() {
    let text = "GET /login?user=bob&%74oken=abc HTTP/1.1";

    assert_eq!(marked(text, Mark::Secret), ["abc"]);
}

#[test]
fn test_keywords_encoded_key_value_secret_ok() -> Result<(), Box<dyn Error>> {
    let pieces = with("my_p%69n=4321&page=2", "pin")?;
    assert_eq!(only(&pieces, Mark::Secret), ["4321"]);
    Ok(())
}

#[test]
fn test_marks_encoded_plain_key_not_secret_ok() {
    let text = "na%6De=bob&c%69ty=oslo&bad%zz=1";

    assert!(marked(text, Mark::Secret).is_empty());
    assert_eq!(joined(&marks(text)), text);
}
