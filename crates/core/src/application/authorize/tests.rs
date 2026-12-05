use super::*;

#[test]
fn builds_redirect_urls_with_encoded_query() {
    let location = code_redirect("https://client.example.com/cb?keep=1", "c o+de", "st&ate");
    assert!(location.starts_with("https://client.example.com/cb?keep=1&"));
    assert!(location.contains("code=c+o%2Bde"));
    assert!(location.contains("state=st%26ate"));

    let location = error_redirect_with_state(
        "https://client.example.com/cb",
        OAuthErrorCode::InvalidScope,
        "scope must include `openid`",
        Some("xyz"),
    );
    assert!(location.contains("error=invalid_scope"));
    assert!(location.contains("state=xyz"));
}
