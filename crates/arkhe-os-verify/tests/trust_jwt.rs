use arkhe_os_verify::trust::jwt::JwtToken;

#[test]
fn test_parse_valid_jwt() {
    // header: {"alg":"RS256","typ":"JWT"} -> eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9
    // claims: {"iss":"https://token.actions.githubusercontent.com","sub":"repo:arkhe/os"} -> eyJpc3MiOiJodHRwczovL3Rva2VuLmFjdGlvbnMuZ2l0aHVidXNlcmNvbnRlbnQuY29tIiwic3ViIjoicmVwbzphcmtoZS9vcyJ9
    let token_str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL3Rva2VuLmFjdGlvbnMuZ2l0aHVidXNlcmNvbnRlbnQuY29tIiwic3ViIjoicmVwbzphcmtoZS9vcyJ9.c2lnbmF0dXJl";

    let token = JwtToken::parse(token_str).expect("Valid JWT should parse successfully");
    assert_eq!(token.header.alg, "RS256");
    assert_eq!(
        token.claims.iss.as_deref(),
        Some("https://token.actions.githubusercontent.com")
    );
    assert_eq!(token.claims.sub.as_deref(), Some("repo:arkhe/os"));
}
