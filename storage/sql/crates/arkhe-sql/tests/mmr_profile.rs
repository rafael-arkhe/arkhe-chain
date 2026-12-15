use arkhe_sql::mmr::profile::{
    AKG_MMR_V2_PROFILE_DIGEST_HEX, AKG_MMR_V2_PROFILE_ID, AKG_MMR_V2_PROFILE_VERSION,
    PROFILE_DIGEST_HEX,
};

#[test]
fn frozen_profile_digest_is_exact() {
    assert_eq!(AKG_MMR_V2_PROFILE_ID, "AKG-MMR-v2");
    assert_eq!(AKG_MMR_V2_PROFILE_VERSION, 2);
    assert_eq!(
        AKG_MMR_V2_PROFILE_DIGEST_HEX,
        "bc41aa7e27ef8ae51274f5c7ace829c5635e58ddcfcc02d9f7939ad88991143d"
    );
    assert_eq!(PROFILE_DIGEST_HEX, AKG_MMR_V2_PROFILE_DIGEST_HEX);
}
