pub mod atm;
pub mod ic;
pub mod ps;
pub mod utm;

#[cfg(test)]
mod tests {
    use super::atm::*;
    use super::ic::*;
    use super::ps::*;
    use super::utm::*;

    #[test]
    fn test_domains() {
        assert_eq!(AtmDomain::name(), "Air Traffic Management");
        assert_eq!(IcDomain::name(), "Industrial Control");
        assert_eq!(PsDomain::name(), "Power Systems");
        assert_eq!(UtmDomain::name(), "Unmanned Traffic Management");
    }
}
