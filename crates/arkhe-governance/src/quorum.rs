use crate::vote::Vote;

pub fn check_quorum_4_of_7(votes: &[Vote]) -> bool {
    if votes.len() < 7 {
        return false;
    }
    let approvals = votes.iter().filter(|v| v.approve).count();
    approvals >= 4
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quorum() {
        let votes: Vec<Vote> = (0..7)
            .map(|i| Vote {
                voter: format!("voter{}", i),
                approve: i < 4,
            })
            .collect();
        assert!(check_quorum_4_of_7(&votes));
    }
}
