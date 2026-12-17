//! One change asked for many memberships at once: a call for each, and one answer for all.
use anyhow::{Result, anyhow};

/// The calls still out, and what the failed ones said.
#[derive(Default)]
pub struct MembershipBatch {
    waiting: usize,
    failures: Vec<String>,
}

impl MembershipBatch {
    pub fn start(&mut self, calls: usize) {
        self.waiting = calls;
        self.failures.clear();
    }

    /// Takes the answer for `name`, and gives the outcome of the whole once the last is in.
    pub fn answer(&mut self, name: &str, answer: Result<()>) -> Option<Result<()>> {
        if let Err(e) = answer {
            self.failures.push(format!("{name}: {e}"));
        }
        self.waiting = self.waiting.saturating_sub(1);
        (self.waiting == 0).then(|| match std::mem::take(&mut self.failures) {
            failures if failures.is_empty() => Ok(()),
            failures => Err(anyhow!(failures.join("; "))),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_one_outcome_is_given_when_the_last_answer_is_in() {
        let mut batch = MembershipBatch::default();
        batch.start(3);
        assert!(batch.answer("wiki", Ok(())).is_none());
        assert!(batch.answer("staff", Err(anyhow!("refused"))).is_none());
        let outcome = batch.answer("media", Ok(())).unwrap();
        assert_eq!(outcome.unwrap_err().to_string(), "staff: refused");
        batch.start(1);
        assert!(batch.answer("wiki", Ok(())).unwrap().is_ok());
    }
}
