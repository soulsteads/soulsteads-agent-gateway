//! Hard money limits for a fixed, typed payment route. All units are integral.
use super::*;
use rusqlite::OptionalExtension;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Spending {
    pub(super) currency: String,
    per_payment: i64,
    pub(super) daily: i64,
    #[serde(skip_serializing)]
    payees: Vec<String>,
    #[serde(default)]
    allow_recurring: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Payment {
    amount_minor: i64,
    currency: String,
    payee: String,
    recurring: bool,
}

impl Spending {
    pub(super) fn validate(&self) -> Result<(), &'static str> {
        if self.currency.len() != 3
            || !self.currency.bytes().all(|b| b.is_ascii_uppercase())
            || self.per_payment <= 0
            || self.daily < self.per_payment
            || self.payees.is_empty()
            || self.payees.iter().any(|p| !crate::valid_name(p))
        {
            return Err(
                "Choose a three-letter currency, positive per-payment and daily limits, and named payees.",
            );
        }
        Ok(())
    }

    fn amount(&self, body: &[u8]) -> Result<i64, StatusCode> {
        let payment: Payment =
            serde_json::from_slice(body).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
        if payment.amount_minor <= 0
            || payment.currency != self.currency
            || !self.payees.contains(&payment.payee)
            || (payment.recurring && !self.allow_recurring)
            || payment.amount_minor > self.per_payment
        {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(payment.amount_minor)
    }

    pub(super) fn reserve(
        &self,
        tx: &rusqlite::Transaction<'_>,
        account: &str,
        day: u64,
        body: &[u8],
    ) -> Result<(), StatusCode> {
        let amount = self.amount(body)?;
        let previous: Option<(String, i64)> = tx
            .query_row(
                "SELECT currency,spent FROM spend_usage WHERE day=?1 AND account=?2",
                params![day, account],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(internal)?;
        if let Some((currency, spent)) = previous
            && (currency != self.currency || spent > self.daily - amount)
        {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        // The operation counter has already acquired the transaction's write lock.
        tx.execute(
            "INSERT INTO spend_usage(day,account,currency,spent) VALUES(?1,?2,?3,?4)
            ON CONFLICT(day,account) DO UPDATE SET spent=spent+excluded.spent",
            params![day, account, self.currency, amount],
        )
        .map_err(internal)?;
        tx.execute("DELETE FROM spend_usage WHERE day<?1", [day])
            .map_err(internal)?;
        Ok(())
    }
}

impl Consequential {
    pub(crate) fn check_payment(&self, body: &[u8]) -> Result<(), StatusCode> {
        if let Some(budget) = &self.spending {
            budget.amount(body)?;
        }
        Ok(())
    }
    pub(crate) fn budget(&self) -> Option<(String, i64)> {
        self.spending
            .as_ref()
            .map(|b| (b.currency.clone(), b.daily))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn budget() -> Spending {
        serde_json::from_value(
            json!({"currency":"USD","per_payment":100,"daily":150,"payees":["fixture"]}),
        )
        .unwrap()
    }
    fn payment(n: i64) -> Vec<u8> {
        serde_json::to_vec(
            &json!({"amount_minor":n,"currency":"USD","payee":"fixture","recurring":false}),
        )
        .unwrap()
    }

    #[test]
    fn typed_amounts_are_exact_and_recurring_needs_opt_in() {
        let budget = budget();
        budget.validate().unwrap();
        let valid = String::from_utf8(payment(100)).unwrap();
        for body in [
            valid.replace("100", "0"),
            valid.replace("100", "100.0"),
            valid.replace("100", "101"),
            valid.replace("100", "-1"),
            valid.replace("100", "9223372036854775808"),
            valid.replace("USD", "EUR"),
            valid.replace("fixture", "unknown"),
            valid.replace("false", "true"),
            valid.replace("100", "100,\"amount_minor\":1"),
        ] {
            assert!(budget.amount(body.as_bytes()).is_err());
        }
        assert_eq!(budget.amount(valid.as_bytes()).unwrap(), 100);
    }

    #[test]
    fn spending_is_durable_atomic_and_rolls_over() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let mut db = Connection::open(&path).unwrap();
        initialize(&db).unwrap();
        let budget = budget();
        let tx = db.transaction().unwrap();
        budget.reserve(&tx, "fixture", 1, &payment(100)).unwrap();
        tx.rollback().unwrap();
        let tx = db.transaction().unwrap();
        budget.reserve(&tx, "fixture", 1, &payment(100)).unwrap();
        tx.commit().unwrap();
        drop(db);
        let mut db = Connection::open(path).unwrap();
        let tx = db.transaction().unwrap();
        assert_eq!(
            budget.reserve(&tx, "fixture", 1, &payment(51)),
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        budget.reserve(&tx, "fixture", 1, &payment(50)).unwrap();
        assert!(budget.reserve(&tx, "fixture", 1, &payment(1)).is_err());
        budget.reserve(&tx, "fixture", 2, &payment(100)).unwrap();
        tx.commit().unwrap();
    }
}
