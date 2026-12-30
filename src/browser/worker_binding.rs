pub(super) fn admit_worker_instance(
    observed: &mut std::collections::HashSet<String>,
    instance: &str,
) -> Result<(), &'static str> {
    if instance.len() != 64
        || !instance
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || !observed.insert(instance.to_owned())
    {
        return Err("personal worker instance missing, invalid or shared");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn personal_worker_instances_must_be_distinct_and_valid() {
        let mut observed = std::collections::HashSet::new();
        assert!(admit_worker_instance(&mut observed, &"a".repeat(64)).is_ok());
        assert!(admit_worker_instance(&mut observed, &"a".repeat(64)).is_err());
        assert!(admit_worker_instance(&mut observed, &"b".repeat(64)).is_ok());
        assert!(admit_worker_instance(&mut observed, "").is_err());
        assert!(admit_worker_instance(&mut observed, &"Z".repeat(64)).is_err());
    }
}
