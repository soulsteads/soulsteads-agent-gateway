//! Inert C1 reference for the prospective metadata view in #55.
//! This integration-test file has no dependency on Gateway runtime, auth,
//! connections, credentials, operations, database, transport or external I/O.
//! IDs, labels, categories and observations are invented fixture data. No
//! real connection ID, account label, URL, scope, issuer or capability is
//! represented here. View membership is supplied solely by the fixture host.
//! This is not a production authenticator, tenant storage or routing boundary.

use std::{collections::BTreeMap, sync::Arc};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Team(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Workspace(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Reader(u64);

// A local opaque *synthetic* reference, not an actual Gateway connection ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReferenceId(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Space(Team, Workspace);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ReferenceKey(Space, ReferenceId);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Category {
    Communication,
    Documents,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Unknown,
    Available,
    Unavailable,
}
// Fixture clock only, not provider readiness or authenticated account state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ObservedAt(u64);

// The only readback fields, deliberately no label, provider, account, route,
// authorization, capability, or secret reference. The caller's verified
// space gives the local opaque ID context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ReferenceView {
    id: ReferenceId,
    category: Category,
    status: Status,
    observed_at: ObservedAt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyntheticLabel {
    Repeated,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FixtureRecord {
    // Deliberately equal across spaces; never used for lookup or output.
    label: SyntheticLabel,
    category: Category,
    status: Status,
    observed_at: ObservedAt,
}
impl FixtureRecord {
    // Derive the public local ID from the exact qualified lookup key, never
    // from a second potentially inconsistent field in the metadata record.
    fn project(self, id: ReferenceId) -> ReferenceView {
        ReferenceView {
            id,
            category: self.category,
            status: self.status,
            observed_at: self.observed_at,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ViewGrant {
    revision: u64,
    active: bool,
    view: bool,
}
#[derive(Clone)]
struct ViewScope {
    origin: Arc<()>,
    space: Space,
    reader: Reader,
    grant: ViewGrant,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    Denied,
    Stale,
    Exhausted,
}
type Result<T> = std::result::Result<T, Refusal>;

struct Inventory {
    origin: Arc<()>,
    records: BTreeMap<ReferenceKey, FixtureRecord>,
    grants: BTreeMap<(Space, Reader), ViewGrant>,
}

impl Inventory {
    fn new(records: BTreeMap<ReferenceKey, FixtureRecord>) -> Self {
        Self {
            origin: Arc::new(()),
            records,
            grants: BTreeMap::new(),
        }
    }

    // Fixture-host setup and revocation only. No production auth or
    // invitation/administration API; revision prevents stale host updates.
    fn grant(
        &mut self,
        space: Space,
        reader: Reader,
        expected: Option<u64>,
        active: bool,
        view: bool,
    ) -> Result<u64> {
        let key = (space, reader);
        let prior = self.grants.get(&key).map(|g| g.revision);
        if prior != expected {
            return Err(Refusal::Stale);
        }
        let revision = prior
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(Refusal::Exhausted)?;
        self.grants.insert(
            key,
            ViewGrant {
                revision,
                active,
                view,
            },
        );
        Ok(revision)
    }

    // Fixture host passes an already-verified synthetic identity and space.
    // This method is not authentication; no caller-supplied label can mint scope.
    fn admit(&self, space: Space, reader: Reader) -> Result<ViewScope> {
        let grant = self
            .grants
            .get(&(space, reader))
            .filter(|g| g.active && g.view)
            .copied()
            .ok_or(Refusal::Denied)?;
        Ok(ViewScope {
            origin: self.origin.clone(),
            space,
            reader,
            grant,
        })
    }

    fn verify(&self, scope: &ViewScope) -> Result<()> {
        if !Arc::ptr_eq(&scope.origin, &self.origin) {
            return Err(Refusal::Denied);
        }
        if self.grants.get(&(scope.space, scope.reader)) != Some(&scope.grant)
            || !scope.grant.active
            || !scope.grant.view
        {
            return Err(Refusal::Stale);
        }
        Ok(())
    }

    fn list(&self, scope: &ViewScope, requested: Space) -> Result<Vec<ReferenceView>> {
        self.verify(scope)?;
        if requested != scope.space {
            return Err(Refusal::Denied);
        }
        Ok(self
            .records
            .iter()
            .filter(|(key, _)| key.0 == scope.space)
            .map(|(key, record)| record.project(key.1))
            .collect())
    }

    fn count(&self, scope: &ViewScope, requested: Space) -> Result<usize> {
        self.verify(scope)?;
        if requested != scope.space {
            return Err(Refusal::Denied);
        }
        Ok(self
            .records
            .keys()
            .filter(|key| key.0 == scope.space)
            .count())
    }

    fn detail(&self, scope: &ViewScope, requested: ReferenceKey) -> Result<Option<ReferenceView>> {
        self.verify(scope)?;
        // Foreign and unknown references are indistinguishable to a current
        // view scope. Do not even consult the foreign key.
        if requested.0 != scope.space {
            return Ok(None);
        }
        Ok(self
            .records
            .get(&requested)
            .map(|record| record.project(requested.1)))
    }
}

fn record(category: Category, status: Status, observed_at: u64) -> FixtureRecord {
    FixtureRecord {
        label: SyntheticLabel::Repeated,
        category,
        status,
        observed_at: ObservedAt(observed_at),
    }
}

fn setup() -> (Inventory, Space, Space, Space) {
    let a = Space(Team(1), Workspace(1));
    let a2 = Space(Team(1), Workspace(2));
    let b = Space(Team(2), Workspace(1));
    let records = BTreeMap::from([
        (
            ReferenceKey(a, ReferenceId(1)),
            record(Category::Communication, Status::Available, 10),
        ),
        (
            ReferenceKey(a, ReferenceId(2)),
            record(Category::Documents, Status::Unknown, 11),
        ),
        (
            ReferenceKey(a2, ReferenceId(1)),
            record(Category::Documents, Status::Unavailable, 12),
        ),
        (
            ReferenceKey(b, ReferenceId(1)),
            record(Category::Communication, Status::Unavailable, 13),
        ),
    ]);
    let mut inventory = Inventory::new(records);
    // Same numeric reader in different spaces has separate explicit views.
    inventory.grant(a, Reader(1), None, true, true).unwrap();
    inventory.grant(b, Reader(1), None, true, true).unwrap();
    (inventory, a, a2, b)
}

#[test]
fn same_labels_and_local_reference_ids_never_select_another_space() {
    let (mut inventory, a, a2, b) = setup();
    let aa = inventory.admit(a, Reader(1)).unwrap();
    let bb = inventory.admit(b, Reader(1)).unwrap();
    let a1 = ReferenceKey(a, ReferenceId(1));
    let a21 = ReferenceKey(a2, ReferenceId(1));
    let b1 = ReferenceKey(b, ReferenceId(1));
    assert_eq!(inventory.records[&a1].label, inventory.records[&b1].label);
    assert_eq!(inventory.records[&a1].label, inventory.records[&a21].label);
    let own = inventory.list(&aa, a).unwrap();
    assert_eq!(
        own,
        [
            inventory.records[&a1].project(a1.1),
            inventory.records[&ReferenceKey(a, ReferenceId(2))].project(ReferenceId(2))
        ]
    );
    assert_eq!(inventory.count(&aa, a), Ok(2));
    assert_eq!(inventory.detail(&aa, a1), Ok(Some(own[0])));
    assert_eq!(
        inventory.list(&bb, b),
        Ok(vec![inventory.records[&b1].project(b1.1)])
    );
    assert_eq!(inventory.count(&bb, b), Ok(1));
    assert_eq!(
        inventory.detail(&bb, b1),
        Ok(Some(inventory.records[&b1].project(b1.1)))
    );
    // The same numeric workspace or label is not a cross-view grant.
    assert_eq!(inventory.list(&aa, a2), Err(Refusal::Denied));
    assert_eq!(inventory.list(&aa, b), Err(Refusal::Denied));
    assert_eq!(inventory.count(&aa, a2), Err(Refusal::Denied));
    assert_eq!(inventory.count(&aa, b), Err(Refusal::Denied));
    let unknown = inventory.detail(&aa, ReferenceKey(a, ReferenceId(999)));
    assert_eq!(unknown, Ok(None));
    assert_eq!(inventory.detail(&aa, a21), unknown);
    assert_eq!(inventory.detail(&aa, b1), unknown);
    // Even another workspace in the same team requires its own explicit grant.
    assert!(matches!(
        inventory.admit(a2, Reader(1)),
        Err(Refusal::Denied)
    ));
    inventory.grant(a2, Reader(1), None, true, true).unwrap();
    let aa2 = inventory.admit(a2, Reader(1)).unwrap();
    assert_eq!(
        inventory.detail(&aa2, a21),
        Ok(Some(inventory.records[&a21].project(a21.1)))
    );
    assert_eq!(inventory.detail(&aa2, a1), Ok(None));
}

#[test]
fn missing_view_revoke_and_regrant_refuse_every_old_projection() {
    let (mut inventory, a, _, b) = setup();
    assert!(matches!(
        inventory.admit(a, Reader(2)),
        Err(Refusal::Denied)
    ));
    inventory.grant(a, Reader(2), None, true, false).unwrap();
    assert!(matches!(
        inventory.admit(a, Reader(2)),
        Err(Refusal::Denied)
    ));
    let old = inventory.admit(a, Reader(1)).unwrap();
    let independent = inventory.admit(b, Reader(1)).unwrap();
    let original = inventory.records.clone();
    let revoked = inventory
        .grant(a, Reader(1), Some(1), false, false)
        .unwrap();
    assert!(matches!(
        inventory.admit(a, Reader(1)),
        Err(Refusal::Denied)
    ));
    let key = ReferenceKey(a, ReferenceId(1));
    assert_eq!(inventory.list(&old, a), Err(Refusal::Stale));
    assert_eq!(inventory.count(&old, a), Err(Refusal::Stale));
    assert_eq!(inventory.detail(&old, key), Err(Refusal::Stale));
    assert_eq!(
        inventory.grant(a, Reader(1), Some(1), true, true),
        Err(Refusal::Stale)
    );
    inventory
        .grant(a, Reader(1), Some(revoked), true, true)
        .unwrap();
    let fresh = inventory.admit(a, Reader(1)).unwrap();
    assert_eq!(inventory.list(&old, a), Err(Refusal::Stale));
    assert_eq!(inventory.count(&old, a), Err(Refusal::Stale));
    assert_eq!(inventory.detail(&old, key), Err(Refusal::Stale));
    assert_eq!(inventory.count(&fresh, a), Ok(2));
    assert_eq!(
        inventory.detail(&fresh, key),
        Ok(Some(original[&key].project(key.1)))
    );
    assert_eq!(inventory.count(&independent, b), Ok(1));
    assert_eq!(inventory.records, original);
}

#[test]
fn another_fixture_catalog_with_equal_numeric_grants_has_no_view() {
    let (inventory, a, _, _) = setup();
    let (other, same_a, _, _) = setup();
    assert_eq!(a, same_a);
    let foreign = other.admit(same_a, Reader(1)).unwrap();
    let own = inventory.admit(a, Reader(1)).unwrap();
    let key = ReferenceKey(a, ReferenceId(1));
    assert_eq!(inventory.list(&foreign, a), Err(Refusal::Denied));
    assert_eq!(inventory.count(&foreign, a), Err(Refusal::Denied));
    assert_eq!(inventory.detail(&foreign, key), Err(Refusal::Denied));
    assert_eq!(inventory.count(&own, a), Ok(2));
    assert_eq!(other.count(&foreign, same_a), Ok(2));
}

#[test]
fn view_contains_only_the_four_inert_fields() {
    let (inventory, a, _, _) = setup();
    let scope = inventory.admit(a, Reader(1)).unwrap();
    let value = inventory
        .detail(&scope, ReferenceKey(a, ReferenceId(1)))
        .unwrap()
        .unwrap();
    // Exhaustive destructure: any extra output field requires an explicit
    // change to this contract. No serialization of FixtureRecord or grants.
    let ReferenceView {
        id,
        category,
        status,
        observed_at,
    } = value;
    assert_eq!(id, ReferenceId(1));
    assert_eq!(category, Category::Communication);
    assert_eq!(status, Status::Available);
    assert_eq!(observed_at, ObservedAt(10));
}
