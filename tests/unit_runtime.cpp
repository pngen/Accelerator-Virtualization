// Accelerator Virtualization - runtime semantics unit tests.
// Copyright 2026 Summon Software Labs. Apache License 2.0.
#include <algorithm>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "support.hpp"

namespace {

using av::StatusCode;

}  // namespace

AV_TEST(runtime, virtual_identity_survives_backing_replacement) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const std::vector<av::BackingRecord> backings = fixture.backings_of(device.id);
  AV_REQUIRE(backings.size() >= 1);

  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing(
      "va-alpha", tenant.id, tenant.generation, avtest::permissive_contract(), backings.front().id);
  const av::VirtualAcceleratorId identity = record.id;
  // The first assignment creates binding generation 1.
  AV_EQUAL(record.backing_generation.value(), 1ull);

  AV_PHASE("ASSIGN");
  const av::PhysicalDeviceRecord second = fixture.register_synthetic("synthetic-migratable-2");
  const std::vector<av::BackingRecord> second_backings = fixture.backings_of(second.id);
  AV_REQUIRE(!second_backings.empty());
  auto authority = fixture.for_virtual(record, tenant.id, tenant.generation);
  auto replaced = fixture.runtime().replace_backing(authority, second_backings.front().id, "move");
  AV_RESULT(replaced);

  AV_PHASE("VERIFY");
  auto after = fixture.runtime().raw_virtual(identity);
  AV_RESULT(after);
  AV_EQUAL(after->id.value(), identity.value());
  AV_REQUIRE(after->generation > record.generation);
  AV_EQUAL(after->backing_generation.value(), 2ull);
  AV_REQUIRE(after->backing == second_backings.front().id);
  AV_REQUIRE(after->backing != backings.front().id);
  AV_EQUAL(after->backing_history.size(), static_cast<std::size_t>(2));
  AV_REQUIRE(!after->backing_history.front().current);
  AV_REQUIRE(after->backing_history.back().current);
  const av::AuditReport report = fixture.runtime().audit();
  AV_REQUIRE_MSG(report.clean(), report.canonical());
}

AV_TEST(runtime, attach_requires_backing_and_owner) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingRecord backing = fixture.backings_of(device.id).front();
  const av::TenantRecord owner = fixture.make_tenant("owner");
  const av::TenantRecord stranger = fixture.make_tenant("stranger");

  av::VirtualAcceleratorRecord record =
      fixture.make_virtual("va", owner.id, owner.generation, avtest::permissive_contract());

  AV_PHASE("ATTACH");
  auto authority = fixture.for_virtual(record, owner.id, owner.generation);
  AV_CODE(fixture.runtime().attach(authority), StatusCode::BackingUnavailable);

  auto stranger_authority = fixture.for_virtual(record, stranger.id, stranger.generation);
  AV_CODE(fixture.runtime().attach(stranger_authority), StatusCode::NotAuthorized);

  AV_PHASE("ASSIGN");
  auto assigned = fixture.runtime().assign_backing(authority, backing.id, "assign");
  AV_RESULT(assigned);
  auto refreshed = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(refreshed);
  record = refreshed.take();

  auto lease = fixture.runtime().attach(fixture.for_virtual(record, owner.id, owner.generation));
  AV_RESULT(lease);
  AV_EQUAL(lease->generation.value(), 1ull);
  AV_EQUAL(lease->tenant.value(), owner.id.value());
}

AV_TEST(runtime, stale_virtual_generation_is_rejected) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingRecord backing = fixture.backings_of(device.id).front();
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record =
      fixture.make_virtual("va", tenant.id, tenant.generation, avtest::permissive_contract());

  auto authority = fixture.for_virtual(record, tenant.id, tenant.generation);
  auto assigned = fixture.runtime().assign_backing(authority, backing.id, "assign");
  AV_RESULT(assigned);

  AV_PHASE("VERIFY");
  // The stale authority still names the pre-assignment generation.
  AV_CODE(fixture.runtime().attach(authority), StatusCode::StaleVirtualGeneration);
  auto refreshed = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(refreshed);
  auto lease = fixture.runtime().attach(fixture.for_virtual(refreshed.value(), tenant.id, tenant.generation));
  AV_RESULT(lease);
}

AV_TEST(runtime, stale_epoch_tenant_and_policy_are_rejected) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record =
      fixture.make_virtual("va", tenant.id, tenant.generation, avtest::permissive_contract());
  av::Authority authority = fixture.for_virtual(record, tenant.id, tenant.generation);

  AV_PHASE("VERIFY");
  av::Authority stale_epoch = authority;
  stale_epoch.epoch = av::CoordinatorEpoch::from_value(authority.epoch->value() + 5);
  AV_CODE(fixture.runtime().drain(stale_epoch, "x"), StatusCode::StaleEpoch);

  av::Authority stale_tenant = authority;
  stale_tenant.tenant_generation = av::TenantGeneration::from_value(tenant.generation.value() + 1);
  AV_CODE(fixture.runtime().drain(stale_tenant, "x"), StatusCode::StaleTenant);

  av::Authority unknown_tenant = authority;
  unknown_tenant.tenant = av::TenantId::from_value(9999);
  AV_CODE(fixture.runtime().drain(unknown_tenant, "x"), StatusCode::NotFound);

  av::Authority stale_policy = authority;
  stale_policy.policy_generation = av::PolicyGeneration::from_value(42);
  AV_CODE(fixture.runtime().drain(stale_policy, "x"), StatusCode::StalePolicy);
}

AV_TEST(runtime, lifecycle_rejects_impossible_operations) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingRecord backing = fixture.backings_of(device.id).front();
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record =
      fixture.make_virtual("va", tenant.id, tenant.generation, avtest::permissive_contract());

  AV_PHASE("VERIFY");
  auto authority = fixture.for_virtual(record, tenant.id, tenant.generation);
  AV_CODE(fixture.runtime().activate(authority), StatusCode::NotAttached);
  AV_CODE(fixture.runtime().suspend(authority, "x"), StatusCode::InvalidTransition);

  auto assigned = fixture.runtime().assign_backing(authority, backing.id, "assign");
  AV_RESULT(assigned);
  auto refreshed = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(refreshed);
  record = refreshed.take();

  auto lease = fixture.runtime().attach(fixture.for_virtual(record, tenant.id, tenant.generation));
  AV_RESULT(lease);
  refreshed = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(refreshed);
  record = refreshed.take();

  auto activated = fixture.runtime().activate(fixture.for_virtual(record, tenant.id, tenant.generation));
  AV_RESULT(activated);
  record = activated.take();
  AV_EQUAL(record.state, av::VirtualLifecycleState::Active);

  AV_CODE(fixture.runtime().activate(fixture.for_virtual(record, tenant.id, tenant.generation)),
          StatusCode::InvalidTransition);

  auto retired = fixture.runtime().retire_virtual(fixture.for_virtual(record, tenant.id, tenant.generation), "done");
  AV_RESULT(retired);
  AV_EQUAL(retired->state, av::VirtualLifecycleState::Retired);
  AV_CODE(fixture.runtime().activate(fixture.for_virtual(retired.value(), tenant.id, tenant.generation)),
          StatusCode::VirtualRetired);
  auto report = fixture.runtime().audit();
  AV_REQUIRE(report.clean());
}

AV_TEST(runtime, fenced_virtual_accepts_no_mutation) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingRecord backing = fixture.backings_of(device.id).front();
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record =
      fixture.make_virtual("va", tenant.id, tenant.generation, avtest::permissive_contract());

  AV_PHASE("VERIFY");
  auto fenced = fixture.runtime().fence_virtual(fixture.for_virtual(record, tenant.id, tenant.generation), "seal");
  AV_RESULT(fenced);
  AV_EQUAL(fenced->state, av::VirtualLifecycleState::Fenced);
  auto authority = fixture.for_virtual(fenced.value(), tenant.id, tenant.generation);
  AV_CODE(fixture.runtime().assign_backing(authority, backing.id, "x"), StatusCode::VirtualFenced);
  AV_CODE(fixture.runtime().attach(authority), StatusCode::VirtualFenced);
  // Retirement is the one administrative step that may still follow fencing:
  // a sealed virtual accelerator must remain reclaimable.
  auto retired = fixture.runtime().retire_virtual(authority, "sealed and reclaimed");
  AV_RESULT(retired);
  AV_EQUAL(retired->state, av::VirtualLifecycleState::Retired);
}

AV_TEST(runtime, isolation_unknown_mandatory_is_refused) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-unproven-isolation");
  const av::BackingRecord backing = fixture.backings_of(device.id).front();
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record =
      fixture.make_virtual("va", tenant.id, tenant.generation, avtest::permissive_contract());

  AV_PHASE("VERIFY");
  auto authority = fixture.for_virtual(record, tenant.id, tenant.generation);
  AV_CODE(fixture.runtime().assign_backing(authority, backing.id, "assign"),
          StatusCode::IsolationUnknownMandatory);
}

AV_TEST(runtime, unsupported_backing_can_never_be_assigned) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-unsupported");
  const av::BackingRecord backing = fixture.backings_of(device.id).front();
  AV_EQUAL(backing.provenance, av::Provenance::Unsupported);
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record =
      fixture.make_virtual("va", tenant.id, tenant.generation, avtest::permissive_contract());

  AV_PHASE("VERIFY");
  auto authority = fixture.for_virtual(record, tenant.id, tenant.generation);
  AV_CODE(fixture.runtime().assign_backing(authority, backing.id, "assign"), StatusCode::BackingUnavailable);
}

AV_TEST(runtime, exclusive_contract_refuses_a_shared_backing) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingRecord backing = fixture.backings_of(device.id).front();
  AV_REQUIRE(!backing.exclusive);
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::ResourceContract contract = avtest::permissive_contract();
  contract.exclusivity_required = true;
  av::VirtualAcceleratorRecord record = fixture.make_virtual("va", tenant.id, tenant.generation, contract);

  AV_PHASE("VERIFY");
  auto authority = fixture.for_virtual(record, tenant.id, tenant.generation);
  AV_CODE(fixture.runtime().assign_backing(authority, backing.id, "assign"), StatusCode::ContractViolation);
}

AV_TEST(runtime, memory_budget_is_enforced_before_the_device_is_asked) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingRecord backing = fixture.backings_of(device.id).front();
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::ResourceContract contract = avtest::permissive_contract(1u << 20);
  av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing("va", tenant.id, tenant.generation,
                                                                        contract, backing.id);
  auto lease = fixture.runtime().attach(fixture.for_virtual(record, tenant.id, tenant.generation));
  AV_RESULT(lease);
  auto refreshed = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(refreshed);
  record = refreshed.take();
  auto activated = fixture.runtime().activate(fixture.for_virtual(record, tenant.id, tenant.generation));
  AV_RESULT(activated);
  record = activated.take();

  AV_PHASE("EXECUTE");
  auto authority = fixture.for_lease(record, lease.value(), tenant.id, tenant.generation);
  auto reserved = fixture.runtime().reserve_allocation(authority, 1u << 19);
  AV_RESULT(reserved);
  AV_EQUAL(reserved.value(), 1ull << 19);
  AV_CODE(fixture.runtime().reserve_allocation(authority, (1u << 19) + 1u), StatusCode::ContractViolation);
  AV_OK(fixture.runtime().release_allocation(authority, 1u << 19));
  auto after = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(after);
  AV_EQUAL(after->allocated_bytes, 0ull);
  AV_REQUIRE(fixture.runtime().audit().clean());
}

AV_TEST(runtime, lease_is_fenced_by_backing_replacement) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord first = fixture.register_synthetic("synthetic-migratable");
  const av::PhysicalDeviceRecord second = fixture.register_synthetic("synthetic-migratable-2");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(first.id).front().id);
  auto lease = fixture.runtime().attach(fixture.for_virtual(record, tenant.id, tenant.generation));
  AV_RESULT(lease);
  auto refreshed = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(refreshed);
  record = refreshed.take();

  AV_PHASE("MIGRATE");
  auto replaced = fixture.runtime().replace_backing(fixture.for_virtual(record, tenant.id, tenant.generation),
                                                    fixture.backings_of(second.id).front().id, "move");
  AV_RESULT(replaced);

  AV_PHASE("VERIFY");
  auto stale = fixture.runtime().renew_lease(fixture.for_lease(record, lease.value(), tenant.id, tenant.generation));
  AV_REQUIRE(!stale.ok());
  AV_REQUIRE(stale.status().code() == StatusCode::StaleVirtualGeneration ||
             stale.status().code() == StatusCode::StaleLease ||
             stale.status().code() == StatusCode::LeaseRevoked);
  auto stored = fixture.runtime().get_lease(lease->id);
  AV_RESULT(stored);
  AV_REQUIRE(!av::lease_state_is_live(stored->state));
}

AV_TEST(runtime, revoke_and_detach_are_explicit_and_idempotent) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(device.id).front().id);
  auto lease = fixture.runtime().attach(fixture.for_virtual(record, tenant.id, tenant.generation));
  AV_RESULT(lease);
  auto refreshed = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(refreshed);
  record = refreshed.take();
  const av::LeaseGeneration stored_generation = lease->generation;

  AV_PHASE("REVOKE");
  auto authority = fixture.for_lease(record, lease.value(), tenant.id, tenant.generation);
  AV_OK(fixture.runtime().revoke_lease(authority, "revoked"));
  // The first revocation releases the last attachment, which advances the
  // virtual generation; the repeat uses the refreshed generation so it is
  // refused for the right reason rather than for staleness.
  auto current = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(current);
  record = current.take();
  auto repeated = fixture.for_lease(record, lease.value(), tenant.id, tenant.generation);
  repeated.lease_generation = stored_generation;
  AV_CODE(fixture.runtime().revoke_lease(repeated, "revoked again"), StatusCode::LeaseRevoked);
  AV_CODE(fixture.runtime().detach(repeated), StatusCode::LeaseRevoked);
  auto after = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(after);
  AV_EQUAL(after->active_attachments, 0u);
  AV_EQUAL(after->state, av::VirtualLifecycleState::Provisioned);
}

AV_TEST(runtime, duplicate_request_identity_is_refused) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::TenantRecord tenant = fixture.make_tenant("alpha");

  AV_PHASE("VERIFY");
  av::Authority authority = fixture.epoch_only();
  authority.request = av::RequestId::from_value(7);
  authority.session = 1;
  auto created = fixture.runtime().create_virtual(authority, "va", tenant.id, tenant.generation,
                                                  avtest::permissive_contract());
  AV_RESULT(created);
  AV_CODE(fixture.runtime().create_virtual(authority, "va-2", tenant.id, tenant.generation,
                                           avtest::permissive_contract()),
          StatusCode::DuplicateRequest);

  av::Authority other_session = authority;
  other_session.session = 2;
  auto second = fixture.runtime().create_virtual(other_session, "va-2", tenant.id, tenant.generation,
                                                 avtest::permissive_contract());
  AV_RESULT(second);
}

AV_TEST(runtime, capability_projection_is_bounded_by_contract_and_policy) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::ResourceContract contract = avtest::permissive_contract(3ull * 1024ull * 1024ull);
  contract.max_streams = 3;
  av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, contract, fixture.backings_of(device.id).front().id);

  AV_PHASE("VERIFY");
  const av::CapabilityProjection& projection = record.projection;
  AV_EQUAL(projection.surface.value_or(av::CapabilityKey::MemoryBudgetBytes, 0), 3ull * 1024ull * 1024ull);
  AV_EQUAL(projection.surface.value_or(av::CapabilityKey::MaxStreams, 0), 3ull);
  const av::CapabilityEntry* budget = projection.surface.find(av::CapabilityKey::MemoryBudgetBytes);
  AV_REQUIRE(budget != nullptr);
  AV_EQUAL(budget->verdict, av::CapabilityVerdict::Constrained);
  AV_EQUAL(projection.contract_generation, record.contract.generation);
  AV_EQUAL(projection.backing_generation, record.backing_generation);
  AV_REQUIRE(projection.generation.valid());
}

AV_TEST(runtime, policy_change_invalidates_leases_and_revalidates_bindings) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(device.id).front().id);
  auto lease = fixture.runtime().attach(fixture.for_virtual(record, tenant.id, tenant.generation));
  AV_RESULT(lease);

  AV_PHASE("VERIFY");
  av::VirtualizationPolicy policy = fixture.runtime().policy();
  policy.synthetic_backing_allowed = false;
  auto updated = fixture.runtime().set_policy(fixture.epoch_only(), policy);
  AV_RESULT(updated);
  AV_REQUIRE(updated->generation > av::PolicyGeneration::from_value(1));
  auto stored = fixture.runtime().get_lease(lease->id);
  AV_RESULT(stored);
  AV_REQUIRE(!av::lease_state_is_live(stored->state));
  auto after = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(after);
  AV_EQUAL(after->state, av::VirtualLifecycleState::RecoveryRequired);
  const av::AuditReport report = fixture.runtime().audit();
  AV_REQUIRE_MSG(report.clean(), report.canonical());
}

AV_TEST(runtime, migration_plan_staleness_is_detected) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord first = fixture.register_synthetic("synthetic-migratable");
  const av::PhysicalDeviceRecord second = fixture.register_synthetic("synthetic-migratable-2");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(first.id).front().id);

  AV_PHASE("MIGRATE");
  auto planned = fixture.runtime().plan_migration(
      fixture.for_virtual(record, tenant.id, tenant.generation), fixture.backings_of(second.id).front().id,
      av::MigrationClass::RebindOnly);
  AV_RESULT(planned);
  auto refreshed = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(refreshed);
  record = refreshed.take();
  // Planning alone does not move the lifecycle: the binding change starts when
  // the migration is prepared.
  AV_EQUAL(record.state, av::VirtualLifecycleState::Provisioned);
  AV_REQUIRE(record.migration.valid());

  // A contract update after planning invalidates the plan.
  auto authority = fixture.for_virtual(record, tenant.id, tenant.generation);
  AV_OK(fixture.runtime().update_contract(authority, avtest::permissive_contract(2ull << 20)));
  auto after = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(after);
  record = after.take();

  av::Authority migration_authority = fixture.for_virtual(record, tenant.id, tenant.generation);
  migration_authority.migration = planned->plan.id;
  migration_authority.migration_generation = planned->plan.generation;
  AV_CODE(fixture.runtime().commit_migration(migration_authority), StatusCode::StaleMigration);
}

AV_TEST(runtime, migration_cutover_leaves_one_authoritative_backing) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord first = fixture.register_synthetic("synthetic-migratable");
  const av::PhysicalDeviceRecord second = fixture.register_synthetic("synthetic-migratable-2");
  const av::BackingRecord source = fixture.backings_of(first.id).front();
  const av::BackingRecord destination = fixture.backings_of(second.id).front();
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), source.id);

  AV_PHASE("MIGRATE");
  auto planned = fixture.runtime().plan_migration(fixture.for_virtual(record, tenant.id, tenant.generation),
                                                  destination.id, av::MigrationClass::RebindOnly);
  AV_RESULT(planned);
  auto refreshed = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(refreshed);
  record = refreshed.take();

  av::Authority authority = fixture.for_virtual(record, tenant.id, tenant.generation);
  authority.migration = planned->plan.id;
  authority.migration_generation = planned->plan.generation;
  auto prepared = fixture.runtime().prepare_migration(authority);
  AV_RESULT(prepared);
  AV_EQUAL(prepared->state, av::MigrationState::CommitReady);
  AV_REQUIRE(prepared->source_authoritative);
  AV_REQUIRE(!prepared->destination_authoritative);

  auto during = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(during);
  AV_EQUAL(during->state, av::VirtualLifecycleState::Migrating);
  authority.virtual_generation = during->generation;
  authority.migration_generation = prepared->plan.generation;
  auto committed = fixture.runtime().commit_migration(authority);
  AV_RESULT(committed);
  AV_EQUAL(committed->state, av::MigrationState::Committed);
  AV_REQUIRE(!committed->source_authoritative);
  AV_REQUIRE(committed->destination_authoritative);

  const std::vector<av::BackingAssignment> assignments = fixture.runtime().list_assignments();
  std::size_t authoritative = 0;
  for (const av::BackingAssignment& assignment : assignments) {
    if (assignment.virtual_id == record.id && assignment.authoritative) ++authoritative;
  }
  AV_EQUAL(authoritative, static_cast<std::size_t>(1));

  AV_PHASE("VERIFY");
  auto after = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(after);
  AV_EQUAL(after->id.value(), record.id.value());
  AV_REQUIRE(after->backing == destination.id);
  AV_EQUAL(after->backing_generation.value(), 2ull);

  authority.virtual_generation = after->generation;
  authority.migration_generation = committed->plan.generation;
  auto completed = fixture.runtime().complete_migration(authority);
  AV_RESULT(completed);
  AV_EQUAL(completed->state, av::MigrationState::Completed);
  AV_REQUIRE(fixture.runtime().audit().clean());
}

AV_TEST(runtime, unimplemented_migration_classes_are_refused) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord first = fixture.register_synthetic("synthetic-migratable");
  const av::PhysicalDeviceRecord second = fixture.register_synthetic("synthetic-migratable-2");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(first.id).front().id);

  AV_PHASE("VERIFY");
  auto authority = fixture.for_virtual(record, tenant.id, tenant.generation);
  AV_CODE(fixture.runtime().plan_migration(authority, fixture.backings_of(second.id).front().id,
                                           av::MigrationClass::LiveStateTransfer),
          StatusCode::MigrationUnsupported);
  AV_CODE(fixture.runtime().plan_migration(authority, fixture.backings_of(second.id).front().id,
                                           av::MigrationClass::CheckpointRestore),
          StatusCode::MigrationUnsupported);
  auto explanation = fixture.runtime().explain_migration(record.id);
  AV_RESULT(explanation);
  AV_REQUIRE(explanation->supported);
  AV_REQUIRE(!explanation->live_state_movement);
  AV_REQUIRE(!explanation->state_transfer_required);
  AV_REQUIRE(explanation->reason.find("without execution-state") != std::string::npos);
}

AV_TEST(runtime, retirement_releases_everything) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingRecord backing = fixture.backings_of(device.id).front();
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing("va", tenant.id, tenant.generation,
                                                                        avtest::permissive_contract(), backing.id);
  auto lease = fixture.runtime().attach(fixture.for_virtual(record, tenant.id, tenant.generation));
  AV_RESULT(lease);
  auto refreshed = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(refreshed);
  record = refreshed.take();

  AV_PHASE("REVOKE");
  auto retired = fixture.runtime().retire_virtual(fixture.for_virtual(record, tenant.id, tenant.generation), "eol");
  AV_RESULT(retired);
  AV_EQUAL(retired->state, av::VirtualLifecycleState::Retired);
  AV_EQUAL(retired->active_attachments, 0u);
  AV_REQUIRE(!retired->backing.valid());
  AV_REQUIRE(!retired->assignment.valid());

  auto stored_backing = fixture.runtime().get_backing(backing.id);
  AV_RESULT(stored_backing);
  AV_REQUIRE(!stored_backing->assigned_to.valid());
  const av::AuditReport report = fixture.runtime().audit();
  AV_REQUIRE_MSG(report.clean(), report.canonical());
}

AV_TEST(runtime, tenant_fencing_stops_all_authority) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(device.id).front().id);
  auto lease = fixture.runtime().attach(fixture.for_virtual(record, tenant.id, tenant.generation));
  AV_RESULT(lease);

  AV_PHASE("REVOKE");
  AV_OK(fixture.runtime().fence_tenant(fixture.epoch_only(), tenant.id, tenant.generation, "compromised"));
  auto stored_lease = fixture.runtime().get_lease(lease->id);
  AV_RESULT(stored_lease);
  AV_REQUIRE(!av::lease_state_is_live(stored_lease->state));
  auto stored_tenant = fixture.runtime().get_tenant(tenant.id);
  AV_RESULT(stored_tenant);
  AV_REQUIRE(stored_tenant->fenced);
  AV_EQUAL(stored_tenant->active_attachments, 0u);
  // Unrelated work still succeeds: fencing is scoped to one tenant.
  AV_RESULT(fixture.runtime().create_tenant(fixture.epoch_only(), "gamma", ""));
  const av::AuditReport report = fixture.runtime().audit();
  AV_REQUIRE_MSG(report.clean(), report.canonical());
}

AV_TEST(runtime, ownership_transfer_is_explicit_and_generation_bound) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::TenantRecord owner = fixture.make_tenant("owner");
  const av::TenantRecord successor = fixture.make_tenant("successor");
  av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing(
      "va", owner.id, owner.generation, avtest::permissive_contract(), fixture.backings_of(device.id).front().id);
  auto lease = fixture.runtime().attach(fixture.for_virtual(record, owner.id, owner.generation));
  AV_RESULT(lease);
  auto refreshed = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(refreshed);
  record = refreshed.take();

  AV_PHASE("VERIFY");
  auto transferred = fixture.runtime().transfer_ownership(
      fixture.for_virtual(record, owner.id, owner.generation), successor.id, successor.generation);
  AV_RESULT(transferred);
  auto after = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(after);
  AV_EQUAL(after->owner.value(), successor.id.value());
  AV_EQUAL(after->owner_generation.value(), successor.generation.value());
  AV_EQUAL(after->active_attachments, 0u);
  auto stored_lease = fixture.runtime().get_lease(lease->id);
  AV_RESULT(stored_lease);
  AV_REQUIRE(!av::lease_state_is_live(stored_lease->state));

  // The previous owner keeps no authority at all.
  auto stale = fixture.runtime().raw_virtual(record.id);
  AV_RESULT(stale);
  AV_CODE(fixture.runtime().drain(fixture.for_virtual(stale.value(), owner.id, owner.generation), "x"),
          StatusCode::NotAuthorized);
  const av::AuditReport report = fixture.runtime().audit();
  AV_REQUIRE_MSG(report.clean(), report.canonical());
}

AV_TEST(runtime, snapshot_text_is_deterministic_and_fingerprint_stable) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(device.id).front().id);

  AV_PHASE("VERIFY");
  const std::string first = fixture.runtime().snapshot_text();
  const std::string second = fixture.runtime().snapshot_text();
  AV_EQUAL(first, second);
  const std::uint64_t fingerprint = fixture.runtime().state_fingerprint();
  AV_EQUAL(fixture.runtime().state_fingerprint(), fingerprint);
  AV_REQUIRE(first.find(record.id.str()) != std::string::npos);
  AV_REQUIRE(first.find("virtual_accelerators=1") != std::string::npos);
}

AV_TEST(runtime, restart_advances_epoch_and_keeps_identity_but_not_leases) {
  AV_PHASE("SETUP");
  avtest::ScratchDirectory scratch("restart");
  av::RuntimeOptions options;
  options.name = "restart-test";
  av::StoreOptions store_options;
  store_options.directory = scratch.path();
  store_options.enabled = true;
  auto clock = std::make_shared<av::ManualClock>();

  av::VirtualAcceleratorId identity{};
  av::TenantId tenant_id{};
  {
    auto created = av::make_runtime(options, store_options, clock);
    AV_RESULT(created);
    std::unique_ptr<av::VirtualizationRuntime> runtime = created.take();
    auto session = runtime->register_agent("agent", "local", 1, av::AgentId{});
    AV_RESULT(session);
    auto adapters = av::make_synthetic_backends();
    AV_REQUIRE(!adapters.empty());
    auto found = adapters.front()->discover();
    AV_RESULT(found);
    auto physical = runtime->register_physical(runtime->current_authority(), session->id, session->boot,
                                               found->front());
    AV_RESULT(physical);
    auto tenant = runtime->create_tenant(runtime->current_authority(), "alpha", "");
    AV_RESULT(tenant);
    tenant_id = tenant->id;
    auto record = runtime->create_virtual(runtime->current_authority(), "va", tenant->id, tenant->generation,
                                          avtest::permissive_contract());
    AV_RESULT(record);
    identity = record->id;
    // Assign a backing so the durable relationship exists across the restart.
    for (const av::BackingRecord& backing : runtime->list_backings()) {
      if (backing.physical != physical->id) continue;
      av::Authority assign_authority = runtime->virtual_authority(record->id, record->generation);
      assign_authority.tenant = tenant->id;
      assign_authority.tenant_generation = tenant->generation;
      auto assigned = runtime->assign_backing(assign_authority, backing.id, "assign");
      AV_RESULT(assigned);
      break;
    }
    auto refreshed = runtime->raw_virtual(identity);
    AV_RESULT(refreshed);
    av::Authority attach_authority = runtime->virtual_authority(identity, refreshed->generation);
    attach_authority.tenant = tenant->id;
    attach_authority.tenant_generation = tenant->generation;
    auto lease = runtime->attach(attach_authority);
    AV_RESULT(lease);
    AV_OK(runtime->shutdown());
  }

  AV_PHASE("RECOVER");
  auto reopened = av::make_runtime(options, store_options, clock);
  AV_RESULT(reopened);
  std::unique_ptr<av::VirtualizationRuntime> runtime = reopened.take();
  AV_EQUAL(runtime->epoch().value(), 2ull);
  auto record = runtime->raw_virtual(identity);
  AV_RESULT(record);
  AV_EQUAL(record->id.value(), identity.value());
  AV_EQUAL(record->state, av::VirtualLifecycleState::Provisioned);
  AV_EQUAL(record->active_attachments, 0u);
  for (const av::LeaseRecord& lease : runtime->list_leases()) {
    AV_REQUIRE(!av::lease_state_is_live(lease.state));
  }
  for (const av::BackingRecord& backing : runtime->list_backings()) {
    AV_REQUIRE(!backing.evidence_fresh);
  }
  const av::AuditReport recovered = runtime->audit();
  AV_REQUIRE_MSG(recovered.clean(), recovered.canonical());

  AV_PHASE("ATTACH");
  // Process-local authority is refused, and the backing must be revalidated.
  av::Authority stale_attach = runtime->virtual_authority(identity, record->generation);
  stale_attach.tenant = tenant_id;
  stale_attach.tenant_generation = av::TenantGeneration::from_value(1);
  auto stale = runtime->attach(stale_attach);
  AV_REQUIRE(!stale.ok());
  AV_EQUAL(stale.status().code(), StatusCode::BackingUnavailable);
  (void)tenant_id;
}

AV_TEST(runtime, migration_commit_rechecks_an_exclusive_destination) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord source_device = fixture.register_synthetic("synthetic-migratable");
  const av::PhysicalDeviceRecord partitioned = fixture.register_synthetic("synthetic-hardware-partition");
  const av::BackingRecord source = fixture.backings_of(source_device.id).front();
  const av::BackingRecord destination = fixture.backings_of(partitioned.id).front();
  AV_REQUIRE(destination.exclusive);
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord migrating = fixture.make_virtual_with_backing(
      "migrating", tenant.id, tenant.generation, avtest::permissive_contract(), source.id);
  const av::VirtualAcceleratorRecord holder =
      fixture.make_virtual("holder", tenant.id, tenant.generation, avtest::permissive_contract());

  AV_PHASE("PREPARE");
  auto planned = fixture.runtime().plan_migration(fixture.for_virtual(migrating, tenant.id, tenant.generation),
                                                  destination.id, av::MigrationClass::RebindOnly);
  AV_RESULT(planned);
  auto refreshed = fixture.runtime().raw_virtual(migrating.id);
  AV_RESULT(refreshed);
  migrating = refreshed.take();
  av::Authority authority = fixture.for_virtual(migrating, tenant.id, tenant.generation);
  authority.migration = planned->plan.id;
  authority.migration_generation = planned->plan.generation;
  auto prepared = fixture.runtime().prepare_migration(authority);
  AV_RESULT(prepared);

  // Preparation does not hold the exclusive destination, so another virtual
  // accelerator can become its authoritative holder before the cutover.
  auto taken = fixture.runtime().assign_backing(fixture.for_virtual(holder, tenant.id, tenant.generation),
                                                destination.id, "holder");
  AV_RESULT(taken);

  AV_PHASE("COMMIT");
  auto during = fixture.runtime().raw_virtual(migrating.id);
  AV_RESULT(during);
  authority.virtual_generation = during->generation;
  authority.migration_generation = prepared->plan.generation;
  AV_CODE(fixture.runtime().commit_migration(authority), StatusCode::BackingBusy);

  AV_PHASE("VERIFY");
  auto backing = fixture.runtime().get_backing(destination.id);
  AV_RESULT(backing);
  AV_REQUIRE(backing->assigned_to == holder.id);
  auto after = fixture.runtime().raw_virtual(migrating.id);
  AV_RESULT(after);
  AV_REQUIRE(after->backing == source.id);
  const av::AuditReport report = fixture.runtime().audit();
  AV_REQUIRE_MSG(report.clean(), report.canonical());
}

AV_TEST(runtime, kernel_accounting_requires_a_current_lease_of_that_virtual_accelerator) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingRecord backing = fixture.backings_of(device.id).front();
  AV_REQUIRE(!backing.exclusive);
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::VirtualAcceleratorRecord attached = fixture.make_virtual_with_backing(
      "attached", tenant.id, tenant.generation, avtest::permissive_contract(1u << 20), backing.id);
  const av::VirtualAcceleratorRecord other = fixture.make_virtual_with_backing(
      "other", tenant.id, tenant.generation, avtest::permissive_contract(1u << 20), backing.id);
  auto lease = fixture.runtime().attach(fixture.for_virtual(attached, tenant.id, tenant.generation));
  AV_RESULT(lease);
  auto refreshed = fixture.runtime().raw_virtual(attached.id);
  AV_RESULT(refreshed);
  attached = refreshed.take();

  AV_PHASE("VERIFY");
  // A live lease of one virtual accelerator authorises nothing on another.
  AV_CODE(fixture.runtime().account_kernel(fixture.for_lease(other, lease.value(), tenant.id, tenant.generation), 1),
          StatusCode::NotAttached);
  // The lease generation is part of the authority, never optional.
  av::Authority unversioned = fixture.for_lease(attached, lease.value(), tenant.id, tenant.generation);
  unversioned.lease_generation.reset();
  AV_CODE(fixture.runtime().account_kernel(unversioned, 1), StatusCode::NotAttached);
  auto untouched = fixture.runtime().raw_virtual(other.id);
  AV_RESULT(untouched);
  AV_EQUAL(untouched->kernel_operations, 0ull);

  AV_OK(fixture.runtime().account_kernel(fixture.for_lease(attached, lease.value(), tenant.id, tenant.generation), 2));
  auto counted = fixture.runtime().raw_virtual(attached.id);
  AV_RESULT(counted);
  AV_EQUAL(counted->kernel_operations, 2ull);
  const av::AuditReport report = fixture.runtime().audit();
  AV_REQUIRE_MSG(report.clean(), report.canonical());
}

namespace {

av::VirtualAcceleratorRecord current(avtest::Fixture& fixture, av::VirtualAcceleratorId id) {
  auto record = fixture.runtime().raw_virtual(id);
  if (!record.ok()) throw avtest::Failure("raw_virtual failed: " + record.status().to_string());
  return record.take();
}

av::LeaseRecord attach(avtest::Fixture& fixture, av::VirtualAcceleratorId id, const av::TenantRecord& tenant) {
  auto lease = fixture.runtime().attach(fixture.for_virtual(current(fixture, id), tenant.id, tenant.generation));
  if (!lease.ok()) throw avtest::Failure("attach failed: " + lease.status().to_string());
  return lease.take();
}

av::Authority migration_authority(avtest::Fixture& fixture, av::VirtualAcceleratorId id, const av::TenantRecord& tenant,
                                  const av::MigrationRecord& migration) {
  av::Authority authority = fixture.for_virtual(current(fixture, id), tenant.id, tenant.generation);
  authority.migration = migration.plan.id;
  authority.migration_generation = migration.plan.generation;
  return authority;
}

av::PhysicalDeviceDescriptor synthetic_descriptor(const std::string& adapter_name) {
  for (const auto& adapter : av::make_synthetic_backends()) {
    if (adapter->name() != adapter_name) continue;
    auto found = adapter->discover();
    if (found.ok() && !found->empty()) return found->front();
  }
  throw avtest::Failure("synthetic adapter '" + adapter_name + "' is not available");
}

void require_clean(avtest::Fixture& fixture) {
  const av::AuditReport report = fixture.runtime().audit();
  AV_REQUIRE_MSG(report.clean(), report.canonical());
}

// Keeps everything in memory and refuses to save on demand.
class RefusingStore final : public av::DurableStore {
 public:
  explicit RefusingStore(std::shared_ptr<bool> refuse) : refuse_(std::move(refuse)) {}
  av::Status open() override { return inner_->open(); }
  av::Status apply(const av::VirtualizationState& state, const av::ChangeSet& changes) override {
    if (*refuse_) return av::Status(StatusCode::IoFailure, "the test refuses to save");
    return inner_->apply(state, changes);
  }
  av::Status compact(const av::VirtualizationState& state) override { return inner_->compact(state); }
  av::Result<av::VirtualizationState> load() override { return inner_->load(); }
  av::Status flush() override { return inner_->flush(); }
  av::Status close() override { return inner_->close(); }
  std::string describe() const override { return "refusing-store"; }
  bool present() const override { return inner_->present(); }
  std::uint64_t bytes_written() const override { return inner_->bytes_written(); }
  std::uint64_t write_count() const override { return inner_->write_count(); }
  std::uint64_t compactions() const override { return inner_->compactions(); }
  std::size_t pending_changes() const override { return inner_->pending_changes(); }

 private:
  std::unique_ptr<av::DurableStore> inner_{av::make_memory_store()};
  std::shared_ptr<bool> refuse_;
};

}  // namespace

AV_TEST(runtime, a_weaker_contract_does_not_hide_the_isolation_the_policy_requires) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingRecord backing = fixture.backings_of(device.id).front();
  AV_REQUIRE(backing.isolation.state_of(av::IsolationDimension::Memory) == av::IsolationState::Shared);
  av::VirtualizationPolicy policy = fixture.runtime().policy();
  policy.required_isolation.push_back({av::IsolationDimension::Memory, av::IsolationState::Isolated});
  AV_RESULT(fixture.runtime().set_policy(fixture.epoch_only(), policy));
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::ResourceContract contract = avtest::permissive_contract();
  contract.required_isolation.push_back({av::IsolationDimension::Memory, av::IsolationState::Shared});
  const av::VirtualAcceleratorRecord record = fixture.make_virtual("va", tenant.id, tenant.generation, contract);
  AV_PHASE("VERIFY");
  AV_CODE(fixture.runtime().assign_backing(fixture.for_virtual(record, tenant.id, tenant.generation), backing.id, "x"),
          StatusCode::IsolationUnsatisfied);
}

AV_TEST(runtime, losing_a_shared_device_ends_every_binding_on_it) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingId backing = fixture.backings_of(device.id).front().id;
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId first =
      fixture.make_virtual_with_backing("va-1", tenant.id, tenant.generation, avtest::permissive_contract(), backing).id;
  const av::VirtualAcceleratorId second =
      fixture.make_virtual_with_backing("va-2", tenant.id, tenant.generation, avtest::permissive_contract(), backing).id;
  const av::LeaseRecord first_lease = attach(fixture, first, tenant);
  const av::LeaseRecord second_lease = attach(fixture, second, tenant);
  AV_PHASE("LOSE");
  AV_OK(fixture.runtime().physical_lost(device.id, device.generation, "unplugged"));
  AV_PHASE("VERIFY");
  for (av::VirtualAcceleratorId id : {first, second}) {
    AV_EQUAL(current(fixture, id).state, av::VirtualLifecycleState::RecoveryRequired);
    AV_EQUAL(current(fixture, id).active_attachments, 0u);
  }
  for (av::LeaseId id : {first_lease.id, second_lease.id}) {
    AV_REQUIRE(!av::lease_state_is_live(fixture.runtime().get_lease(id)->state));
  }
  for (const av::BackingAssignment& assignment : fixture.runtime().list_assignments()) {
    AV_REQUIRE(!assignment.authoritative);
  }
  require_clean(fixture);
}

AV_TEST(runtime, another_device_at_the_same_address_ends_every_binding_on_it) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  av::PhysicalDeviceDescriptor descriptor = synthetic_descriptor("synthetic-migratable");
  const av::PhysicalDeviceRecord device = fixture.register_descriptor(descriptor);
  const av::BackingId backing = fixture.backings_of(device.id).front().id;
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId first =
      fixture.make_virtual_with_backing("va-1", tenant.id, tenant.generation, avtest::permissive_contract(), backing).id;
  const av::VirtualAcceleratorId second =
      fixture.make_virtual_with_backing("va-2", tenant.id, tenant.generation, avtest::permissive_contract(), backing).id;
  const av::LeaseRecord lease = attach(fixture, first, tenant);
  AV_PHASE("REPLACE");
  descriptor.model = "another accelerator";
  AV_REQUIRE(fixture.register_descriptor(descriptor).generation > device.generation);
  AV_PHASE("VERIFY");
  AV_EQUAL(current(fixture, first).state, av::VirtualLifecycleState::RecoveryRequired);
  AV_EQUAL(current(fixture, second).state, av::VirtualLifecycleState::RecoveryRequired);
  AV_REQUIRE(!av::lease_state_is_live(fixture.runtime().get_lease(lease.id)->state));
  require_clean(fixture);
}

AV_TEST(runtime, a_former_holder_does_not_release_an_exclusive_backing) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-hardware-partition");
  const av::BackingRecord partition = fixture.backing_by_label(device.id, "partition-0");
  AV_REQUIRE(partition.exclusive);
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId former =
      fixture.make_virtual_with_backing("former", tenant.id, tenant.generation, avtest::permissive_contract(),
                                        partition.id).id;
  AV_OK(fixture.runtime().physical_lost(device.id, device.generation, "gone"));
  fixture.register_synthetic("synthetic-hardware-partition");
  const av::VirtualAcceleratorId holder =
      fixture.make_virtual_with_backing("holder", tenant.id, tenant.generation, avtest::permissive_contract(),
                                        partition.id).id;
  AV_PHASE("RETIRE");
  AV_RESULT(fixture.runtime().retire_virtual(
      fixture.for_virtual(current(fixture, former), tenant.id, tenant.generation), "eol"));
  AV_PHASE("VERIFY");
  AV_REQUIRE(fixture.runtime().get_backing(partition.id)->assigned_to == holder);
  const av::VirtualAcceleratorRecord third =
      fixture.make_virtual("third", tenant.id, tenant.generation, avtest::permissive_contract());
  AV_CODE(fixture.runtime().assign_backing(fixture.for_virtual(third, tenant.id, tenant.generation), partition.id, "x"),
          StatusCode::BackingBusy);
  require_clean(fixture);
}

AV_TEST(runtime, a_lost_binding_can_be_established_again) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingId backing = fixture.backings_of(device.id).front().id;
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId id =
      fixture.make_virtual_with_backing("va", tenant.id, tenant.generation, avtest::permissive_contract(), backing).id;
  AV_OK(fixture.runtime().physical_lost(device.id, device.generation, "gone"));
  fixture.register_synthetic("synthetic-migratable");
  AV_PHASE("VERIFY");
  AV_RESULT(fixture.runtime().assign_backing(
      fixture.for_virtual(current(fixture, id), tenant.id, tenant.generation), backing, "again"));
  attach(fixture, id, tenant);
  require_clean(fixture);
}

AV_TEST(runtime, a_backing_that_is_no_longer_presented_is_gone) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  av::PhysicalDeviceDescriptor descriptor = synthetic_descriptor("synthetic-hardware-partition");
  const av::PhysicalDeviceRecord device = fixture.register_descriptor(descriptor);
  const av::BackingRecord removed = fixture.backing_by_label(device.id, "partition-0");
  const av::BackingRecord kept = fixture.backing_by_label(device.id, "partition-1");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId on_removed =
      fixture.make_virtual_with_backing("va-0", tenant.id, tenant.generation, avtest::permissive_contract(),
                                        removed.id).id;
  const av::VirtualAcceleratorId on_kept =
      fixture.make_virtual_with_backing("va-1", tenant.id, tenant.generation, avtest::permissive_contract(), kept.id).id;
  AV_PHASE("REFRESH");
  AV_REQUIRE(descriptor.backings.front().label == "partition-0");
  descriptor.backings.erase(descriptor.backings.begin());
  fixture.register_descriptor(descriptor);
  AV_PHASE("VERIFY");
  AV_REQUIRE(!fixture.runtime().get_backing(removed.id)->available);
  AV_EQUAL(current(fixture, on_removed).state, av::VirtualLifecycleState::RecoveryRequired);
  AV_EQUAL(current(fixture, on_kept).state, av::VirtualLifecycleState::Provisioned);
  AV_REQUIRE(current(fixture, on_kept).backing == kept.id);
  require_clean(fixture);
}

AV_TEST(runtime, a_policy_change_does_not_unseal_a_fenced_virtual_accelerator) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorRecord record = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(device.id).front().id);
  AV_RESULT(fixture.runtime().fence_virtual(fixture.for_virtual(record, tenant.id, tenant.generation), "sealed"));
  AV_PHASE("VERIFY");
  av::VirtualizationPolicy policy = fixture.runtime().policy();
  policy.synthetic_backing_allowed = false;
  AV_RESULT(fixture.runtime().set_policy(fixture.epoch_only(), policy));
  AV_EQUAL(current(fixture, record.id).state, av::VirtualLifecycleState::Fenced);
  AV_CODE(fixture.runtime().resolve_recovery(
              fixture.for_virtual(current(fixture, record.id), tenant.id, tenant.generation), "revive"),
          StatusCode::InvalidTransition);
  require_clean(fixture);
}

AV_TEST(runtime, a_policy_change_after_a_restart_keeps_the_durable_bindings) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingId backing = fixture.backings_of(device.id).front().id;
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId id =
      fixture.make_virtual_with_backing("va", tenant.id, tenant.generation, avtest::permissive_contract(), backing).id;
  AV_OK(fixture.runtime().shutdown());
  AV_OK(fixture.runtime().start());
  AV_PHASE("POLICY");
  av::VirtualizationPolicy policy = fixture.runtime().policy();
  policy.transparency = av::BackingTransparency::Full;
  AV_RESULT(fixture.runtime().set_policy(fixture.epoch_only(), policy));
  AV_PHASE("VERIFY");
  AV_EQUAL(current(fixture, id).state, av::VirtualLifecycleState::Provisioned);
  AV_REQUIRE(current(fixture, id).backing == backing);
  fixture.attach_agent("again");
  fixture.register_synthetic("synthetic-migratable");
  attach(fixture, id, tenant);
  require_clean(fixture);
}

AV_TEST(runtime, a_lease_ends_with_its_duration) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  av::VirtualizationPolicy policy = fixture.runtime().policy();
  policy.max_lease_duration_micros = 1000;
  AV_RESULT(fixture.runtime().set_policy(fixture.epoch_only(), policy));
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId id = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(device.id).front().id).id;
  const av::LeaseRecord lease = attach(fixture, id, tenant);
  av::Authority authority = fixture.for_lease(current(fixture, id), lease, tenant.id, tenant.generation);
  fixture.clock().advance(999);
  AV_OK(fixture.runtime().authorize_execution(authority));
  AV_PHASE("EXPIRE");
  fixture.clock().advance(1);
  AV_CODE(fixture.runtime().authorize_execution(authority), StatusCode::LeaseExpired);
  AV_CODE(fixture.runtime().reserve_allocation(authority, 16), StatusCode::LeaseExpired);
  AV_CODE(fixture.runtime().renew_lease(authority), StatusCode::LeaseExpired);
  AV_PHASE("VERIFY");
  AV_EQUAL(current(fixture, id).state, av::VirtualLifecycleState::Provisioned);
  AV_EQUAL(current(fixture, id).active_attachments, 0u);
  require_clean(fixture);
  attach(fixture, id, tenant);
  require_clean(fixture);
}

AV_TEST(runtime, backing_evidence_older_than_the_policy_allows_is_stale) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingId backing = fixture.backings_of(device.id).front().id;
  av::VirtualizationPolicy policy = fixture.runtime().policy();
  policy.evidence_max_age_micros = 1000;
  AV_RESULT(fixture.runtime().set_policy(fixture.epoch_only(), policy));
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId bound =
      fixture.make_virtual_with_backing("bound", tenant.id, tenant.generation, avtest::permissive_contract(), backing).id;
  const av::VirtualAcceleratorRecord unbound =
      fixture.make_virtual("unbound", tenant.id, tenant.generation, avtest::permissive_contract());
  AV_PHASE("AGE");
  fixture.clock().advance(1001);
  AV_CODE(fixture.runtime().assign_backing(fixture.for_virtual(unbound, tenant.id, tenant.generation), backing, "x"),
          StatusCode::BackingUnavailable);
  AV_CODE(fixture.runtime().attach(fixture.for_virtual(current(fixture, bound), tenant.id, tenant.generation)),
          StatusCode::BackingUnavailable);
  AV_PHASE("VERIFY");
  fixture.register_synthetic("synthetic-migratable");
  attach(fixture, bound, tenant);
}

AV_TEST(runtime, settled_leases_do_not_use_up_the_lease_bound) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  av::VirtualizationPolicy policy = fixture.runtime().policy();
  policy.max_leases = 2;
  AV_RESULT(fixture.runtime().set_policy(fixture.epoch_only(), policy));
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::BackingId backing = fixture.backings_of(device.id).front().id;
  std::vector<av::VirtualAcceleratorId> ids;
  for (const char* name : {"va-1", "va-2", "va-3"}) {
    ids.push_back(fixture.make_virtual_with_backing(name, tenant.id, tenant.generation, avtest::permissive_contract(),
                                                    backing).id);
  }
  AV_PHASE("ATTACH");
  for (int round = 0; round < 5; ++round) {
    const av::LeaseRecord lease = attach(fixture, ids[0], tenant);
    AV_OK(fixture.runtime().detach(fixture.for_lease(current(fixture, ids[0]), lease, tenant.id, tenant.generation)));
  }
  AV_PHASE("VERIFY");
  attach(fixture, ids[0], tenant);
  attach(fixture, ids[1], tenant);
  AV_CODE(fixture.runtime().attach(fixture.for_virtual(current(fixture, ids[2]), tenant.id, tenant.generation)),
          StatusCode::LimitExceeded);
  require_clean(fixture);
}

AV_TEST(runtime, ended_migrations_do_not_use_up_the_migration_bound) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord first = fixture.register_synthetic("synthetic-migratable");
  const av::PhysicalDeviceRecord second = fixture.register_synthetic("synthetic-migratable-2");
  av::VirtualizationPolicy policy = fixture.runtime().policy();
  policy.max_migrations = 2;
  AV_RESULT(fixture.runtime().set_policy(fixture.epoch_only(), policy));
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId id = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(first.id).front().id).id;
  AV_PHASE("VERIFY");
  for (int round = 0; round < 5; ++round) {
    auto planned = fixture.runtime().plan_migration(
        fixture.for_virtual(current(fixture, id), tenant.id, tenant.generation),
        fixture.backings_of(second.id).front().id, av::MigrationClass::RebindOnly);
    AV_RESULT(planned);
    AV_RESULT(fixture.runtime().abort_migration(migration_authority(fixture, id, tenant, planned.value()), "no"));
  }
  require_clean(fixture);
}

AV_TEST(runtime, a_migration_whose_plan_went_stale_can_be_aborted) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord first = fixture.register_synthetic("synthetic-migratable");
  const av::PhysicalDeviceRecord second = fixture.register_synthetic("synthetic-migratable-2");
  const av::BackingId destination = fixture.backings_of(second.id).front().id;
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId id = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(first.id).front().id).id;
  auto planned = fixture.runtime().plan_migration(
      fixture.for_virtual(current(fixture, id), tenant.id, tenant.generation), destination,
      av::MigrationClass::RebindOnly);
  AV_RESULT(planned);
  auto prepared = fixture.runtime().prepare_migration(migration_authority(fixture, id, tenant, planned.value()));
  AV_RESULT(prepared);
  AV_PHASE("DRIFT");
  AV_RESULT(fixture.runtime().set_policy(fixture.epoch_only(), fixture.runtime().policy()));
  AV_CODE(fixture.runtime().commit_migration(migration_authority(fixture, id, tenant, prepared.value())),
          StatusCode::StalePolicy);
  AV_PHASE("VERIFY");
  auto aborted = fixture.runtime().abort_migration(migration_authority(fixture, id, tenant, prepared.value()), "drift");
  AV_RESULT(aborted);
  AV_REQUIRE(aborted->source_authoritative);
  AV_EQUAL(current(fixture, id).state, av::VirtualLifecycleState::Provisioned);
  AV_RESULT(fixture.runtime().plan_migration(fixture.for_virtual(current(fixture, id), tenant.id, tenant.generation),
                                             destination, av::MigrationClass::RebindOnly));
  require_clean(fixture);
}

AV_TEST(runtime, a_performed_cutover_is_completed_after_the_tenant_attached_again) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord first = fixture.register_synthetic("synthetic-migratable");
  const av::PhysicalDeviceRecord second = fixture.register_synthetic("synthetic-migratable-2");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId id = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(first.id).front().id).id;
  auto planned = fixture.runtime().plan_migration(
      fixture.for_virtual(current(fixture, id), tenant.id, tenant.generation),
      fixture.backings_of(second.id).front().id, av::MigrationClass::RebindOnly);
  AV_RESULT(planned);
  auto prepared = fixture.runtime().prepare_migration(migration_authority(fixture, id, tenant, planned.value()));
  AV_RESULT(prepared);
  auto committed = fixture.runtime().commit_migration(migration_authority(fixture, id, tenant, prepared.value()));
  AV_RESULT(committed);
  AV_PHASE("ATTACH");
  attach(fixture, id, tenant);
  AV_PHASE("VERIFY");
  auto completed = fixture.runtime().complete_migration(migration_authority(fixture, id, tenant, committed.value()));
  AV_RESULT(completed);
  AV_EQUAL(completed->state, av::MigrationState::Completed);
  require_clean(fixture);
}

AV_TEST(runtime, a_contract_change_ends_the_leases_granted_under_the_old_one) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId id = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(device.id).front().id).id;
  const av::LeaseRecord lease = attach(fixture, id, tenant);
  AV_PHASE("UPDATE");
  AV_RESULT(fixture.runtime().update_contract(
      fixture.for_virtual(current(fixture, id), tenant.id, tenant.generation), avtest::permissive_contract(1u << 20)));
  AV_PHASE("VERIFY");
  AV_REQUIRE(!av::lease_state_is_live(fixture.runtime().get_lease(lease.id)->state));
  require_clean(fixture);
  attach(fixture, id, tenant);
  require_clean(fixture);
}

AV_TEST(runtime, a_transfer_leaves_the_other_attachments_of_the_source_alone) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::BackingId backing = fixture.backings_of(device.id).front().id;
  const av::TenantRecord source = fixture.make_tenant("source");
  const av::TenantRecord successor = fixture.make_tenant("successor");
  const av::VirtualAcceleratorId moved =
      fixture.make_virtual_with_backing("moved", source.id, source.generation, avtest::permissive_contract(), backing).id;
  const av::VirtualAcceleratorId kept =
      fixture.make_virtual_with_backing("kept", source.id, source.generation, avtest::permissive_contract(), backing).id;
  attach(fixture, moved, source);
  attach(fixture, kept, source);
  AV_PHASE("TRANSFER");
  AV_RESULT(fixture.runtime().transfer_ownership(
      fixture.for_virtual(current(fixture, moved), source.id, source.generation), successor.id, successor.generation));
  AV_PHASE("VERIFY");
  AV_EQUAL(fixture.runtime().get_tenant(source.id)->active_attachments, 1u);
  require_clean(fixture);
  AV_RESULT(fixture.runtime().fence_virtual(
      fixture.for_virtual(current(fixture, moved), successor.id, successor.generation), "sealed"));
  AV_CODE(fixture.runtime().transfer_ownership(
              fixture.for_virtual(current(fixture, moved), successor.id, successor.generation), source.id,
              source.generation),
          StatusCode::VirtualFenced);
}

AV_TEST(runtime, what_a_fenced_tenant_held_can_be_reclaimed) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-hardware-partition");
  const av::BackingRecord partition = fixture.backings_of(device.id).front();
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId id =
      fixture.make_virtual_with_backing("va", tenant.id, tenant.generation, avtest::permissive_contract(),
                                        partition.id).id;
  attach(fixture, id, tenant);
  AV_OK(fixture.runtime().fence_tenant(fixture.epoch_only(), tenant.id, tenant.generation, "compromised"));
  AV_PHASE("VERIFY");
  // What the tenant itself still knows is stale; the generation the fence
  // produced reclaims, and does nothing else.
  AV_CODE(fixture.runtime().retire_virtual(fixture.for_virtual(current(fixture, id), tenant.id, tenant.generation), "x"),
          StatusCode::StaleTenant);
  const av::TenantGeneration now = fixture.runtime().get_tenant(tenant.id)->generation;
  AV_CODE(fixture.runtime().fence_virtual(fixture.for_virtual(current(fixture, id), tenant.id, now), "x"),
          StatusCode::TenantFenced);
  AV_RESULT(fixture.runtime().retire_virtual(fixture.for_virtual(current(fixture, id), tenant.id, now), "reclaimed"));
  AV_REQUIRE(!fixture.runtime().get_backing(partition.id)->assigned_to.valid());
  require_clean(fixture);
}

AV_TEST(runtime, the_budget_comes_back_when_the_agent_or_the_coordinator_is_gone) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId id = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(1u << 20),
      fixture.backings_of(device.id).front().id).id;
  av::LeaseRecord lease = attach(fixture, id, tenant);
  AV_RESULT(fixture.runtime().reserve_allocation(
      fixture.for_lease(current(fixture, id), lease, tenant.id, tenant.generation), 1u << 20));
  AV_PHASE("DISCONNECT");
  AV_OK(fixture.runtime().agent_disconnected(fixture.agent_id(), fixture.agent_boot()));
  AV_EQUAL(current(fixture, id).allocated_bytes, 0ull);
  AV_REQUIRE(!fixture.backings_of(device.id).front().available);
  require_clean(fixture);
  fixture.attach_agent("again");
  fixture.register_synthetic("synthetic-migratable");
  AV_RESULT(fixture.runtime().reserve_allocation(
      fixture.for_lease(current(fixture, id), lease, tenant.id, tenant.generation), 1u << 20));
  AV_PHASE("RESTART");
  AV_OK(fixture.runtime().shutdown());
  AV_OK(fixture.runtime().start());
  AV_EQUAL(current(fixture, id).allocated_bytes, 0ull);
  AV_EQUAL(fixture.runtime().accounting().bytes_allocated_current, 0ull);
  require_clean(fixture);
}

AV_TEST(runtime, an_allocation_cannot_wrap_the_accounting) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  // A contract without a memory ceiling.
  const av::VirtualAcceleratorId id = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(0), fixture.backings_of(device.id).front().id).id;
  const av::LeaseRecord lease = attach(fixture, id, tenant);
  av::Authority authority = fixture.for_lease(current(fixture, id), lease, tenant.id, tenant.generation);
  AV_RESULT(fixture.runtime().reserve_allocation(authority, 100));
  AV_PHASE("VERIFY");
  AV_REQUIRE(!fixture.runtime().reserve_allocation(authority, ~0ull - 50).ok());
  AV_EQUAL(current(fixture, id).allocated_bytes, 100ull);
  // A reservation is not repeated for a request that was already processed.
  authority.request = av::RequestId::from_value(3);
  authority.session = 8;
  AV_RESULT(fixture.runtime().reserve_allocation(authority, 1));
  AV_CODE(fixture.runtime().reserve_allocation(authority, 1), StatusCode::DuplicateRequest);
  AV_EQUAL(current(fixture, id).allocated_bytes, 101ull);
}

AV_TEST(runtime, a_stronger_backing_does_not_raise_a_contract_limit) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  av::PhysicalDeviceDescriptor descriptor = synthetic_descriptor("synthetic-migratable");
  av::CapabilityEntry streams;
  streams.key = av::CapabilityKey::MaxStreams;
  streams.verdict = av::CapabilityVerdict::Supported;
  streams.value = 128;
  streams.provenance = "synthetic-evidence";
  descriptor.backings.front().capabilities.set(streams);
  av::CapabilityEntry migration = streams;
  migration.key = av::CapabilityKey::MigrationSupport;
  descriptor.backings.front().capabilities.set(migration);
  const av::PhysicalDeviceRecord device = fixture.register_descriptor(descriptor);
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  av::ResourceContract contract = avtest::permissive_contract();
  contract.max_streams = 3;
  contract.migration_allowed = false;
  contract.allowed_migration_classes.clear();
  AV_PHASE("VERIFY");
  const av::CapabilityProjection projection = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, contract, fixture.backings_of(device.id).front().id).projection;
  AV_EQUAL(projection.surface.value_or(av::CapabilityKey::MaxStreams, 0), 3ull);
  AV_REQUIRE(!projection.surface.supported(av::CapabilityKey::MigrationSupport));
}

AV_TEST(runtime, a_forbidden_capability_is_withheld_without_a_backing_too) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  av::VirtualizationPolicy policy = fixture.runtime().policy();
  policy.forbidden_capabilities = {av::CapabilityKey::MaxStreams, av::CapabilityKey::VendorVisible};
  AV_RESULT(fixture.runtime().set_policy(fixture.epoch_only(), policy));
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  AV_PHASE("VERIFY");
  const av::CapabilityProjection projection =
      fixture.make_virtual("va", tenant.id, tenant.generation, avtest::permissive_contract()).projection;
  AV_REQUIRE(projection.surface.find(av::CapabilityKey::MaxStreams) == nullptr);
  AV_REQUIRE(projection.surface.find(av::CapabilityKey::VendorVisible) == nullptr);
  AV_EQUAL(projection.hidden.size(), static_cast<std::size_t>(2));
}

AV_TEST(runtime, an_opaque_view_names_no_mechanism) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorId id = fixture.make_virtual_with_backing(
      "va", tenant.id, tenant.generation, avtest::permissive_contract(), fixture.backings_of(device.id).front().id).id;
  AV_PHASE("VERIFY");
  auto summary = fixture.runtime().query_virtual(fixture.epoch_only(), id);
  AV_RESULT(summary);
  AV_REQUIRE(summary->backing_class == av::BackingClass::SyntheticMigratable);
  av::VirtualizationPolicy policy = fixture.runtime().policy();
  policy.transparency = av::BackingTransparency::Opaque;
  AV_RESULT(fixture.runtime().set_policy(fixture.epoch_only(), policy));
  auto opaque = fixture.runtime().query_virtual(fixture.epoch_only(), id);
  AV_RESULT(opaque);
  AV_REQUIRE(opaque->backing_class == av::BackingClass::Unknown);
  AV_REQUIRE(opaque->backing_provenance == av::Provenance::Unknown);
  AV_REQUIRE(opaque->backing_mechanism.empty());
  AV_REQUIRE(opaque->projection.mechanism.empty());
}

AV_TEST(runtime, a_refresh_must_describe_the_device_it_names) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  const av::PhysicalDeviceRecord first = fixture.register_synthetic("synthetic-migratable");
  const av::PhysicalDeviceRecord second = fixture.register_synthetic("synthetic-migratable-2");
  AV_PHASE("VERIFY");
  AV_CODE(fixture.runtime().refresh_physical(fixture.epoch_only(), first.id, first.generation,
                                             synthetic_descriptor("synthetic-migratable-2")),
          StatusCode::InvalidArgument);
  AV_EQUAL(fixture.runtime().get_physical(second.id)->evidence, second.evidence);
  AV_RESULT(fixture.runtime().refresh_physical(fixture.epoch_only(), first.id, first.generation,
                                               synthetic_descriptor("synthetic-migratable")));
}

AV_TEST(runtime, a_known_device_is_refreshed_while_the_registry_is_full) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  fixture.attach_agent();
  av::PhysicalDeviceDescriptor descriptor;
  descriptor.vendor = "synthetic";
  descriptor.model = "filler";
  descriptor.provenance = av::Provenance::Synthetic;
  for (int index = 0; index < 4096; ++index) {
    descriptor.stable_key = "synthetic:filler:" + std::to_string(index);
    fixture.register_descriptor(descriptor);
  }
  AV_PHASE("VERIFY");
  AV_RESULT(fixture.runtime().register_physical(fixture.epoch_only(), fixture.agent_id(), fixture.agent_boot(),
                                                descriptor));
  descriptor.stable_key = "synthetic:one-too-many";
  AV_CODE(fixture.runtime().register_physical(fixture.epoch_only(), fixture.agent_id(), fixture.agent_boot(),
                                              descriptor),
          StatusCode::LimitExceeded);
}

AV_TEST(runtime, a_refused_save_leaves_no_trace_in_memory) {
  AV_PHASE("SETUP");
  auto refuse = std::make_shared<bool>(false);
  av::VirtualizationRuntime runtime(av::RuntimeOptions{}, std::make_unique<RefusingStore>(refuse),
                                    std::make_shared<av::ManualClock>());
  AV_OK(runtime.start());
  // Fill the bounded decision and audit tails.
  for (std::size_t index = 0; index < av::kDecisionCapacity + 8; ++index) {
    AV_REQUIRE(!runtime.physical_lost(av::PhysicalDeviceId::from_value(1), av::PhysicalDeviceGeneration::initial(), "").ok());
  }
  auto before = runtime.snapshot_state();
  AV_RESULT(before);
  AV_PHASE("REFUSE");
  *refuse = true;
  AV_CODE(runtime.create_tenant(runtime.current_authority(), "alpha", ""), StatusCode::IoFailure);
  AV_REQUIRE(!runtime.register_agent("agent", "in-process", 1, av::AgentId{}).ok());
  AV_PHASE("VERIFY");
  auto after = runtime.snapshot_state();
  AV_RESULT(after);
  AV_EQUAL(av::state_fingerprint(after.value()), av::state_fingerprint(before.value()));
  AV_REQUIRE(runtime.list_agents().empty());
}

AV_TEST(runtime, a_policy_below_the_present_count_still_loads) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture(true);
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  fixture.make_tenant("beta");
  const av::VirtualAcceleratorRecord first =
      fixture.make_virtual("va-1", tenant.id, tenant.generation, avtest::permissive_contract());
  fixture.make_virtual("va-2", tenant.id, tenant.generation, avtest::permissive_contract());
  av::VirtualizationPolicy policy = fixture.runtime().policy();
  policy.max_virtual_accelerators = 1;
  policy.max_tenants = 1;
  AV_RESULT(fixture.runtime().set_policy(fixture.epoch_only(), policy));
  AV_PHASE("RESTART");
  AV_OK(fixture.runtime().shutdown());
  AV_OK(fixture.runtime().start());
  AV_PHASE("VERIFY");
  AV_EQUAL(current(fixture, first.id).name, first.name);
  AV_CODE(fixture.runtime().create_virtual(fixture.epoch_only(), "va-3", tenant.id, tenant.generation,
                                           avtest::permissive_contract()),
          StatusCode::LimitExceeded);
}

AV_TEST(runtime, a_retired_virtual_accelerator_takes_no_place) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture;
  av::VirtualizationPolicy policy = fixture.runtime().policy();
  policy.max_virtual_accelerators = 1;
  AV_RESULT(fixture.runtime().set_policy(fixture.epoch_only(), policy));
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  AV_PHASE("VERIFY");
  for (int round = 0; round < 3; ++round) {
    const av::VirtualAcceleratorRecord record =
        fixture.make_virtual("va", tenant.id, tenant.generation, avtest::permissive_contract());
    AV_CODE(fixture.runtime().create_virtual(fixture.epoch_only(), "too-many", tenant.id, tenant.generation,
                                             avtest::permissive_contract()),
            StatusCode::LimitExceeded);
    AV_RESULT(fixture.runtime().retire_virtual(fixture.for_virtual(record, tenant.id, tenant.generation), "eol"));
  }
}

AV_TEST(runtime, a_long_reason_does_not_make_the_state_unreadable) {
  AV_PHASE("SETUP");
  avtest::Fixture fixture(true);
  fixture.attach_agent();
  const av::PhysicalDeviceRecord device = fixture.register_synthetic("synthetic-migratable");
  const av::TenantRecord tenant = fixture.make_tenant("alpha");
  const av::VirtualAcceleratorRecord record =
      fixture.make_virtual("va", tenant.id, tenant.generation, avtest::permissive_contract());
  AV_RESULT(fixture.runtime().assign_backing(fixture.for_virtual(record, tenant.id, tenant.generation),
                                             fixture.backings_of(device.id).front().id, std::string(70000, 'r')));
  AV_PHASE("RESTART");
  AV_OK(fixture.runtime().shutdown());
  AV_OK(fixture.runtime().start());
  AV_PHASE("VERIFY");
  AV_REQUIRE(current(fixture, record.id).backing.valid());
}
