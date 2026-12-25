// Accelerator Virtualization - real multiprocess proof.
// Copyright 2026 Summon Software Labs. Apache License 2.0.
//
// Every case here starts real operating-system processes: the coordinator and
// the agent are separate executables communicating over TCP loopback. No
// thread is substituted for a process claim.
#include <algorithm>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include "av/client.hpp"
#include "av/persistence.hpp"
#include "av/socket.hpp"
#include "process.hpp"
#include "support.hpp"

namespace {

using av::Byte;
using av::ByteSpan;
using av::FieldReader;
using av::FieldWriter;
using av::StatusCode;
using av::Status;

// What the agent of this build can be started with.
#ifdef AV_WITH_CUDA
constexpr const char* kAgentBackends = "synthetic,cuda";
#else
constexpr const char* kAgentBackends = "synthetic";
#endif

struct Stack {
  avtest::ScratchDirectory scratch;
  avtest::ChildProcess coordinator;
  avtest::ChildProcess agent;
  std::uint16_t port{0};
  av::ControlClient client;

  explicit Stack(const std::string& label) : scratch(label) {}

  void start_coordinator(const std::vector<std::string>& extra = {}) {
    std::vector<std::string> arguments = {"--port", "0", "--state-dir", scratch.file("state"), "--name",
                                          "multiprocess"};
    arguments.insert(arguments.end(), extra.begin(), extra.end());
    auto spawned = avtest::ChildProcess::spawn(avtest::sibling_executable("av_coordinator"), arguments);
    if (!spawned.ok()) throw avtest::Failure("spawning the coordinator failed: " + spawned.status().to_string());
    coordinator = spawned.take();
    if (!coordinator.wait_for("AV_COORDINATOR READY", 30000)) {
      throw avtest::Failure("the coordinator did not become ready: " + coordinator.output());
    }
    const std::string marker = "port=";
    const std::size_t position = coordinator.output().find(marker);
    if (position == std::string::npos) throw avtest::Failure("no port in the coordinator banner");
    port = static_cast<std::uint16_t>(std::stoul(coordinator.output().substr(position + marker.size())));
  }

  void start_agent(const std::string& name = "agent") {
    auto spawned = avtest::ChildProcess::spawn(
        avtest::sibling_executable("av_agent"),
        {"--coordinator", "127.0.0.1:" + std::to_string(port), "--name", name, "--backends", kAgentBackends});
    if (!spawned.ok()) throw avtest::Failure("spawning the agent failed: " + spawned.status().to_string());
    agent = spawned.take();
    if (!agent.wait_for("AV_AGENT READY", 60000)) {
      throw avtest::Failure("the agent did not become ready: " + agent.output());
    }
  }

  void connect(const std::string& name = "harness", av::Role role = av::Role::Client) {
    av::ClientOptions options;
    options.host = "127.0.0.1";
    options.port = port;
    options.name = name;
    options.role = role;
    auto connected = av::ControlClient::connect(options);
    if (!connected.ok()) throw avtest::Failure("connecting failed: " + connected.status().to_string());
    client = connected.take();
  }

  static void require(const av::Result<FieldReader>& result) {
    if (!result.ok()) throw avtest::Failure("call failed: " + result.status().to_string());
  }

  static Status expect_failure(const av::Result<FieldReader>& result, StatusCode code) {
    if (result.ok()) return Status(StatusCode::Internal, "expected a failure but the call succeeded");
    if (result.status().code() != code) {
      return Status(StatusCode::Internal, "expected " + std::string(av::code_name(code)) + " but got " +
                                              result.status().to_string());
    }
    return Status{};
  }

  av::Result<FieldReader> call(av::MessageType type, const FieldWriter& fields) {
    return client.call(type, fields);
  }

  void stop_agent() {
    if (agent.running()) {
      agent.kill();
      agent.wait();
    }
  }

  void shutdown() {
    if (client.open()) {
      FieldWriter fields;
      auto response = client.call(av::MessageType::Shutdown, fields);
      (void)response;
      client.close();
    }
    // A coordinator that does not stop is a defect to diagnose, never one to
    // hide by killing it, so this waits for the exit without a deadline.
    coordinator.wait();
    if (coordinator.output().find("AV_COORDINATOR STOPPED") == std::string::npos) {
      throw avtest::Failure("the coordinator exited without stopping cleanly: " + coordinator.output());
    }
    stop_agent();
  }

  ~Stack() { stop_agent(); }
};

av::VirtualAcceleratorId create_virtual(Stack& stack, const std::string& name, std::uint64_t tenant,
                                        std::uint64_t memory_bytes) {
  av::ResourceContract contract = avtest::permissive_contract(memory_bytes);
  const std::vector<Byte> blob = av::encode_contract_blob(contract);
  FieldWriter fields;
  fields.str(av::kFieldVirtualName, name);
  fields.u64(av::kFieldTenantId, tenant);
  fields.u64(av::kFieldTenantGeneration, 1);
  fields.bytes(av::kFieldContractBlob, ByteSpan{blob.data(), blob.size()});
  auto response = stack.call(av::MessageType::CreateVirtual, fields);
  Stack::require(response);
  return av::VirtualAcceleratorId::from_value(response->u64(av::kFieldVirtualId).value_or(0));
}

struct Remote {
  av::VirtualAcceleratorId id{};
  std::uint64_t generation{0};
  std::uint64_t backing_generation{0};
  av::BackingId backing{};
  av::VirtualLifecycleState state{av::VirtualLifecycleState::Created};
};

Remote fetch(Stack& stack, av::VirtualAcceleratorId id) {
  FieldWriter fields;
  fields.u64(av::kFieldVirtualId, id.value());
  auto response = stack.call(av::MessageType::Query, fields);
  Stack::require(response);
  auto blob = response->bytes(av::kFieldViewBlob);
  if (!blob.has_value()) throw avtest::Failure("no view was returned");
  auto view = av::decode_view(*blob);
  if (!view.ok()) throw avtest::Failure("view decode failed: " + view.status().to_string());
  Remote remote;
  remote.id = view->id;
  remote.generation = view->generation.value();
  remote.backing_generation = view->backing_generation.value();
  remote.backing = view->backing;
  remote.state = view->state;
  return remote;
}

std::vector<av::BackingRecord> list_backings(Stack& stack) {
  FieldWriter fields;
  auto response = stack.call(av::MessageType::ListBackings, fields);
  Stack::require(response);
  std::vector<av::BackingRecord> out;
  for (const auto& entry : response->nested_list(av::kFieldBlobs)) {
    if (!entry.ok()) continue;
    auto blob = entry->bytes(av::kFieldBackingBlob);
    if (!blob.has_value()) continue;
    auto record = av::decode_backing_record(*blob);
    if (record.ok()) out.push_back(record.take());
  }
  return out;
}

av::BackingRecord find_backing(const std::vector<av::BackingRecord>& backings, av::Provenance provenance,
                               av::BackingClass klass) {
  for (const av::BackingRecord& backing : backings) {
    if (backing.provenance == provenance && backing.klass == klass) return backing;
  }
  return av::BackingRecord{};
}

std::uint64_t create_tenant(Stack& stack, const std::string& name) {
  FieldWriter fields;
  fields.str(av::kFieldTenantName, name);
  auto response = stack.call(av::MessageType::CreateTenant, fields);
  Stack::require(response);
  return response->u64(av::kFieldTenantId).value_or(0);
}

}  // namespace

AV_TEST(multiprocess, lifecycle_tenancy_and_backing_replacement) {
  AV_PHASE("SETUP");
  Stack stack("lifecycle");
  stack.start_coordinator({"--transparency", "FULL"});
  stack.start_agent();
  stack.connect();
  AV_NOTE("coordinator_port=" + std::to_string(stack.port));

  AV_PHASE("REGISTER");
  const std::vector<av::BackingRecord> backings = list_backings(stack);
  AV_REQUIRE(backings.size() >= 4);
  const av::BackingRecord source =
      find_backing(backings, av::Provenance::Synthetic, av::BackingClass::SyntheticMigratable);
  AV_REQUIRE(source.id.valid());

  AV_PHASE("CREATE");
  const std::uint64_t a = create_tenant(stack, "tenant-a");
  const std::uint64_t b = create_tenant(stack, "tenant-b");
  AV_REQUIRE(a != b);
  const av::VirtualAcceleratorId virtual_id = create_virtual(stack, "va-a", a, 1u << 20);
  AV_REQUIRE(virtual_id.valid());

  FieldWriter assign;
  assign.u64(av::kFieldVirtualId, virtual_id.value());
  assign.u64(av::kFieldVirtualGeneration, 1);
  assign.u64(av::kFieldTenantId, a);
  assign.u64(av::kFieldTenantGeneration, 1);
  assign.u64(av::kFieldBackingId, source.id.value());
  auto assigned = stack.call(av::MessageType::AssignBacking, assign);
  Stack::require(assigned);
  AV_EQUAL(assigned->u64(av::kFieldBackingGeneration).value_or(0), 1ull);
  const std::uint64_t after_assign = assigned->u64(av::kFieldVirtualGeneration).value_or(0);

  AV_PHASE("ATTACH");
  FieldWriter attach;
  attach.u64(av::kFieldVirtualId, virtual_id.value());
  attach.u64(av::kFieldVirtualGeneration, after_assign);
  attach.u64(av::kFieldTenantId, a);
  attach.u64(av::kFieldTenantGeneration, 1);
  auto lease = stack.call(av::MessageType::Attach, attach);
  Stack::require(lease);
  const std::uint64_t lease_id = lease->u64(av::kFieldLeaseId).value_or(0);
  const std::uint64_t lease_generation = lease->u64(av::kFieldLeaseGeneration).value_or(0);
  const std::uint64_t after_attach = lease->u64(av::kFieldVirtualGeneration).value_or(0);
  AV_REQUIRE(lease_id != 0);

  AV_PHASE("VERIFY");
  Remote record = fetch(stack, virtual_id);
  AV_EQUAL(record.id.value(), virtual_id.value());

  // Tenant B must not be able to mutate or use tenant A's virtual accelerator.
  FieldWriter intruder;
  intruder.u64(av::kFieldVirtualId, virtual_id.value());
  intruder.u64(av::kFieldVirtualGeneration, after_attach);
  intruder.u64(av::kFieldTenantId, b);
  intruder.u64(av::kFieldTenantGeneration, 1);
  AV_OK(Stack::expect_failure(stack.call(av::MessageType::Detach, intruder), StatusCode::NotAuthorized));
  AV_OK(Stack::expect_failure(stack.call(av::MessageType::DrainVirtual, intruder), StatusCode::NotAuthorized));

  FieldWriter stale = attach;
  stale.u64(av::kFieldVirtualGeneration, after_assign);
  AV_OK(Stack::expect_failure(stack.call(av::MessageType::Attach, stale), StatusCode::StaleVirtualGeneration));

  AV_PHASE("MIGRATE");
  const av::BackingRecord destination =
      find_backing(backings, av::Provenance::Synthetic, av::BackingClass::SyntheticHardwarePartition);
  AV_REQUIRE(destination.id.valid());
  FieldWriter replace;
  replace.u64(av::kFieldVirtualId, virtual_id.value());
  replace.u64(av::kFieldVirtualGeneration, after_attach);
  replace.u64(av::kFieldTenantId, a);
  replace.u64(av::kFieldTenantGeneration, 1);
  replace.u64(av::kFieldBackingId, destination.id.value());
  replace.str(av::kFieldReason, "replacement proof");
  auto replaced = stack.call(av::MessageType::ReplaceBacking, replace);
  Stack::require(replaced);
  AV_EQUAL(replaced->u64(av::kFieldBackingGeneration).value_or(0), 2ull);

  AV_PHASE("VERIFY");
  const Remote after = fetch(stack, virtual_id);
  AV_EQUAL(after.id.value(), virtual_id.value());
  AV_EQUAL(after.backing_generation, 2ull);
  AV_REQUIRE(after.backing == destination.id);

  // The lease granted before the replacement must be stale now.
  FieldWriter revoke;
  revoke.u64(av::kFieldVirtualId, virtual_id.value());
  revoke.u64(av::kFieldVirtualGeneration, after.generation);
  revoke.u64(av::kFieldTenantId, a);
  revoke.u64(av::kFieldTenantGeneration, 1);
  revoke.u64(av::kFieldLeaseId, lease_id);
  revoke.u64(av::kFieldLeaseGeneration, lease_generation);
  auto stale_lease = stack.call(av::MessageType::Revoke, revoke);
  AV_REQUIRE_MSG(!stale_lease.ok(), "a lease granted before the replacement was still accepted");
  AV_REQUIRE_MSG(stale_lease.status().code() == StatusCode::StaleLease ||
                     stale_lease.status().code() == StatusCode::LeaseRevoked ||
                     stale_lease.status().code() == StatusCode::StaleVirtualGeneration,
                 "unexpected refusal code: " + stale_lease.status().to_string());

  FieldWriter audit;
  auto report = stack.call(av::MessageType::Audit, audit);
  Stack::require(report);
  AV_REQUIRE_MSG(report->boolean(av::kFieldClean).value_or(false), report->str(av::kFieldText).value_or(""));
  AV_EQUAL(report->u64(av::kFieldViolationCount).value_or(99), 0ull);

  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}

AV_TEST(multiprocess, agent_kill_and_restart_under_a_fresh_boot) {
  AV_PHASE("SETUP");
  Stack stack("agentkill");
  stack.start_coordinator();
  stack.start_agent("first-agent");
  stack.connect();

  AV_PHASE("REGISTER");
  const std::vector<av::BackingRecord> backings = list_backings(stack);
  AV_REQUIRE(!backings.empty());

  AV_PHASE("KILL");
  stack.stop_agent();
  AV_REQUIRE(!stack.agent.running());

  AV_PHASE("RESTART");
  stack.start_agent("first-agent");

  AV_PHASE("VERIFY");
  FieldWriter audit;
  auto report = stack.call(av::MessageType::Audit, audit);
  Stack::require(report);
  AV_REQUIRE(report->boolean(av::kFieldClean).value_or(false));

  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}

AV_TEST(multiprocess, coordinator_restart_advances_epoch_and_restores_identity) {
  AV_PHASE("SETUP");
  Stack stack("restart");
  stack.start_coordinator();
  stack.start_agent();
  stack.connect();

  AV_PHASE("CREATE");
  const std::uint64_t tenant_id = create_tenant(stack, "tenant-a");
  const av::VirtualAcceleratorId virtual_id = create_virtual(stack, "va-a", tenant_id, 1u << 20);
  const std::vector<av::BackingRecord> backings = list_backings(stack);
  const av::BackingRecord source =
      find_backing(backings, av::Provenance::Synthetic, av::BackingClass::SyntheticMigratable);
  AV_REQUIRE(source.id.valid());

  FieldWriter assign;
  assign.u64(av::kFieldVirtualId, virtual_id.value());
  assign.u64(av::kFieldVirtualGeneration, 1);
  assign.u64(av::kFieldTenantId, tenant_id);
  assign.u64(av::kFieldTenantGeneration, 1);
  assign.u64(av::kFieldBackingId, source.id.value());
  auto assigned = stack.call(av::MessageType::AssignBacking, assign);
  Stack::require(assigned);
  const std::uint64_t generation = assigned->u64(av::kFieldVirtualGeneration).value_or(0);

  FieldWriter attach;
  attach.u64(av::kFieldVirtualId, virtual_id.value());
  attach.u64(av::kFieldVirtualGeneration, generation);
  attach.u64(av::kFieldTenantId, tenant_id);
  attach.u64(av::kFieldTenantGeneration, 1);
  auto lease = stack.call(av::MessageType::Attach, attach);
  Stack::require(lease);
  const std::uint64_t lease_id = lease->u64(av::kFieldLeaseId).value_or(0);
  const std::uint64_t lease_generation = lease->u64(av::kFieldLeaseGeneration).value_or(0);
  const std::uint64_t after_attach = lease->u64(av::kFieldVirtualGeneration).value_or(0);
  const std::uint64_t epoch_before = stack.client.epoch().value();

  AV_PHASE("SHUTDOWN");
  FieldWriter down;
  auto stopped = stack.call(av::MessageType::Shutdown, down);
  Stack::require(stopped);
  stack.client.close();
  stack.coordinator.wait();
  AV_REQUIRE_MSG(stack.coordinator.output().find("AV_COORDINATOR STOPPED") != std::string::npos,
                 stack.coordinator.output());

  AV_PHASE("RESTART");
  stack.start_coordinator();
  stack.start_agent("second-agent");
  stack.connect();

  AV_PHASE("RECOVER");
  const std::uint64_t epoch_after = stack.client.epoch().value();
  AV_REQUIRE(epoch_after > epoch_before);
  const Remote record = fetch(stack, virtual_id);
  AV_EQUAL(record.id.value(), virtual_id.value());
  AV_EQUAL(record.state, av::VirtualLifecycleState::Provisioned);

  FieldWriter stale;
  stale.u64(av::kFieldVirtualId, virtual_id.value());
  stale.u64(av::kFieldVirtualGeneration, after_attach);
  stale.u64(av::kFieldTenantId, tenant_id);
  stale.u64(av::kFieldTenantGeneration, 1);
  stale.u64(av::kFieldLeaseId, lease_id);
  stale.u64(av::kFieldLeaseGeneration, lease_generation);
  auto refused = stack.call(av::MessageType::Detach, stale);
  AV_REQUIRE_MSG(!refused.ok(), "a pre-restart authority was accepted after the restart");
  AV_REQUIRE_MSG(refused.status().code() == StatusCode::StaleEpoch ||
                     refused.status().code() == StatusCode::StaleVirtualGeneration ||
                     refused.status().code() == StatusCode::LeaseExpired ||
                     refused.status().code() == StatusCode::StaleLease,
                 "unexpected refusal code: " + refused.status().to_string());

  AV_PHASE("VERIFY");
  FieldWriter audit;
  auto report = stack.call(av::MessageType::Audit, audit);
  Stack::require(report);
  AV_REQUIRE_MSG(report->boolean(av::kFieldClean).value_or(false), report->str(av::kFieldText).value_or(""));

  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}

// The cases that need a GPU exist where the CUDA adapter is built.
#ifdef AV_WITH_CUDA
AV_TEST(multiprocess, real_accelerator_backing_executes_and_multiplexes) {
  AV_PHASE("SETUP");
  Stack stack("cuda");
  stack.start_coordinator({"--transparency", "FULL"});
  stack.start_agent("cuda-agent");
  stack.connect();

  AV_PHASE("REGISTER");
  const std::vector<av::BackingRecord> backings = list_backings(stack);
  const av::BackingRecord dedicated =
      find_backing(backings, av::Provenance::Real, av::BackingClass::DedicatedPhysical);
  const av::BackingRecord shared =
      find_backing(backings, av::Provenance::Real, av::BackingClass::CooperativeShared);
  if (!dedicated.id.valid() || !shared.id.valid()) {
    stack.shutdown();
    AV_SKIP("no real accelerator is present on this host, so the CUDA path cannot be exercised");
  }

  AV_PHASE("CREATE");
  const std::uint64_t tenant_id = create_tenant(stack, "cuda-tenant");
  const av::VirtualAcceleratorId first = create_virtual(stack, "cuda-va-1", tenant_id, 8u << 20);
  const av::VirtualAcceleratorId second = create_virtual(stack, "cuda-va-2", tenant_id, 8u << 20);
  AV_REQUIRE(!(first == second));

  AV_PHASE("ASSIGN");
  auto assign_virtual = [&stack, tenant_id](av::VirtualAcceleratorId id, av::BackingId backing,
                                            std::uint64_t generation) {
    FieldWriter assign;
    assign.u64(av::kFieldVirtualId, id.value());
    assign.u64(av::kFieldVirtualGeneration, generation);
    assign.u64(av::kFieldTenantId, tenant_id);
    assign.u64(av::kFieldTenantGeneration, 1);
    assign.u64(av::kFieldBackingId, backing.value());
    return stack.call(av::MessageType::AssignBacking, assign);
  };
  auto first_assign = assign_virtual(first, dedicated.id, 1);
  Stack::require(first_assign);
  auto second_assign = assign_virtual(second, shared.id, 1);
  Stack::require(second_assign);

  AV_PHASE("ATTACH");
  auto attach_virtual = [&stack, tenant_id](av::VirtualAcceleratorId id, std::uint64_t generation) {
    FieldWriter attach;
    attach.u64(av::kFieldVirtualId, id.value());
    attach.u64(av::kFieldVirtualGeneration, generation);
    attach.u64(av::kFieldTenantId, tenant_id);
    attach.u64(av::kFieldTenantGeneration, 1);
    return stack.call(av::MessageType::Attach, attach);
  };
  auto first_lease = attach_virtual(first, first_assign->u64(av::kFieldVirtualGeneration).value_or(0));
  Stack::require(first_lease);
  auto second_lease = attach_virtual(second, second_assign->u64(av::kFieldVirtualGeneration).value_or(0));
  Stack::require(second_lease);

  struct Target {
    av::VirtualAcceleratorId id;
    std::uint64_t generation;
    std::uint64_t lease;
    std::uint64_t lease_generation;
  };
  const Target one{first, first_lease->u64(av::kFieldVirtualGeneration).value_or(0),
                   first_lease->u64(av::kFieldLeaseId).value_or(0),
                   first_lease->u64(av::kFieldLeaseGeneration).value_or(0)};
  const Target two{second, second_lease->u64(av::kFieldVirtualGeneration).value_or(0),
                   second_lease->u64(av::kFieldLeaseId).value_or(0),
                   second_lease->u64(av::kFieldLeaseGeneration).value_or(0)};

  auto execute = [&stack, tenant_id](const Target& target, av::ExecutionOp op, std::uint64_t bytes,
                                     std::uint64_t handle, std::uint32_t count,
                                     const std::vector<std::uint64_t>& handles,
                                     const std::vector<std::uint8_t>& data) {
    FieldWriter fields;
    fields.u64(av::kFieldOp, static_cast<std::uint64_t>(op));
    fields.u64(av::kFieldEpoch, stack.client.epoch().value());
    fields.u64(av::kFieldVirtualId, target.id.value());
    fields.u64(av::kFieldVirtualGeneration, target.generation);
    fields.u64(av::kFieldTenantId, tenant_id);
    fields.u64(av::kFieldTenantGeneration, 1);
    fields.u64(av::kFieldLeaseId, target.lease);
    fields.u64(av::kFieldLeaseGeneration, target.lease_generation);
    fields.u64(av::kFieldBytes, bytes);
    fields.u64(av::kFieldHandle, handle);
    fields.u64(av::kFieldCount, count);
    fields.list_u64(av::kFieldHandles, handles);
    if (!data.empty()) fields.bytes(av::kFieldData, av::byte_span(data));
    return stack.call(av::MessageType::Execute, fields);
  };

  AV_PHASE("EXECUTE");
  constexpr std::uint32_t kElements = 4096;
  const std::uint64_t buffer_bytes = static_cast<std::uint64_t>(kElements) * sizeof(float);
  auto info = execute(one, av::ExecutionOp::DeviceInfo, 0, 0, 0, {}, {});
  Stack::require(info);
  AV_REQUIRE(info->u64(av::kFieldDeviceMemoryTotal).value_or(0) > 0);

  auto allocate = [&execute](const Target& target, std::uint64_t bytes) {
    auto response = execute(target, av::ExecutionOp::Allocate, bytes, 0, 0, {}, {});
    if (!response.ok()) throw avtest::Failure("allocate failed: " + response.status().to_string());
    return response->u64(av::kFieldHandle).value_or(0);
  };
  const std::uint64_t handle_a = allocate(one, buffer_bytes);
  const std::uint64_t handle_b = allocate(one, buffer_bytes);
  const std::uint64_t handle_c = allocate(one, buffer_bytes);
  AV_REQUIRE(handle_a != 0 && handle_b != 0 && handle_c != 0);

  std::vector<std::uint8_t> host_a(buffer_bytes);
  std::vector<std::uint8_t> host_b(buffer_bytes);
  auto* floats_a = reinterpret_cast<float*>(host_a.data());
  auto* floats_b = reinterpret_cast<float*>(host_b.data());
  for (std::uint32_t index = 0; index < kElements; ++index) {
    floats_a[index] = static_cast<float>(index);
    floats_b[index] = static_cast<float>(2 * index);
  }
  Stack::require(execute(one, av::ExecutionOp::Upload, 0, handle_a, 0, {}, host_a));
  Stack::require(execute(one, av::ExecutionOp::Upload, 0, handle_b, 0, {}, host_b));
  Stack::require(
      execute(one, av::ExecutionOp::KernelVectorAdd, 0, 0, kElements, {handle_a, handle_b, handle_c}, {}));

  std::vector<std::uint8_t> requested(buffer_bytes);
  auto downloaded = execute(one, av::ExecutionOp::Download, 0, handle_c, 0, {}, requested);
  Stack::require(downloaded);
  auto payload = downloaded->bytes(av::kFieldData);
  AV_REQUIRE(payload.has_value());
  AV_EQUAL(payload->size(), static_cast<std::size_t>(buffer_bytes));
  const auto* floats_c = reinterpret_cast<const float*>(payload->data());
  std::uint64_t mismatches = 0;
  for (std::uint32_t index = 0; index < kElements; ++index) {
    if (floats_c[index] != floats_a[index] + floats_b[index]) ++mismatches;
  }
  AV_EQUAL(mismatches, 0ull);

  AV_PHASE("VERIFY");
  auto over = execute(one, av::ExecutionOp::Allocate, 64u << 20, 0, 0, {}, {});
  AV_REQUIRE(!over.ok());
  AV_EQUAL(over.status().code(), StatusCode::ContractViolation);

  auto other_info = execute(two, av::ExecutionOp::DeviceInfo, 0, 0, 0, {}, {});
  Stack::require(other_info);
  AV_REQUIRE(other_info->u64(av::kFieldDeviceMemoryTotal).value_or(0) > 0);

  FieldWriter cross;
  cross.u64(av::kFieldVirtualId, first.value());
  cross.u64(av::kFieldVirtualGeneration, one.generation);
  cross.u64(av::kFieldTenantId, tenant_id);
  cross.u64(av::kFieldTenantGeneration, 1);
  cross.u64(av::kFieldLeaseId, two.lease);
  cross.u64(av::kFieldLeaseGeneration, two.lease_generation);
  auto cross_revoke = stack.call(av::MessageType::Revoke, cross);
  AV_REQUIRE(!cross_revoke.ok());

  AV_PHASE("EXECUTE");
  Stack::require(execute(one, av::ExecutionOp::Free, buffer_bytes, handle_a, 0, {}, {}));
  Stack::require(execute(one, av::ExecutionOp::Free, buffer_bytes, handle_b, 0, {}, {}));
  Stack::require(execute(one, av::ExecutionOp::Free, buffer_bytes, handle_c, 0, {}, {}));

  AV_PHASE("VERIFY");
  FieldWriter audit;
  auto report = stack.call(av::MessageType::Audit, audit);
  Stack::require(report);
  AV_REQUIRE_MSG(report->boolean(av::kFieldClean).value_or(false), report->str(av::kFieldText).value_or(""));

  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}

#endif  // AV_WITH_CUDA

AV_TEST(multiprocess, shutdown_does_not_wait_for_idle_connections) {
  AV_PHASE("SETUP");
  Stack stack("idle");
  stack.start_coordinator();
  stack.connect();

  AV_PHASE("IDLE");
  // One peer completed HELLO and then went quiet; another connected and never
  // sent a frame. Neither may hold the coordinator open after SHUTDOWN.
  av::ClientOptions options;
  options.host = "127.0.0.1";
  options.port = stack.port;
  options.name = "quiet";
  auto quiet = av::ControlClient::connect(options);
  AV_RESULT(quiet);
  auto silent = av::Socket::connect("127.0.0.1", stack.port);
  AV_RESULT(silent);

  AV_PHASE("SHUTDOWN");
  FieldWriter down;
  Stack::require(stack.call(av::MessageType::Shutdown, down));
  stack.client.close();
  const int exit_code = stack.coordinator.wait();
  AV_EQUAL(exit_code, 0);
  AV_REQUIRE_MSG(stack.coordinator.output().find("AV_COORDINATOR STOPPED") != std::string::npos,
                 stack.coordinator.output());

  AV_PHASE("VERIFY");
  FieldWriter probe;
  auto after = quiet->call(av::MessageType::Audit, probe);
  AV_REQUIRE_MSG(!after.ok(), "the quiet connection was still served after the coordinator stopped");
}

#ifdef AV_WITH_CUDA
AV_TEST(multiprocess, execution_is_bound_to_the_lease_and_allocations_of_its_virtual_accelerator) {
  AV_PHASE("SETUP");
  Stack stack("cudaauth");
  stack.start_coordinator({"--transparency", "FULL"});
  stack.start_agent("cuda-agent");
  stack.connect();

  AV_PHASE("REGISTER");
  const std::vector<av::BackingRecord> backings = list_backings(stack);
  const av::BackingRecord shared =
      find_backing(backings, av::Provenance::Real, av::BackingClass::CooperativeShared);
  if (!shared.id.valid()) {
    stack.shutdown();
    AV_SKIP("no real accelerator is present on this host, so the CUDA path cannot be exercised");
  }

  AV_PHASE("CREATE");
  constexpr std::uint64_t kCeiling = 1u << 20;
  const std::uint64_t owner = create_tenant(stack, "owner");
  const std::uint64_t neighbour = create_tenant(stack, "neighbour");
  const av::VirtualAcceleratorId mine = create_virtual(stack, "va-owner", owner, kCeiling);
  const av::VirtualAcceleratorId theirs = create_virtual(stack, "va-neighbour", neighbour, kCeiling);

  struct Target {
    av::VirtualAcceleratorId id;
    std::uint64_t tenant;
    std::uint64_t generation;
    std::uint64_t lease;
    std::uint64_t lease_generation;
  };
  auto attach = [&stack](av::VirtualAcceleratorId id, std::uint64_t tenant, std::uint64_t generation) {
    FieldWriter fields;
    fields.u64(av::kFieldVirtualId, id.value());
    fields.u64(av::kFieldVirtualGeneration, generation);
    fields.u64(av::kFieldTenantId, tenant);
    fields.u64(av::kFieldTenantGeneration, 1);
    auto lease = stack.call(av::MessageType::Attach, fields);
    Stack::require(lease);
    return Target{id, tenant, lease->u64(av::kFieldVirtualGeneration).value_or(0),
                  lease->u64(av::kFieldLeaseId).value_or(0), lease->u64(av::kFieldLeaseGeneration).value_or(0)};
  };
  auto bind = [&stack, &shared, &attach](av::VirtualAcceleratorId id, std::uint64_t tenant) {
    FieldWriter fields;
    fields.u64(av::kFieldVirtualId, id.value());
    fields.u64(av::kFieldVirtualGeneration, 1);
    fields.u64(av::kFieldTenantId, tenant);
    fields.u64(av::kFieldTenantGeneration, 1);
    fields.u64(av::kFieldBackingId, shared.id.value());
    auto assigned = stack.call(av::MessageType::AssignBacking, fields);
    Stack::require(assigned);
    return attach(id, tenant, assigned->u64(av::kFieldVirtualGeneration).value_or(0));
  };
  Target own = bind(mine, owner);
  const Target other = bind(theirs, neighbour);

  auto execute = [&stack](const Target& target, bool with_lease, av::ExecutionOp op, std::uint64_t bytes,
                          std::uint64_t handle, const std::vector<std::uint8_t>& data) {
    FieldWriter fields;
    fields.u64(av::kFieldOp, static_cast<std::uint64_t>(op));
    fields.u64(av::kFieldEpoch, stack.client.epoch().value());
    fields.u64(av::kFieldVirtualId, target.id.value());
    fields.u64(av::kFieldVirtualGeneration, target.generation);
    fields.u64(av::kFieldTenantId, target.tenant);
    fields.u64(av::kFieldTenantGeneration, 1);
    if (with_lease) {
      fields.u64(av::kFieldLeaseId, target.lease);
      fields.u64(av::kFieldLeaseGeneration, target.lease_generation);
    }
    fields.u64(av::kFieldBytes, bytes);
    fields.u64(av::kFieldHandle, handle);
    if (!data.empty()) fields.bytes(av::kFieldData, av::byte_span(data));
    return stack.call(av::MessageType::Execute, fields);
  };

  AV_PHASE("EXECUTE");
  auto allocated = execute(own, true, av::ExecutionOp::Allocate, kCeiling, 0, {});
  Stack::require(allocated);
  const std::uint64_t handle = allocated->u64(av::kFieldHandle).value_or(0);
  AV_REQUIRE(handle != 0);
  const std::vector<std::uint8_t> secret(4096, 0x11);
  Stack::require(execute(own, true, av::ExecutionOp::Upload, 0, handle, secret));

  AV_PHASE("VERIFY");
  // Execution is lease-bound: without a lease nothing reaches the device.
  const std::vector<std::uint8_t> window(4096, 0);
  AV_OK(Stack::expect_failure(execute(own, false, av::ExecutionOp::Download, 0, handle, window),
                              StatusCode::NotAttached));
  AV_OK(Stack::expect_failure(execute(own, false, av::ExecutionOp::Upload, 0, handle, window),
                              StatusCode::NotAttached));
  // A neighbour's own live lease does not open this virtual accelerator's
  // allocations, which share one device memory pool with the neighbour's.
  AV_OK(Stack::expect_failure(execute(other, true, av::ExecutionOp::Download, 0, handle, window),
                              StatusCode::NotAuthorized));
  AV_OK(Stack::expect_failure(execute(other, true, av::ExecutionOp::Upload, 0, handle, window),
                              StatusCode::NotAuthorized));
  AV_OK(Stack::expect_failure(execute(other, true, av::ExecutionOp::Free, 0, handle, {}),
                              StatusCode::NotAuthorized));
  // A transfer stays inside the allocation.
  AV_OK(Stack::expect_failure(execute(own, true, av::ExecutionOp::Download, kCeiling - 8, handle,
                                      std::vector<std::uint8_t>(16, 0)),
                              StatusCode::InvalidArgument));
  auto readback = execute(own, true, av::ExecutionOp::Download, 0, handle, window);
  Stack::require(readback);
  AV_REQUIRE(readback->bytes(av::kFieldData).has_value());
  AV_REQUIRE(av::to_byte_values(*readback->bytes(av::kFieldData)) == secret);

  AV_PHASE("DETACH");
  FieldWriter detach;
  detach.u64(av::kFieldVirtualId, mine.value());
  detach.u64(av::kFieldVirtualGeneration, own.generation);
  detach.u64(av::kFieldTenantId, owner);
  detach.u64(av::kFieldTenantGeneration, 1);
  detach.u64(av::kFieldLeaseId, own.lease);
  detach.u64(av::kFieldLeaseGeneration, own.lease_generation);
  Stack::require(stack.call(av::MessageType::Detach, detach));
  // The released lease authorises nothing, even under the current generation.
  own.generation = fetch(stack, mine).generation;
  AV_OK(Stack::expect_failure(execute(own, true, av::ExecutionOp::Download, 0, handle, window),
                              StatusCode::NotAttached));

  AV_PHASE("REATTACH");
  own = attach(mine, owner, own.generation);
  Stack::require(execute(own, true, av::ExecutionOp::Free, 0, handle, {}));
  // Freeing returned the allocation to the budget, so the whole ceiling can be
  // allocated again.
  auto again = execute(own, true, av::ExecutionOp::Allocate, kCeiling, 0, {});
  Stack::require(again);
  Stack::require(execute(own, true, av::ExecutionOp::Free, 0, again->u64(av::kFieldHandle).value_or(0), {}));

  FieldWriter audit;
  auto report = stack.call(av::MessageType::Audit, audit);
  Stack::require(report);
  AV_REQUIRE_MSG(report->boolean(av::kFieldClean).value_or(false), report->str(av::kFieldText).value_or(""));

  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}
#endif  // AV_WITH_CUDA

namespace {

struct Finished {
  int exit_code{-1};
  std::string output;
};

Finished run_to_end(const std::string& program, const std::vector<std::string>& arguments) {
  auto spawned = avtest::ChildProcess::spawn(avtest::sibling_executable(program), arguments);
  if (!spawned.ok()) throw avtest::Failure("spawning " + program + " failed: " + spawned.status().to_string());
  avtest::ChildProcess process = spawned.take();
  Finished finished;
  finished.exit_code = process.wait();
  finished.output = process.output();
  return finished;
}

std::string endpoint(const Stack& stack) { return "127.0.0.1:" + std::to_string(stack.port); }

FieldWriter virtual_fields(const Remote& remote, std::uint64_t tenant) {
  FieldWriter fields;
  fields.u64(av::kFieldVirtualId, remote.id.value());
  fields.u64(av::kFieldVirtualGeneration, remote.generation);
  fields.u64(av::kFieldTenantId, tenant);
  fields.u64(av::kFieldTenantGeneration, 1);
  return fields;
}

void assign_backing(Stack& stack, av::VirtualAcceleratorId id, std::uint64_t tenant, av::BackingId backing) {
  FieldWriter fields = virtual_fields(fetch(stack, id), tenant);
  fields.u64(av::kFieldBackingId, backing.value());
  Stack::require(stack.call(av::MessageType::AssignBacking, fields));
}

#ifdef AV_WITH_CUDA
// A live lease in the form an EXECUTE request presents it.
struct Attached {
  av::VirtualAcceleratorId id{};
  std::uint64_t tenant{0};
  std::uint64_t lease{0};
  std::uint64_t lease_generation{0};
};

Attached attach_to(Stack& stack, av::VirtualAcceleratorId id, std::uint64_t tenant) {
  auto lease = stack.call(av::MessageType::Attach, virtual_fields(fetch(stack, id), tenant));
  Stack::require(lease);
  return Attached{id, tenant, lease->u64(av::kFieldLeaseId).value_or(0),
                  lease->u64(av::kFieldLeaseGeneration).value_or(0)};
}

av::Result<FieldReader> allocate_on(Stack& stack, const Attached& attached, std::uint64_t bytes) {
  FieldWriter fields = virtual_fields(fetch(stack, attached.id), attached.tenant);
  fields.u64(av::kFieldEpoch, stack.client.epoch().value());
  fields.u64(av::kFieldLeaseId, attached.lease);
  fields.u64(av::kFieldLeaseGeneration, attached.lease_generation);
  fields.u64(av::kFieldOp, static_cast<std::uint64_t>(av::ExecutionOp::Allocate));
  fields.u64(av::kFieldBytes, bytes);
  return stack.call(av::MessageType::Execute, fields);
}

std::uint64_t allocated_bytes(Stack& stack, av::VirtualAcceleratorId id) {
  FieldWriter fields;
  fields.u64(av::kFieldVirtualId, id.value());
  auto response = stack.call(av::MessageType::Query, fields);
  Stack::require(response);
  auto view = av::decode_view(response->bytes(av::kFieldViewBlob).value());
  if (!view.ok()) throw avtest::Failure("view decode failed: " + view.status().to_string());
  return view->allocated_bytes;
}
#endif  // AV_WITH_CUDA

}  // namespace

AV_TEST(multiprocess, agents_and_clients_have_replay_windows_of_their_own) {
  AV_PHASE("SETUP");
  Stack stack("windows");
  stack.start_coordinator();
  stack.start_agent();
  AV_PHASE("VERIFY");
  // Every client starts its request identities at the same small number.
  for (int index = 0; index < 12; ++index) {
    stack.connect();
    AV_REQUIRE(create_tenant(stack, "tenant-" + std::to_string(index)) != 0);
    stack.client.close();
  }
  stack.connect();
  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}

AV_TEST(multiprocess, a_policy_option_at_a_restart_keeps_bindings_and_policy) {
  AV_PHASE("SETUP");
  Stack stack("option");
  stack.start_coordinator({"--evidence-max-age-us", "3600000000"});
  stack.start_agent();
  stack.connect();
  const std::uint64_t tenant = create_tenant(stack, "tenant-a");
  const av::VirtualAcceleratorId id = create_virtual(stack, "va-a", tenant, 1u << 20);
  const av::BackingRecord backing =
      find_backing(list_backings(stack), av::Provenance::Synthetic, av::BackingClass::SyntheticMigratable);
  assign_backing(stack, id, tenant, backing.id);
  AV_PHASE("RESTART");
  stack.shutdown();
  stack.start_coordinator({"--transparency", "FULL"});
  stack.connect();
  AV_PHASE("VERIFY");
  const Remote after = fetch(stack, id);
  AV_EQUAL(after.state, av::VirtualLifecycleState::Provisioned);
  AV_REQUIRE(after.backing == backing.id);
  FieldWriter none;
  auto shown = stack.call(av::MessageType::GetPolicy, none);
  Stack::require(shown);
  auto policy = av::decode_policy_blob(shown->bytes(av::kFieldPolicyBlob).value());
  AV_RESULT(policy);
  AV_EQUAL(policy->evidence_max_age_micros, 3600000000ull);
  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}

AV_TEST(multiprocess, a_coordinator_without_its_port_leaves_the_state_alone) {
  AV_PHASE("SETUP");
  Stack stack("port");
  stack.start_coordinator();
  stack.connect();
  AV_EQUAL(stack.client.epoch().value(), 1ull);
  stack.shutdown();
  auto holder = av::Listener::bind("127.0.0.1", 0, 4);
  AV_RESULT(holder);
  AV_PHASE("REFUSE");
  const Finished refused = run_to_end(
      "av_coordinator", {"--port", std::to_string(holder->port()), "--state-dir", stack.scratch.file("state")});
  AV_REQUIRE_MSG(refused.exit_code != 0, refused.output);
  AV_PHASE("VERIFY");
  stack.start_coordinator();
  stack.connect();
  AV_EQUAL(stack.client.epoch().value(), 2ull);
  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}

AV_TEST(multiprocess, an_agent_speaks_only_for_the_devices_it_presented) {
  AV_PHASE("SETUP");
  Stack stack("speaks");
  stack.start_coordinator();
  stack.start_agent();
  stack.connect("stranger", av::Role::Agent);
  auto stranger = std::move(stack.client);
  stack.connect();
  const av::BackingRecord backing =
      find_backing(list_backings(stack), av::Provenance::Synthetic, av::BackingClass::SyntheticMigratable);
  AV_REQUIRE(backing.available);
  AV_PHASE("VERIFY");
  FieldWriter lost;
  lost.u64(av::kFieldPhysicalId, backing.physical.value());
  lost.u64(av::kFieldPhysicalGeneration, backing.physical_generation.value());
  AV_OK(Stack::expect_failure(stranger.call(av::MessageType::PhysicalLost, lost), StatusCode::NotAuthorized));
  AV_REQUIRE(
      find_backing(list_backings(stack), av::Provenance::Synthetic, av::BackingClass::SyntheticMigratable).available);
  stranger.close();
  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}

AV_TEST(multiprocess, an_answer_that_does_not_fit_costs_the_request_only) {
  AV_PHASE("SETUP");
  Stack stack("large");
  stack.start_coordinator({"--no-persist"});
  stack.connect();
  const std::uint64_t tenant = create_tenant(stack, "tenant-a");
  for (int index = 0; index < 2500; ++index) {
    create_virtual(stack, "va-" + std::to_string(index), tenant, 1u << 20);
  }
  AV_PHASE("VERIFY");
  FieldWriter none;
  AV_OK(Stack::expect_failure(stack.call(av::MessageType::ListVirtual, none), StatusCode::FrameTooLarge));
  FieldWriter audit;
  auto report = stack.call(av::MessageType::Audit, audit);
  Stack::require(report);
  AV_REQUIRE(report->boolean(av::kFieldClean).value_or(false));
  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}

AV_TEST(multiprocess, a_refused_connection_learns_the_reason) {
  AV_PHASE("SETUP");
  Stack stack("ceiling");
  stack.start_coordinator({"--max-connections", "1"});
  stack.connect();
  AV_PHASE("VERIFY");
  av::ClientOptions options;
  options.host = "127.0.0.1";
  options.port = stack.port;
  options.name = "one-too-many";
  AV_CODE(av::ControlClient::connect(options), StatusCode::LimitExceeded);
  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}

AV_TEST(multiprocess, programs_refuse_arguments_they_do_not_understand) {
  AV_PHASE("SETUP");
  Stack stack("arguments");
  stack.start_coordinator();
  stack.connect();
  AV_PHASE("CLI");
  const std::vector<std::vector<std::string>> refused = {
      {"policy", "sho"},
      {"policy", "set", "--synthetic", "maybe"},
      {"tenant", "create", "--nmae", "typo"},
      {"virtual", "create", "--name", "va", "--tenant-id", "12x", "--tenant-generation", "1"},
      {"virtual", "create", "--name", "va", "--tenant-id", "1", "--tenant-generation", "1", "--memory-bytes", "1GB"},
  };
  for (const std::vector<std::string>& words : refused) {
    std::vector<std::string> arguments = {"--coordinator", endpoint(stack)};
    arguments.insert(arguments.end(), words.begin(), words.end());
    const Finished finished = run_to_end("av_cli", arguments);
    AV_REQUIRE_MSG(finished.exit_code == 2, words[0] + " " + words[1] + ": " + finished.output);
  }
  // A stale epoch presented by the operator is refused by the coordinator.
  AV_EQUAL(run_to_end("av_cli", {"--coordinator", endpoint(stack), "tenant", "create", "--name", "t", "--epoch", "9"})
               .exit_code,
           1);
  AV_EQUAL(run_to_end("av_cli", {"--coordinator", endpoint(stack), "tenant", "create", "--name", "t"}).exit_code, 0);
  FieldWriter none;
  auto policy = stack.call(av::MessageType::GetPolicy, none);
  Stack::require(policy);
  AV_EQUAL(policy->u64(av::kFieldPolicyGeneration).value_or(0), 1ull);
  AV_PHASE("SERVICES");
  AV_EQUAL(run_to_end("av_coordinator", {"--help"}).exit_code, 0);
  AV_EQUAL(run_to_end("av_agent", {"--help"}).exit_code, 0);
  AV_EQUAL(run_to_end("av_coordinator", {"--no-persist", "--port", "1x"}).exit_code, 2);
  AV_EQUAL(run_to_end("av_coordinator", {"--no-persist", "--port", "0", "--torn-tail", "ignore"}).exit_code, 2);
  AV_EQUAL(run_to_end("av_agent", {"--coordinator", "127.0.0.1:99999"}).exit_code, 2);
  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}

#ifdef AV_WITH_CUDA
AV_TEST(multiprocess, device_allocations_do_not_outlive_what_they_were_made_for) {
  AV_PHASE("SETUP");
  Stack stack("cudabudget");
  stack.start_coordinator({"--transparency", "FULL"});
  stack.start_agent();
  stack.connect();
  const av::BackingRecord shared =
      find_backing(list_backings(stack), av::Provenance::Real, av::BackingClass::CooperativeShared);
  if (!shared.id.valid()) {
    stack.shutdown();
    AV_SKIP("no real accelerator is present on this host, so the CUDA path cannot be exercised");
  }
  constexpr std::uint64_t kCeiling = 1u << 20;
  const std::uint64_t tenant = create_tenant(stack, "tenant-a");
  const av::VirtualAcceleratorId id = create_virtual(stack, "va-a", tenant, kCeiling);
  assign_backing(stack, id, tenant, shared.id);
  const Attached attached = attach_to(stack, id, tenant);
  Stack::require(allocate_on(stack, attached, kCeiling));
  AV_EQUAL(allocated_bytes(stack, id), kCeiling);
  AV_PHASE("KILL");
  stack.stop_agent();
  stack.start_agent("second-agent");
  // The memory went with the first agent, so the whole ceiling is free again.
  Stack::require(allocate_on(stack, attached, kCeiling));
  AV_PHASE("SUSPEND");
  FieldWriter detach = virtual_fields(fetch(stack, id), tenant);
  detach.u64(av::kFieldLeaseId, attached.lease);
  detach.u64(av::kFieldLeaseGeneration, attached.lease_generation);
  Stack::require(stack.call(av::MessageType::Detach, detach));
  Stack::require(stack.call(av::MessageType::SuspendVirtual, virtual_fields(fetch(stack, id), tenant)));
  AV_EQUAL(allocated_bytes(stack, id), 0ull);
  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}

AV_TEST(multiprocess, the_cuda_proof_checks_what_the_device_returned) {
  AV_PHASE("SETUP");
  Stack stack("cudaproof");
  stack.start_coordinator({"--transparency", "FULL"});
  stack.start_agent();
  stack.connect();
  const av::BackingRecord shared =
      find_backing(list_backings(stack), av::Provenance::Real, av::BackingClass::CooperativeShared);
  if (!shared.id.valid()) {
    stack.shutdown();
    AV_SKIP("no real accelerator is present on this host, so the CUDA path cannot be exercised");
  }
  const std::uint64_t tenant = create_tenant(stack, "tenant-a");
  const av::VirtualAcceleratorId id = create_virtual(stack, "va-a", tenant, 8u << 20);
  assign_backing(stack, id, tenant, shared.id);
  const Attached attached = attach_to(stack, id, tenant);
  AV_PHASE("EXECUTE");
  // The buffers of the second run are larger than one frame.
  for (const char* count : {"4096", "300000"}) {
    const Finished proof = run_to_end(
        "av_cli", {"--coordinator", endpoint(stack), "cuda", "proof", "--virtual", id.str(), "--virtual-generation",
                   std::to_string(fetch(stack, id).generation), "--tenant", av::TenantId::from_value(tenant).str(),
                   "--tenant-generation", "1", "--lease", av::LeaseId::from_value(attached.lease).str(),
                   "--lease-generation", std::to_string(attached.lease_generation), "--count", count});
    AV_REQUIRE_MSG(proof.exit_code == 0 && proof.output.find("result=PASS") != std::string::npos, proof.output);
  }
  AV_EQUAL(allocated_bytes(stack, id), 0ull);
  AV_PHASE("SHUTDOWN");
  stack.shutdown();
}
#endif  // AV_WITH_CUDA
