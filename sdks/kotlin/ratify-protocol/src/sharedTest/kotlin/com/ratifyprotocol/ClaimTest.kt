package com.ratifyprotocol

import com.ratifyprotocol.testing.Store as ReferenceStore
import com.ratifyprotocol.testing.TrustRegistry as ReferenceTrustRegistry
import com.ratifyprotocol.testing.ApprovalLedger as ReferenceApprovalLedger
import com.ratifyprotocol.testing.OfflineDevice as ReferenceOfflineDevice
import com.ratifyprotocol.testing.OfflineDeviceSnapshot as ReferenceOfflineDeviceSnapshot
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.async
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.BeforeClass
import org.junit.Test
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.Job
import org.json.JSONObject
import kotlinx.coroutines.delay
import com.sun.jna.Library
import com.sun.jna.Native

class ClaimTest {
    companion object {
        @BeforeClass @JvmStatic fun setUpCorpus() = CorpusSetup.configure()
    }

    @Test fun issuerScopedStatusJournalKeepsSharedCertIdsSeparate() = runBlocking {
        val now = 1_800_000_000L
        val policy = RevocationStatusPolicy(3600, 600, 5)
        val journal = VectorJournal(emptySecurityJournalSnapshot())
        val issuers = listOf(Fixture.privateKey("root").keyId,
            Fixture.privateKey("intermediate").keyId)
        val statusKeys = listOf(Fixture.privateKey("status_root"),
            Fixture.privateKey("status_intermediate"))
        val signedLists = mutableListOf<RevocationList>()
        org.junit.Assert.assertNotEquals(issuers[0], issuers[1])
        for (i in 0..1) {
            configureStatusKeyEpoch(journal, issuers[i], 1u, statusKeys[i].publicKey)
            val list = RevocationList(2, issuers[i], now - 10, now + 600, 1,
                if (i == 0) listOf("shared-id") else emptyList(), HybridSignature(byteArrayOf(), byteArrayOf()))
            val signed = signRevocationList(list, issuers[i], statusKeys[i].publicKey, statusKeys[i])
            signedLists.add(signed)
            applyRevocationListToJournal(journal, signed, issuers[i], 1u,
                statusKeys[i].publicKey, policy, now)
        }
        val first = revocationStatusFromJournal(journal, issuers[0], "shared-id", 1u,
            statusKeys[0].publicKey, policy, now)
        val second = revocationStatusFromJournal(journal, issuers[1], "shared-id", 1u,
            statusKeys[1].publicKey, policy, now)
        assertEquals("revoked", first.status)
        assertEquals("not_revoked", second.status)
        try {
            verifyRevocationListSignature(signedLists[0], issuers[1], statusKeys[0].publicKey)
            fail("a list for one issuer authenticated under another issuer")
        } catch (e: RatifyException.Protocol) {
            assertEquals(ErrorClass.STATUS_KEY_BINDING_MISMATCH, e.errorClass)
        }
    }

    @Test fun referenceTrustRegistryOutcomesBeforeVerification() = runBlocking {
        val vectors = Corpus.load("verifier-ordering.json").arr("vectors")
        val cases = listOf(
            "trust_registry_single_record" to TrustOutcome.TRUSTED,
            "trust_registry_duplicate_record" to TrustOutcome.AMBIGUOUS,
            "trust_registry_two_candidates_sharing_component" to TrustOutcome.AMBIGUOUS,
            "trust_registry_component_only_candidate" to TrustOutcome.TRUSTED,
            "trust_registry_no_candidate" to TrustOutcome.UNTRUSTED,
        )
        for ((name, expected) in cases) {
            val vector = vectors.first { it.getString("name") == name }
            val script = vector.getJSONObject("trust").getJSONArray("registry")
            val records = (0 until script.length()).map { publicKeyOf(script.getJSONObject(it)) }
            val registry = ReferenceTrustRegistry(records)
            val answer = registry.resolve(decodeProofBundle(request(name).bundle).delegations)
            assertEquals(name, expected, answer.outcome)
            if (expected == TrustOutcome.TRUSTED) {
                assertEquals(name, records[if (name == "trust_registry_single_record") 1 else 0], answer.rootKey)
            } else {
                org.junit.Assert.assertTrue(name, answer.rootKey.ed25519.isEmpty())
                org.junit.Assert.assertTrue(name, answer.rootKey.mlDsa65.isEmpty())
            }
        }
    }

    @Test fun dualRootLedgerStartsIncomplete() {
        val corpus = Corpus.load("lifecycle-scenarios.json")
        val scenario = corpus.arr("profile_scenarios").first {
            it.getString("name") == "dual_root_both_released_executes_once"
        }
        val first = scenario.arr("steps").first()
        assertEquals("ledger_open", first.getString("op"))
        val set = first.getJSONObject("approval_set")
        val roots = set.getJSONArray("root_keys").strings()
        assertEquals(2, roots.size)
        val keys = Corpus.load("keys.json").getJSONArray("keys")
        fun key(name: String): SoftwarePrivateKey {
            val item = (0 until keys.length()).asSequence().map(keys::getJSONObject)
                .first { it.getString("name") == name }
            return SoftwarePrivateKey.fromSeeds(item.hex("ed25519_seed_hex"), item.hex("ml_dsa_65_seed_hex"))
        }
        val ledger = ReferenceApprovalLedger()
        val opened = ledger.open(set.getString("id"), set.getString("verifier_id"),
            set.getString("workspace_id"), set.getString("session_id"),
            key(set.getString("agent_key")).publicKey, set.getString("required_scope"),
            set.b64("request_hash_b64"), key(roots[0]).publicKey, key(roots[1]).publicKey)
        assertEquals(null, opened.failure)
        assertEquals(null, opened.complete)
        val store = ReferenceStore(scenario.getLong("start_time"), corpus.getLong("lease_seconds"),
            corpus.getString("log_id"), key(corpus.getString("verifier_key")))
        val refused = ledger.execute(set.getString("id"), store)
        assertEquals("incomplete", refused.failure)
        assertEquals(null, refused.complete)
        val unreleased = ledger.record(set.getString("id"), 0u, null, byteArrayOf())
        assertEquals("not_released", unreleased.failure)
        assertEquals(null, unreleased.complete)
    }

    @Test fun dualRootBothReleasedExecutesOnce() = runBlocking {
        val corpus = Corpus.load("lifecycle-scenarios.json")
        val expectedCounts = mapOf("dual_root_both_released_executes_once" to 12,
            "dual_root_one_root_missing" to 7, "dual_root_other_root_missing" to 6,
            "dual_root_duplicate_root" to 11, "dual_root_replay" to 7,
            "dual_root_mismatched_action" to 10, "dual_root_committed_unreleased" to 16,
            "dual_root_expired_before_execution" to 11, "dual_root_cross_set_reuse" to 14,
            "dual_root_same_set_different_action" to 10, "dual_root_swapped_verifier" to 10,
            "dual_root_set_names_other_verifier" to 10, "dual_root_concurrent_completion" to 9)
        val keys = Corpus.load("keys.json").getJSONArray("keys")
        fun key(name: String): SoftwarePrivateKey {
            val item = (0 until keys.length()).asSequence().map(keys::getJSONObject)
                .first { it.getString("name") == name }
            return SoftwarePrivateKey.fromSeeds(item.hex("ed25519_seed_hex"), item.hex("ml_dsa_65_seed_hex"))
        }
        val verifier = key(corpus.getString("verifier_key"))
        val scenarios = corpus.arr("profile_scenarios").filter { expectedCounts.containsKey(it.getString("name")) }
        assertEquals(expectedCounts.size, scenarios.size)
        for (scenario in scenarios) {
        assertEquals(expectedCounts[scenario.getString("name")], scenario.arr("steps").size)
        val store = ReferenceStore(scenario.getLong("start_time"), corpus.getLong("lease_seconds"),
            corpus.getString("log_id"), verifier)
        val ledger = ReferenceApprovalLedger()
        val committed = mutableMapOf<String, CommittedOutcome>()
        val receipts = mutableMapOf<String, ByteArray>()
        val released = mutableMapOf<String, ReleasedDecision>()
        var approvalSetId: String? = null
        for ((index, step) in scenario.arr("steps").withIndex()) {
            val op = step.getString("op")
            val name = step.optString("request")
            val want = step.getJSONObject("expect")
            val at = "${scenario.getString("name")} step $index $op"
            when (op) {
                "ledger_open" -> {
                    assertEquals(at, setOf("op", "approval_set", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, if (want.has("ledger_error")) setOf("ledger_error") else emptySet(),
                        want.keys().asSequence().toSet())
                    val set = step.getJSONObject("approval_set")
                    val roots = set.getJSONArray("root_keys").strings()
                    assertEquals(at, 2, roots.size)
                    val agent = key(set.getString("agent_key"))
                    val context = buildSessionContext(SessionContextInputs(set.getString("verifier_id"),
                        set.getString("workspace_id"), agent.keyId, set.getString("session_id"),
                        set.getString("id"), set.b64("request_hash_b64")))
                    org.junit.Assert.assertArrayEquals(at, set.b64("session_context_b64"), context)
                    val reply = ledger.open(set.getString("id"), set.getString("verifier_id"),
                        set.getString("workspace_id"), set.getString("session_id"), agent.publicKey,
                        set.getString("required_scope"), set.b64("request_hash_b64"),
                        key(roots[0]).publicKey, key(roots[1]).publicKey)
                    assertEquals(at, want.optString("ledger_error").ifEmpty { null }, reply.failure)
                    assertEquals(at, null, reply.complete)
                    if (reply.failure == null) approvalSetId = set.getString("id")
                }
                "verify" -> {
                    assertEquals(at, setOf("op", "request", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, if (want.has("error_class")) setOf("stage", "error_class")
                        else setOf("stage", "decision", "decision_reason", "allow_horizon"),
                        want.keys().asSequence().toSet())
                    val req = request(name, corpusName = "lifecycle-scenarios.json")
                    assertEquals(at, req.now, store.now())
                    val (trust, status, journal) = vectorProviders(corpus.getJSONObject("requests").getJSONObject(name), req)
                    val result = verifyProofBundle(req, store, trust = trust,
                        statusEvidence = status, statusJournal = journal)
                    assertEquals(at, want.getString("stage"), result.stage.spelling)
                    if (want.has("error_class")) {
                        assertEquals(at, want.getString("error_class"), result.errorClass?.spelling)
                        assertEquals(at, null, result.committed)
                        continue
                    }
                    val value = checkNotNull(result.committed) { at }
                    val body = JSONObject(String(value.receiptBody))
                    assertEquals(at, want.getString("decision"), body.getString("decision"))
                    assertEquals(at, want.getString("decision_reason"), body.getString("decision_reason"))
                    assertEquals(at, want.getLong("allow_horizon"), value.allowHorizon)
                    committed[name] = value
                }
                "publish" -> {
                    assertEquals(at, setOf("op", "request", "mode", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, "ok", step.getString("mode"))
                    assertEquals(at, setOf("receipt_sequence"), want.keys().asSequence().toSet())
                    val value = checkNotNull(committed[name]) { at }
                    val wire = store.publish(value.claimId, value.receiptBody)
                    assertEquals(at, want.getLong("receipt_sequence"), decodeVerificationReceipt(wire).sequence)
                    receipts[name] = wire
                }
                "release" -> {
                    assertEquals(at, setOf("op", "request", "checkpoint", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, "reference", step.getString("checkpoint"))
                    assertEquals(at, if (want.has("decision"))
                        setOf("decision", "release_status", "release_time", "receipt_sequence")
                        else setOf("release_status", "release_reason"), want.keys().asSequence().toSet())
                    val value = checkNotNull(committed[name]) { at }
                    val wire = checkNotNull(receipts[name]) { at }
                    val result = releaseDecision(value, wire, verifier.publicKey, corpus.getString("log_id"), store, store)
                    assertEquals(at, want.getString("release_status"), result.status.spelling)
                    if (!want.has("decision")) {
                        assertEquals(at, want.getString("release_reason"), result.reason)
                        assertEquals(at, null, result.decision)
                        continue
                    }
                    val decision = checkNotNull(result.decision) { at }
                    assertEquals(at, want.getString("decision"), decision.decision)
                    assertEquals(at, want.getLong("release_time"), decision.releaseTime)
                    assertEquals(at, want.getLong("receipt_sequence"), decodeVerificationReceipt(decision.receiptWire).sequence)
                    released[name] = decision
                }
                "ledger_record" -> {
                    assertEquals(at, if (step.has("set")) setOf("op", "request", "slot", "set", "expect")
                        else setOf("op", "request", "slot", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, if (want.has("ledger_error")) setOf("ledger_error")
                        else if (want.has("ledger_complete")) setOf("ledger_complete") else emptySet(),
                        want.keys().asSequence().toSet())
                    val reply = ledger.record(step.optString("set").ifEmpty { checkNotNull(approvalSetId) { at } },
                        step.getInt("slot").toUInt(), released[name],
                        request(name, corpusName = "lifecycle-scenarios.json").bundle)
                    assertEquals(at, want.optString("ledger_error").ifEmpty { null }, reply.failure)
                    assertEquals(at, if (want.has("ledger_error")) null
                        else if (want.has("ledger_complete")) want.getBoolean("ledger_complete") else false,
                        reply.complete)
                }
                "ledger_execute" -> {
                    assertEquals(at, if (step.has("set")) setOf("op", "set", "expect")
                        else setOf("op", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, if (want.has("ledger_error")) setOf("ledger_error") else emptySet(),
                        want.keys().asSequence().toSet())
                    val reply = ledger.execute(step.optString("set").ifEmpty { checkNotNull(approvalSetId) { at } }, store)
                    assertEquals(at, if (want.has("ledger_error")) want.getString("ledger_error") else null,
                        reply.failure)
                    assertEquals(at, null, reply.complete)
                }
                "ledger_record_concurrent" -> {
                    assertEquals(at, setOf("op", "requests", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, setOf("ledger_complete"), want.keys().asSequence().toSet())
                    val names = step.getJSONArray("requests").strings()
                    assertEquals(at, 2, names.size)
                    val id = checkNotNull(approvalSetId) { at }
                    val decisions = names.map { checkNotNull(released[it]) { at } }
                    val bundles = names.map { request(it, corpusName = "lifecycle-scenarios.json").bundle }
                    val replies = listOf(async(Dispatchers.Default) { ledger.record(id, 0u, decisions[0], bundles[0]) },
                        async(Dispatchers.Default) { ledger.record(id, 1u, decisions[1], bundles[1]) }).map { it.await() }
                    assertEquals(at, 0, replies.count { it.failure != null })
                    assertEquals(at, if (want.getBoolean("ledger_complete")) 1 else 0,
                        replies.count { it.complete == true })
                }
                "ledger_execute_concurrent" -> {
                    assertEquals(at, setOf("op", "count", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, setOf("executed"), want.keys().asSequence().toSet())
                    val count = step.getInt("count")
                    assertEquals(at, 8, count)
                    val id = checkNotNull(approvalSetId) { at }
                    val replies = (0 until count).map { async(Dispatchers.Default) { ledger.execute(id, store) } }
                        .map { it.await() }
                    assertEquals(at, want.getInt("executed"), replies.count { it.failure == null })
                    assertEquals(at, 0, replies.count { it.failure != null && it.failure != "already_executed" })
                    assertEquals(at, 0, replies.count { it.complete != null })
                }
                "set_time" -> {
                    assertEquals(at, setOf("op", "time", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, 0, want.length())
                    store.setTime(step.getLong("time"))
                }
                "set_ack_withheld" -> {
                    assertEquals(at, setOf("op", "withheld", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, 0, want.length())
                    store.setAcknowledgementWithheld(step.getBoolean("withheld"))
                }
                else -> error("$at: unsupported operation")
            }
        }
        }
        Manifest.record("lifecycle-scenarios.json", scenarios.size)
    }
    @Test fun singleDeviceReleaseRequiresComponentAck() = runBlocking {
        val corpus = Corpus.load("lifecycle-scenarios.json")
        val expectedCounts = mapOf("device_release_requires_component_ack" to 6,
            "device_power_loss_before_ack" to 9, "device_power_loss_after_ack" to 8,
            "device_checkpoint_storage_full" to 7, "device_offline_recovery_upload" to 13,
            "device_staged_status_goes_stale" to 9, "device_rtc_regression" to 17,
            "device_planted_release_record" to 7, "device_altered_release_record" to 9,
            "device_state_digest_mismatch" to 7, "device_primary_rollback" to 10,
            "device_rollback_loses_consumed_challenge" to 11,
            "device_rollback_loses_stream_advance" to 9,
            "device_rollback_loses_release_record" to 10,
            "device_rollback_loses_rate_state" to 9,
            "device_rollback_loses_journal_state" to 9)
        val scenarios = corpus.arr("profile_scenarios").filter { expectedCounts.containsKey(it.getString("name")) }
        assertEquals(expectedCounts.size, scenarios.size)
        val keys = Corpus.load("keys.json").getJSONArray("keys")
        val keyItem = (0 until keys.length()).asSequence().map(keys::getJSONObject)
            .first { it.getString("name") == corpus.getString("verifier_key") }
        val verifier = SoftwarePrivateKey.fromSeeds(keyItem.hex("ed25519_seed_hex"), keyItem.hex("ml_dsa_65_seed_hex"))
        for (scenario in scenarios) {
        assertEquals(expectedCounts[scenario.getString("name")], scenario.arr("steps").size)
        var store = ReferenceStore(scenario.getLong("start_time"), corpus.getLong("lease_seconds"),
            corpus.getString("log_id"), verifier)
        val setup = scenario.getJSONObject("device")
        var device = ReferenceOfflineDevice(store, setup.getLong("replay_epoch"),
            setup.b64("component_seed_b64"), setup.getInt("capacity").toUInt())
        var deviceSnapshot: ReferenceOfflineDeviceSnapshot? = null
        var deviceSnapshotName: String? = null
        val rateAtFinalization = scenario.optBoolean("rate_at_finalization")
        var rateStore = if (rateAtFinalization) store.withRateAtFinalization() else null
        val committed = mutableMapOf<String, CommittedOutcome>()
        val receipts = mutableMapOf<String, ByteArray>()
        for ((index, step) in scenario.arr("steps").withIndex()) {
            val op = step.getString("op")
            val name = step.optString("request")
            val want = step.getJSONObject("expect")
            val at = "${scenario.getString("name")} step $index $op"
            when (op) {
                "verify" -> {
                    assertEquals(at, setOf("op", "request", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, if (want.has("error_class")) setOf("stage", "error_class")
                        else if (want.has("allow_horizon"))
                        setOf("stage", "decision", "decision_reason", "allow_horizon")
                        else setOf("stage", "decision", "decision_reason"),
                        want.keys().asSequence().toSet())
                    val now = store.now()
                    val expectedTime = when {
                        scenario.getString("name") == "device_staged_status_goes_stale" && index == 5 -> 1800003600L
                        scenario.getString("name") == "device_rtc_regression" && index == 1 -> 1800000010L
                        scenario.getString("name") == "device_rtc_regression" && index == 6 -> 1800000005L
                        scenario.getString("name") == "device_rtc_regression" && index == 13 -> 1800000011L
                        else -> scenario.getLong("start_time")
                    }
                    assertEquals(at, expectedTime, now)
                    val req = request(name, corpusName = "lifecycle-scenarios.json", atTime = now)
                    val (trust, status, journal) = vectorProviders(corpus.getJSONObject("requests").getJSONObject(name), req)
                    val result = if (rateStore != null) verifyProofBundle(req, rateStore,
                        trust = trust, statusEvidence = status, statusJournal = journal)
                    else verifyProofBundle(req, store, trust = trust, statusEvidence = status,
                        statusJournal = journal)
                    assertEquals(at, want.getString("stage"), result.stage.spelling)
                    if (want.has("error_class")) {
                        assertEquals(at, VerifyStage.PREFLIGHT, result.stage)
                        assertEquals(at, want.getString("error_class"), result.errorClass?.spelling)
                        assertEquals(at, null, result.disposition)
                        assertEquals(at, null, result.committed)
                    } else {
                        assertEquals(at, ClaimDisposition.CREATED, result.disposition)
                        assertEquals(at, null, result.errorClass)
                        val value = checkNotNull(result.committed) { at }
                        val body = JSONObject(String(value.receiptBody))
                        assertEquals(at, want.getString("decision"), body.getString("decision"))
                        assertEquals(at, want.getString("decision_reason"), body.getString("decision_reason"))
                        assertEquals(at, if (want.has("allow_horizon")) want.getLong("allow_horizon") else null,
                            value.allowHorizon)
                        committed[name] = value
                    }
                }
                "publish" -> {
                    assertEquals(at, setOf("op", "request", "mode", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, setOf("receipt_sequence"), want.keys().asSequence().toSet())
                    assertEquals(at, "ok", step.getString("mode"))
                    val value = checkNotNull(committed[name]) { at }
                    val wire = store.publish(value.claimId, value.receiptBody)
                    assertEquals(at, want.getLong("receipt_sequence"), decodeVerificationReceipt(wire).sequence)
                    receipts[name] = wire
                }
                "release" -> {
                    assertEquals(at, setOf("op", "request", "checkpoint", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, if (want.has("decision"))
                        setOf("decision", "release_status", "release_time", "receipt_sequence")
                        else setOf("release_status", "release_reason"), want.keys().asSequence().toSet())
                    assertEquals(at, "device", step.getString("checkpoint"))
                    val result = releaseDecision(checkNotNull(committed[name]) { at }, receipts[name],
                        verifier.publicKey, corpus.getString("log_id"), store, device)
                    assertEquals(at, want.getString("release_status"), result.status.spelling)
                    if (want.has("decision")) {
                        val decision = checkNotNull(result.decision) { at }
                        assertEquals(at, "", result.reason)
                        assertEquals(at, want.getString("decision"), decision.decision)
                        org.junit.Assert.assertArrayEquals(at, checkNotNull(receipts[name]) { at }, decision.receiptWire)
                        assertEquals(at, want.getLong("release_time"), decision.releaseTime)
                        assertEquals(at, want.getLong("receipt_sequence"),
                            decodeVerificationReceipt(decision.receiptWire).sequence)
                    } else {
                        assertEquals(at, want.getString("release_reason"), result.reason)
                        assertEquals(at, null, result.decision)
                    }
                }
                "device_submit" -> {
                    assertEquals(at, setOf("op", "expect"), step.keys().asSequence().toSet())
                    val expectedKeys = want.keys().asSequence().toSet()
                    assertEquals(at, expectedKeys, expectedKeys.intersect(setOf("device_error", "acknowledged")))
                    val reply = device.submitPending()
                    assertEquals(at, want.optString("device_error").ifEmpty { null }, reply.failure)
                    val expected = want.optJSONArray("acknowledged")
                    assertEquals(at, expected?.let { (0 until it.length()).map(it::getLong) } ?: emptyList<Long>(),
                        reply.acknowledged)
                }
                "device_power_loss" -> {
                    assertEquals(at, setOf("op", "mode", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, 0, want.length())
                    device.setPowerLoss(step.getString("mode"))
                }
                "corrupt_state" -> {
                    assertEquals(at, setOf("op", "request", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, 0, want.length())
                    store.corruptSealedStateTestOnly(checkNotNull(committed[name]) { at }.claimId)
                }
                "snapshot" -> {
                    assertEquals(at, setOf("op", "snapshot", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, 0, want.length())
                    deviceSnapshot = device.snapshot()
                    deviceSnapshotName = step.getString("snapshot")
                }
                "stage_status" -> {
                    assertEquals(at, setOf("op", "request", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, 0, want.length())
                    val inputs = corpus.getJSONObject("requests").getJSONObject(name)
                    val statusKeys = inputs.getJSONObject("status_keys")
                    val journal = inputs.getJSONObject("journal")
                    val preload = journal.getJSONArray("preload")
                    assertEquals(at, "anchored", journal.getString("mode"))
                    assertEquals(at, null, journal.optJSONArray("setup"))
                    assertEquals(at, 3, statusKeys.length())
                    assertEquals(at, 2, preload.length())
                    for (issuer in statusKeys.keys().asSequence().sorted()) {
                        val item = statusKeys.getJSONObject(issuer)
                        device.stageStatusKey(issuer, item.getLong("epoch").toULong(),
                            publicKeyOf(item.getJSONObject("public_key")))
                    }
                    val bounds = inputs.getJSONObject("status_policy")
                    val policy = RevocationStatusPolicy(bounds.getLong("max_list_lifetime_seconds"),
                        bounds.getLong("max_status_age_seconds"), bounds.getLong("clock_skew_seconds"))
                    for (item in journal.arr("preload")) {
                        assertEquals(at, 3, item.getInt("object_type_code"))
                        val issuer = item.getString("issuer_id")
                        val keyItem = statusKeys.getJSONObject(issuer)
                        device.stageRevocationList(item.b64("wire_b64"), issuer,
                            keyItem.getLong("epoch").toULong(),
                            publicKeyOf(keyItem.getJSONObject("public_key")), policy, item.getLong("now"))
                    }
                }
                "restore" -> {
                    assertEquals(at, setOf("op", "mode", "snapshot", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, "snapshot", step.getString("mode"))
                    assertEquals(at, deviceSnapshotName, step.getString("snapshot"))
                    assertEquals(at, 0, want.length())
                    device = device.restore(checkNotNull(deviceSnapshot) { at })
                    store = device.primaryStore()
                    rateStore = if (rateAtFinalization) store.withRateAtFinalization() else null
                }
                "plant_release" -> {
                    assertEquals(at, setOf("op", "request", "time", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, 0, want.length())
                    store.plantReleaseTestOnly(checkNotNull(committed[name]) { at }.claimId, step.getLong("time"))
                }
                "set_time" -> {
                    assertEquals(at, setOf("op", "time", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, 0, want.length())
                    store.setTime(step.getLong("time"))
                }
                "device_startup" -> {
                    assertEquals(at, setOf("op", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, setOf("device_status"), want.keys().asSequence().toSet())
                    assertEquals(at, want.getString("device_status"), device.startup())
                }
                "device_resubmit" -> {
                    assertEquals(at, setOf("op", "sequence", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, setOf("ack_time"), want.keys().asSequence().toSet())
                    val reply = device.resubmit(step.getLong("sequence"))
                    assertEquals(at, null, reply.failure)
                    assertEquals(at, want.getLong("ack_time"), reply.ackTime)
                }
                "upload" -> {
                    assertEquals(at, setOf("op", "expect"), step.keys().asSequence().toSet())
                    assertEquals(at, if (want.has("uploaded")) setOf("uploaded") else emptySet(),
                        want.keys().asSequence().toSet())
                    val expected = want.optJSONArray("uploaded")
                    assertEquals(at, expected?.let { (0 until it.length()).map(it::getLong) } ?: emptyList<Long>(),
                        device.upload())
                }
                else -> error("$at: unsupported operation")
            }
        }
        }
        Manifest.record("lifecycle-scenarios.json", scenarios.size)
    }
    private interface CallbackPanicHooks : Library {
        fun ratify_ffi_test_arm_callback_panic(kind: Int)
        fun ratify_ffi_test_callback_panic_remaining(): Int
    }
    private val callbackPanicHooks: CallbackPanicHooks by lazy {
        Native.load("ratify_protocol_ffi", CallbackPanicHooks::class.java)
    }
    private class ReceiverProbe(private val reject: Boolean) : ReceiverBindingHook {
        val calls = AtomicInteger()
        override fun validate(bundle: ProofBundle, expected: ExpectedChallenge) {
            calls.incrementAndGet()
            if (reject) throw StoreError.Unavailable("scripted receiver rejection")
        }
    }
    private class UnavailableClaimStore(private val conflict: Boolean = false) : ClaimStore {
        var calls = 0
        override suspend fun authoritativeTime(): Long = error("preflight must not read store time")
        override suspend fun claim(claim: ChallengeClaim): ClaimResult {
            org.junit.Assert.assertTrue(claim.claimId.isNotEmpty())
            calls++
            if (conflict) throw StoreError.ClaimProofConflict()
            throw StoreError.Unavailable("claim store offline")
        }
        override suspend fun finalize(claimId: String, ownerToken: ByteArray, terminalResult: ByteArray,
            receiptBody: ByteArray, allowValidUntil: Long): Boolean = error("claim failed")
        override suspend fun recordProgress(claimId: String, ownerToken: ByteArray, progress: EvaluationProgress): Unit = error("claim failed")
        override suspend fun loadInterrupted(claimId: String): InterruptedClaim = error("claim failed")
        override suspend fun recoverInterrupted(claimId: String, terminalResult: ByteArray,
            receiptBody: ByteArray): Boolean = error("claim failed")
    }

    private fun request(name: String, evaluators: ConstraintEvaluatorRegistry? = null,
        corpusName: String = "verifier-ordering.json", atTime: Long? = null,
        replayEpochOverride: Long? = null): VerifyRequest {
        val corpus = Corpus.load(corpusName)
        val vector = if (corpusName == "lifecycle-scenarios.json") corpus.getJSONObject("requests").getJSONObject(name)
            else corpus.arr("vectors").first { it.getString("name") == name }
        val policy = vector.optJSONObject("context_policy")
        val contextPolicy = policy?.let {
            ContextPolicy(it.getString("profile"), it.getBoolean("require_bound"),
                it.strings("required_fields"), (it.opt("expected_session_context_b64") as? String)
                    ?.let(Base64.getDecoder()::decode) ?: ByteArray(0))
        }
        val challenge = vector.optJSONObject("expected_challenge")?.let { expected ->
            ExpectedChallenge(expected.b64("value_b64"), expected.getLong("issued_at"),
                expected.getLong("expires_at"), expected.getString("verifier_namespace"),
                expected.getLong("replay_epoch"), expected.getString("verifier_id"),
                expectedAgentId = expected.opt("expected_agent_id") as? String ?: "",
                expectedAgentPublicKey = expected.optJSONObject("expected_agent_public_key")?.let(::publicKeyOf),
                expectedReceiverId = expected.opt("expected_receiver_id") as? String ?: "",
                expectedSessionContext = (expected.opt("expected_session_context_b64") as? String)
                    ?.let(Base64.getDecoder()::decode))
        }
        val policyBounds = vector.getJSONObject("status_policy")
        val statusKeysObject = vector.getJSONObject("status_keys")
        val statusKeys = statusKeysObject.keys().asSequence().associateWith { issuer ->
            val config = statusKeysObject.getJSONObject(issuer)
            StatusKeyConfig(config.getLong("epoch").toULong(), publicKeyOf(config.getJSONObject("public_key")))
        }
        val requestContext = vector.optJSONObject("request_context") ?: JSONObject()
        val countsObject = requestContext.optJSONObject("extension_counts") ?: JSONObject()
        val valuesObject = requestContext.optJSONObject("extension_values") ?: JSONObject()
        val counts = countsObject.keys().asSequence().associateWith { countsObject.getLong(it) }
        val values = valuesObject.keys().asSequence().associateWith { valuesObject.getString(it) }
        return VerifyRequest(Base64.getDecoder().decode(corpus.getJSONObject("bundles_b64").getString(vector.getString("bundle"))),
            challenge, contextPolicy, vector.getString("required_scope"), vector.getString("configured_namespace"),
            replayEpochOverride ?: vector.getLong("configured_replay_epoch"), vector.getString("configured_verifier_id"),
            atTime ?: vector.getLong("now"), vector.getLong("max_challenge_age_seconds"),
            vector.getLong("future_skew_seconds"), ConstraintContext(
                requestedAmountMicros = if (requestContext.has("requested_amount_micros")) requestContext.getLong("requested_amount_micros") else null,
                requestedCurrency = requestContext.optString("requested_currency"),
                hasAmount = requestContext.optBoolean("has_amount"),
                requestedResourceId = requestContext.optString("requested_resource_id"),
                requestedPath = requestContext.optString("requested_path"),
                hasResource = requestContext.optBoolean("has_resource"),
                extensionCounts = counts, extensionValues = values),
            vector.getString("tzdb_version"),
            statusKeys, RevocationStatusPolicy(policyBounds.getLong("max_list_lifetime_seconds"),
                policyBounds.getLong("max_status_age_seconds"), policyBounds.getLong("clock_skew_seconds")), evaluators)
    }

    @Test fun liveVerifierReachesClaimStoreAfterPreflight() = runBlocking {
        val request = request("claim_store_unavailable")
        val store = UnavailableClaimStore()
        val outcome = verifyProofBundle(request, store)
        assertEquals(VerifyStage.PREFLIGHT, outcome.stage)
        assertEquals(ErrorClass.CLAIM_STORE_UNAVAILABLE, outcome.errorClass)
        assertEquals(1, store.calls)
    }

    /**
     * SPEC-v2 §5.2: with hasAmount, an omitted amount is configuration_invalid
     * as a preflight outcome after the bundle decodes, never an amount of 0
     * (which would pass this vector's max_amount 0 limit).
     */
    @Test fun omittedAmountIsConfigurationInvalidBeforeClaim() = runBlocking {
        val omittedAmount = ConstraintContext(requestedCurrency = "USD", hasAmount = true)
        assertPreflightAfterDecode(omittedAmount)
        val base = request("amount_zero_zero")
        fun with(context: ConstraintContext) = VerifyRequest(base.bundle, base.expected, base.contextPolicy,
            base.requiredScope, base.verifierNamespace, base.replayEpoch, base.verifierId, base.now,
            base.maxChallengeAgeSeconds, base.futureSkewSeconds, context, base.tzdbVersion, base.statusKeys,
            base.statusPolicy)
        // An explicit zero is a real amount: preflight passes and the claim is attempted.
        val explicit = UnavailableClaimStore()
        val control = verifyProofBundle(
            with(ConstraintContext(requestedAmountMicros = 0, requestedCurrency = "USD", hasAmount = true)), explicit)
        assertEquals(ErrorClass.CLAIM_STORE_UNAVAILABLE, control.errorClass)
        assertEquals(1, explicit.calls)
    }

    /**
     * Request-context text with an unpaired surrogate cannot cross to the core
     * as UTF-8. In verification it is still a SPEC-v2 §6.2 step-2 failure: a
     * preflight outcome after the bundle decodes, never an exception.
     */
    @Test fun invalidContextTextIsConfigurationInvalidAfterDecode() = runBlocking {
        assertPreflightAfterDecode(ConstraintContext(hasResource = true, requestedResourceId = "\uD800"))
    }

    /**
     * A bad request context is configuration_invalid with zero claims when the
     * bundle decodes, and the bundle's malformed result comes first when it
     * does not. Uses the amount_zero_zero vector, whose max_amount 0 limit an
     * amount read as 0 would pass.
     */
    private suspend fun assertPreflightAfterDecode(context: ConstraintContext) {
        val base = request("amount_zero_zero")
        for ((bundle, want) in listOf(base.bundle to ErrorClass.CONFIGURATION_INVALID,
            "{".toByteArray() to ErrorClass.MALFORMED)) {
            val req = VerifyRequest(bundle, base.expected, base.contextPolicy, base.requiredScope,
                base.verifierNamespace, base.replayEpoch, base.verifierId, base.now, base.maxChallengeAgeSeconds,
                base.futureSkewSeconds, context, base.tzdbVersion, base.statusKeys, base.statusPolicy)
            val store = UnavailableClaimStore()
            val outcome = verifyProofBundle(req, store)
            assertEquals(VerifyStage.PREFLIGHT, outcome.stage)
            assertEquals(want, outcome.errorClass)
            assertEquals(0, store.calls)
        }
    }

    fun verifierCorpusPreflightOrdering() = runBlocking {
        val vectors = Corpus.load("verifier-ordering.json").arr("vectors").filter { vector ->
            vector.getJSONObject("expected").getString("stage") == "preflight"
        }
        assertEquals(149, vectors.size)
        for (vector in vectors) {
            val name = vector.getString("name")
            val store = UnavailableClaimStore(vector.getString("claim_store") == "proof_conflict")
            val expectedClass = vector.getJSONObject("expected").getString("error_class")
            val registrations = vector.optJSONArray("constraint_evaluators")?.let { array ->
                (0 until array.length()).map { index ->
                    val item = array.getJSONObject(index)
                    ConstraintEvaluatorRegistration(ConstraintProfileDescriptor(
                        item.getString("profile"), item.getString("type")), VectorEvaluator("pass"))
                }
            } ?: emptyList()
            val registry = if (registrations.isEmpty()) null else ConstraintEvaluatorRegistry(1000u, registrations)
            val req = request(name, registry)
            val hookMode = vector.getString("receiver_binding_hook")
            val hook = if (hookMode == "absent") null else ReceiverProbe(hookMode == "reject")
            val outcome = if (vector.getString("claim_store") == "absent") {
                verifyProofBundleWithoutClaimStore(req, receiverBinding = hook)
            } else {
                verifyProofBundle(req, store, receiverBinding = hook)
            }
            assertEquals(name, VerifyStage.PREFLIGHT, outcome.stage)
            assertEquals(name, expectedClass, outcome.errorClass?.spelling)
            assertEquals(name, vector.getJSONObject("expected").getJSONObject("callback_counts").getInt("receiver_binding"),
                hook?.calls?.get() ?: 0)
            assertEquals(name, vector.getJSONObject("expected").getJSONObject("callback_counts").getInt("claim"), store.calls)
        }
    }

    private class CreatedClaimStore(private val onFinalize: (suspend () -> Unit)? = null,
        private val claimedAt: Long = 1_800_000_000L,
        private val finalizeTimeOffset: Long = 0L,
        private val disposition: ClaimDisposition = ClaimDisposition.CREATED) : RateAtFinalizationClaimStore {
        private var claimed: ChallengeClaim? = null
        var claims = 0
        var progressWrites = 0
        val progressRecords = mutableListOf<EvaluationProgress>()
        var finalizations = 0
        val allowHorizons = mutableListOf<Long>()
        var lastTerminalResult: ByteArray? = null
        var lastReceiptBody: ByteArray? = null
        override suspend fun authoritativeTime(): Long = claimedAt
        override suspend fun claim(claim: ChallengeClaim): ClaimResult {
            claims++
            if (disposition == ClaimDisposition.CREATED) claimed = claim
            return ClaimResult(disposition, claimedAt,
                if (disposition == ClaimDisposition.CREATED) ByteArray(32) { 7 } else ByteArray(0))
        }
        override suspend fun finalize(claimId: String, ownerToken: ByteArray, terminalResult: ByteArray,
            receiptBody: ByteArray, allowValidUntil: Long): Boolean {
            if (onFinalize != null) withContext(NonCancellable) { onFinalize.invoke() }
            org.junit.Assert.assertArrayEquals(ByteArray(32) { 7 }, ownerToken)
            org.junit.Assert.assertTrue(terminalResult.isNotEmpty())
            org.junit.Assert.assertTrue(receiptBody.isNotEmpty())
            finalizations++
            allowHorizons.add(allowValidUntil)
            lastTerminalResult = terminalResult.copyOf()
            lastReceiptBody = receiptBody.copyOf()
            val finalTime = claimedAt + finalizeTimeOffset
            if (finalTime < claimedAt) throw StoreError.Classified(ErrorClass.CLOCK_REGRESSED, "finalization clock regressed")
            if (allowValidUntil != 0L && (finalTime >= allowValidUntil || finalTime >= claimed!!.expiresAt))
                throw StoreError.Classified(ErrorClass.ALLOW_HORIZON_PASSED, "allow horizon passed")
            return true
        }
        override suspend fun recordProgress(claimId: String, ownerToken: ByteArray, progress: EvaluationProgress) {
            progressWrites++
            progressRecords.add(progress)
        }
        override suspend fun loadInterrupted(claimId: String): InterruptedClaim = error("no interruption")
        override suspend fun recoverInterrupted(claimId: String, terminalResult: ByteArray,
            receiptBody: ByteArray): Boolean = error("no interruption")
    }

    fun verifierCorpusReplay() = runBlocking {
        val vectors = Corpus.load("verifier-ordering.json").arr("vectors").filter {
            it.getJSONObject("expected").getString("stage") == "replay"
        }
        assertEquals(2, vectors.size)
        for (vector in vectors) {
            val name = vector.getString("name")
            val disposition = ClaimDisposition.entries.first {
                it.spelling == vector.getJSONObject("expected").getString("disposition")
            }
            val store = CreatedClaimStore(disposition = disposition)
            val trust = VectorTrust(HybridPublicKey(ByteArray(0), ByteArray(0)), TrustOutcome.TRUSTED)
            val status = VectorStatus(emptyMap())
            val audience = CountingAudience()
            val outcome = verifyProofBundle(request(name), store, trust = trust,
                audience = audience, statusEvidence = status)
            val callbacks = vector.getJSONObject("expected").getJSONObject("callback_counts")
            assertEquals(name, VerifyStage.REPLAY, outcome.stage)
            assertEquals(name, disposition, outcome.disposition)
            assertEquals(name, null, outcome.committed)
            assertEquals(name, callbacks.getInt("claim"), store.claims)
            assertEquals(name, callbacks.getInt("finalize"), store.finalizations)
            assertEquals(name, callbacks.getInt("progress"), store.progressWrites)
            assertEquals(name, callbacks.getInt("trust"), trust.calls.get())
            assertEquals(name, callbacks.getInt("status"), status.requests.size)
            assertEquals(name, callbacks.getInt("audience"), audience.calls.get())
            assertEquals(name, vector.getJSONObject("expected").arr("status_requests").size, status.requests.size)
        }
    }

    fun verifierCorpusFinalizationRefusals() = runBlocking {
        val vectors = Corpus.load("verifier-ordering.json").arr("vectors").filter {
            it.getJSONObject("expected").getString("stage") == "evaluating"
        }
        assertEquals(2, vectors.size)
        for (vector in vectors) {
            val name = vector.getString("name")
            val req = request(name)
            val (trust, status, journal) = vectorProviders(vector, req)
            val store = CreatedClaimStore(claimedAt = vector.getLong("now"),
                finalizeTimeOffset = vector.getLong("finalize_time_offset"))
            val audience = CountingAudience()
            val outcome = verifyProofBundle(req, store, trust = trust,
                audience = audience, statusEvidence = status, statusJournal = journal)
            val expected = vector.getJSONObject("expected")
            val callbacks = expected.getJSONObject("callback_counts")
            assertEquals(name, VerifyStage.EVALUATING, outcome.stage)
            assertEquals(name, expected.getString("error_class"), outcome.errorClass?.spelling)
            assertEquals(name, null, outcome.committed)
            assertEquals(name, callbacks.getInt("claim"), store.claims)
            assertEquals(name, callbacks.getInt("finalize"), store.finalizations)
            assertEquals(name, callbacks.getInt("progress"), store.progressWrites)
            assertEquals(name, callbacks.getInt("trust"), trust.calls.get())
            assertEquals(name, callbacks.getInt("status"), status.requests.size)
            assertEquals(name, callbacks.getInt("audience"), audience.calls.get())
            val expectedRequests = expected.arr("status_requests")
            assertEquals(name, expectedRequests.size, status.requests.size)
            for ((actual, scripted) in status.requests.zip(expectedRequests)) {
                assertEquals(name, scripted.getString("issuer_id"), actual.issuerId)
                assertEquals(name, scripted.getLong("status_key_epoch").toULong(), actual.statusKeyEpoch)
                assertEquals(name, scripted.getString("status_key_id"), actual.statusKeyId)
                val refs = scripted.arr("refs")
                assertEquals(name, refs.size, actual.refs.size)
                for ((actualRef, expectedRef) in actual.refs.zip(refs)) {
                    assertEquals(name, expectedRef.getString("issuer_id"), actualRef.issuerId)
                    assertEquals(name, expectedRef.getString("cert_id"), actualRef.certId)
                }
            }
        }
    }

    private class VectorRate(private val mode: String) : RateReservationStore {
        val batches = java.util.Collections.synchronizedList(mutableListOf<List<RateReservation>>())
        override suspend fun reserve(claimId: String, ownerToken: ByteArray, bundleHash: String,
            batch: List<RateReservation>) {
            org.junit.Assert.assertArrayEquals(ByteArray(32) { 7 }, ownerToken)
            org.junit.Assert.assertTrue(bundleHash.isNotEmpty())
            batches.add(batch)
            if (mode == "exceeded") throw StoreError.RateLimitExceeded()
            if (mode == "unavailable") throw StoreError.Unavailable("scripted rate failure")
        }
    }

    private class UnavailableTrust : TrustProvider {
        var calls = 0
        override suspend fun resolve(chain: List<DelegationCert>): TrustResolution {
            org.junit.Assert.assertTrue(chain.isNotEmpty())
            calls++
            return TrustResolution(TrustOutcome.UNAVAILABLE, HybridPublicKey(ByteArray(0), ByteArray(0)))
        }
    }

    private class VectorJournal(initial: SecurityJournalSnapshot) : SecurityJournalStore {
        private var current = initial
        private var mode = "anchored"
        private var conflicts = 0
        fun setMode(value: String) { synchronized(this) { mode = value } }
        override suspend fun load(): SecurityJournalSnapshot = synchronized(this) {
            if (mode == "load_error") error("scripted journal load failure")
            current
        }
        override suspend fun compareAndSwap(expected: SecurityJournalHead, next: SecurityJournalSnapshot) {
            synchronized(this) {
                if (mode == "cas_conflict" || mode == "cas_conflict_once" && conflicts == 0) {
                    conflicts++
                    throw SecurityJournalStoreError.Conflict()
                }
                if (current.head != expected) throw SecurityJournalStoreError.Conflict()
                current = next
            }
        }
    }

    private class VectorEvaluator(private val mode: String) : ConstraintEvaluator {
        val calls = AtomicInteger()
        @Volatile var observedType: String? = null
        @Volatile var observedParams: ByteArray? = null
        override suspend fun evaluate(input: ConstraintEvaluationInput): ConstraintEvaluationResult {
            calls.incrementAndGet()
            observedType = input.type
            observedParams = input.paramsJson
            if (mode == "error") error("scripted evaluator failure")
            if (mode == "timeout") delay(100)
            return ConstraintEvaluationResult(if (mode == "denied") ConstraintOutcome.DENIED else ConstraintOutcome.PASS)
        }
    }

    private class CorpusEvaluator(private val implementation: String, private val validUntil: Long) : ConstraintEvaluator {
        val calls = AtomicInteger()
        override suspend fun evaluate(input: ConstraintEvaluationInput): ConstraintEvaluationResult {
            calls.incrementAndGet()
            return when (implementation) {
                "com.ratifyprotocol.max_count/v1" -> evaluateMaxCount(input)
                "com.ratifyprotocol.allowed_values/v1" -> evaluateAllowedValues(input)
                "fault:pass_until" -> ConstraintEvaluationResult(ConstraintOutcome.PASS, validUntil)
                "fault:error" -> error("scripted evaluator failure")
                "fault:panic" -> ConstraintEvaluationResult(ConstraintOutcome.PASS)
                "fault:invalid_outcome" -> ConstraintEvaluationResult(ConstraintOutcome.INVALID)
                "fault:timeout" -> { delay(100); ConstraintEvaluationResult(ConstraintOutcome.PASS) }
                else -> error("Unsupported corpus evaluator: $implementation")
            }
        }
    }

    private class VectorTrust(private val key: HybridPublicKey, private val outcome: TrustOutcome,
        private val fails: Boolean = false, private val registry: ReferenceTrustRegistry? = null) : TrustProvider {
        val calls = AtomicInteger()
        override suspend fun resolve(chain: List<DelegationCert>): TrustResolution {
            calls.incrementAndGet()
            if (fails) error("scripted trust failure")
            if (registry != null) return registry.resolve(chain)
            return TrustResolution(outcome, key)
        }
    }

    private class VectorStatus(private val evidence: Map<String, List<StatusEvidenceObject>>,
        private val failures: Set<String> = emptySet(), private val onFirstRequest: (() -> Unit)? = null) : StatusEvidenceProvider {
        val requests = java.util.Collections.synchronizedList(mutableListOf<StatusEvidenceRequest>())
        private val firstRequest = java.util.concurrent.atomic.AtomicBoolean()
        override suspend fun provide(request: StatusEvidenceRequest): List<StatusEvidenceObject> {
            requests.add(request)
            if (firstRequest.compareAndSet(false, true)) onFirstRequest?.invoke()
            if (request.issuerId in failures) error("scripted status failure")
            return evidence[request.issuerId] ?: emptyList()
        }
    }

    private class GatedReceiver : ReceiverBindingHook {
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        override fun validate(bundle: ProofBundle, expected: ExpectedChallenge) {
            started.countDown()
            release.await()
        }
    }

    private class GatedStatus(private val inner: VectorStatus, private val started: CompletableDeferred<Unit>,
        private val release: CompletableDeferred<Unit>) : StatusEvidenceProvider {
        override suspend fun provide(request: StatusEvidenceRequest): List<StatusEvidenceObject> {
            started.complete(Unit)
            release.await()
            return inner.provide(request)
        }
    }

    private suspend fun vectorProviders(vector: JSONObject, req: VerifyRequest,
        onFirstStatus: (() -> Unit)? = null): Triple<VectorTrust, VectorStatus, VectorJournal> {
        val trustScript = vector.optJSONObject("trust") ?: JSONObject()
        val trustKey = trustScript.optJSONObject("root_public_key")?.let(::publicKeyOf)
            ?: HybridPublicKey(ByteArray(0), ByteArray(0))
        val trust = VectorTrust(trustKey,
            TrustOutcome.fromSpelling(trustScript.optString("outcome")) ?: TrustOutcome.UNAVAILABLE,
            trustScript.optString("mode") == "error",
            trustScript.optJSONArray("registry")?.let { records ->
                ReferenceTrustRegistry((0 until records.length()).map { publicKeyOf(records.getJSONObject(it)) })
            })
        val evidenceObject = vector.getJSONObject("status_evidence")
        val evidence = evidenceObject.keys().asSequence().associateWith { issuer ->
            val objects = evidenceObject.getJSONObject(issuer).getJSONArray("objects")
            (0 until objects.length()).map { index ->
                val item = objects.getJSONObject(index)
                StatusEvidenceObject(item.getInt("object_type_code").toUShort(), item.b64("wire_b64"))
            }
        }
        val failures = evidenceObject.keys().asSequence().filter { issuer ->
            evidenceObject.getJSONObject(issuer).getString("mode") == "error"
        }.toSet()
        val status = VectorStatus(evidence, failures, onFirstStatus)
        val journal = VectorJournal(emptySecurityJournalSnapshot())
        val script = vector.getJSONObject("journal")
        if (script.optJSONArray("setup") != null) {
            for (step in script.arr("setup")) {
                val key = publicKeyOf(step.getJSONObject("public_key"))
                when (step.getString("op")) {
                    "configure_status_key" -> configureStatusKeyEpoch(journal, step.getString("issuer_id"),
                        step.getLong("epoch").toULong(), key)
                    "apply" -> {
                        assertEquals(3, step.getInt("object_type_code"))
                        applyRevocationListToJournal(journal, decodeRevocationList(step.b64("wire_b64")),
                            step.getString("issuer_id"), step.getLong("epoch").toULong(), key,
                            req.statusPolicy, step.getLong("now"))
                    }
                    else -> error("unknown journal setup operation")
                }
            }
        } else if (script.getString("mode") !in listOf("unanchored", "absent")) {
            for (issuer in req.statusKeys.keys.sorted()) {
                val key = req.statusKeys.getValue(issuer)
                configureStatusKeyEpoch(journal, issuer, key.epoch, key.key)
            }
            for (step in script.arr("preload")) {
                assertEquals(3, step.getInt("object_type_code"))
                val key = req.statusKeys.getValue(step.getString("issuer_id"))
                applyRevocationListToJournal(journal, decodeRevocationList(step.b64("wire_b64")),
                    step.getString("issuer_id"), key.epoch, key.key, req.statusPolicy, step.getLong("now"))
            }
        }
        journal.setMode(script.getString("mode"))
        return Triple(trust, status, journal)
    }

    private class CountingAudience(private val values: List<AudienceMembership> = emptyList(),
        private val fails: Boolean = false) : AudienceProvider {
        val calls = AtomicInteger()
        override suspend fun memberships(deferred: List<DeferredConstraint>, receiverId: String): List<AudienceMembership> {
            calls.incrementAndGet()
            if (fails) error("scripted audience failure")
            return values
        }
    }

    fun verifierCorpusCommittedReceipts() = runBlocking {
        val vectors = Corpus.load("verifier-ordering.json").arr("vectors").filter { vector ->
            vector.getJSONObject("expected").getString("stage") == "committed"
        }
        assertEquals(397, vectors.size)
        for (vector in vectors) {
            val name = vector.getString("name")
            val registrationsJson = vector.optJSONArray("constraint_evaluators")
            val entries = (0 until (registrationsJson?.length() ?: 0)).map { registrationsJson!!.getJSONObject(it) }
            val evaluators = entries.map { CorpusEvaluator(it.getString("implementation"), it.optLong("valid_until")) }
            val registrations = entries.zip(evaluators).map { (item, evaluator) ->
                ConstraintEvaluatorRegistration(ConstraintProfileDescriptor(
                    item.getString("profile"), item.getString("type")), evaluator)
            }
            val timeout = if (entries.any { it.getString("implementation") == "fault:timeout" }) 10uL else 1000uL
            val registry = if (registrations.isEmpty()) null else ConstraintEvaluatorRegistry(timeout, registrations)
            val req = request(name, registry)
            val (trust, status, journal) = vectorProviders(vector, req)
            val store = CreatedClaimStore(claimedAt = vector.getLong("now") + vector.optLong("claim_time_offset"),
                finalizeTimeOffset = vector.optLong("finalize_time_offset"))
            val baseStore: ClaimStore = store
            val memberships = vector.optJSONArray("audience_memberships")?.let { array ->
                (0 until array.length()).map { index ->
                    val item = array.getJSONObject(index)
                    AudienceMembership(item.getLong("delegation_index").toULong(),
                        item.getLong("constraint_index").toULong(), item.getString("receiver_id"),
                        item.strings("trust_domain_ids"), item.getLong("issued_at"),
                        item.getLong("expires_at"), item.getString("evidence_digest"))
                }
            } ?: emptyList()
            val audience = CountingAudience(memberships, vector.getString("audience_mode") == "error")
            val rate = if (vector.getString("rate") == "absent") null else VectorRate(vector.getString("rate"))
            val receiver = if (vector.getString("receiver_binding_hook") == "accept") ReceiverProbe(false) else null
            val journalStore: SecurityJournalStore? = if (vector.getJSONObject("journal").getString("mode") == "absent")
                null else journal
            val panicKind = when (name) {
                "trust_provider_panic" -> 1
                "status_provider_panic" -> 2
                "audience_provider_panic" -> 3
                "rate_store_panic" -> 4
                "extension_evaluator_panic" -> 5
                else -> 0
            }
            if (panicKind == 1) assertEquals(name, "panic", vector.getJSONObject("trust").getString("mode"))
            if (panicKind == 2) org.junit.Assert.assertTrue(name,
                vector.getJSONObject("status_evidence").keys().asSequence().any {
                    vector.getJSONObject("status_evidence").getJSONObject(it).getString("mode") == "panic"
                })
            if (panicKind == 3) assertEquals(name, "panic", vector.getString("audience_mode"))
            if (panicKind == 4) assertEquals(name, "panic", vector.getString("rate"))
            if (panicKind == 5) org.junit.Assert.assertTrue(name,
                vector.getJSONArray("constraint_evaluators").let { array ->
                    (0 until array.length()).any { array.getJSONObject(it).getString("implementation") == "fault:panic" }
                })
            // A test-only Rust unwind after the foreign call exercises core
            // containment without treating a JVM throwable as a Rust panic.
            if (panicKind != 0) callbackPanicHooks.ratify_ffi_test_arm_callback_panic(panicKind)
            val (outcome, remaining) = try {
                val result = verifyProofBundle(req, baseStore, trust = trust, audience = audience,
                    receiverBinding = receiver, statusEvidence = status, statusJournal = journalStore, rate = rate)
                result to callbackPanicHooks.ratify_ffi_test_callback_panic_remaining()
            } finally {
                callbackPanicHooks.ratify_ffi_test_arm_callback_panic(0)
            }
            assertEquals("$name callback panic hook was not reached", 0,
                remaining)
            assertEquals(name + ": " + (outcome.errorDetail ?: ""), VerifyStage.COMMITTED, outcome.stage)
            org.junit.Assert.assertArrayEquals(name, vector.getJSONObject("expected").b64("receipt_body_b64"),
                outcome.committed?.receiptBody)
            assertEquals(name, 1, store.claims)
            assertEquals(name, 1, store.finalizations)
            assertEquals(name, listOf(vector.getJSONObject("expected").optLong("allow_valid_until")), store.allowHorizons)
            assertEquals(name, vector.getJSONObject("expected").getJSONObject("callback_counts").getInt("progress"),
                store.progressWrites)
            val expectedEvidence: List<StatusEvidenceEntry> = vector.getJSONObject("expected").optJSONArray("status_evidence")?.let { array ->
                (0 until array.length()).map { index ->
                    val item = array.getJSONObject(index)
                    StatusEvidenceEntry(item.getString("issuer_id"), item.getString("status_key_id"),
                        item.getLong("sequence"), item.getInt("object_type_code").toUShort(), item.getString("digest"))
                }
            } ?: emptyList()
            assertEquals(name, expectedEvidence, store.progressRecords.lastOrNull()?.statusEvidence ?: emptyList<StatusEvidenceEntry>())
            val callbacks = vector.getJSONObject("expected").getJSONObject("callback_counts")
            assertEquals(name, callbacks.getInt("receiver_binding"), receiver?.calls?.get() ?: 0)
            assertEquals(name, callbacks.getInt("trust"), trust.calls.get())
            assertEquals(name, callbacks.getInt("status"), status.requests.size)
            assertEquals(name, callbacks.getInt("audience"), audience.calls.get())
            assertEquals(name, callbacks.getInt("rate"), rate?.batches?.size ?: 0)
            rate?.batches?.firstOrNull()?.let { batch ->
                val expectedBatch = vector.getJSONObject("expected").arr("rate_batch").map {
                    RateReservation(it.getString("issuer_id"), it.getString("cert_id"),
                        it.getLong("window_s"), it.getLong("limit"))
                }
                assertEquals(name, expectedBatch, batch)
            }
            assertEquals(name, callbacks.optInt("evaluator"), evaluators.sumOf { it.calls.get() })
            val expectedRequests = vector.getJSONObject("expected").arr("status_requests")
            assertEquals(name, expectedRequests.size, status.requests.size)
            for ((actual, expected) in status.requests.zip(expectedRequests)) {
                assertEquals(name, expected.getString("issuer_id"), actual.issuerId)
                assertEquals(name, expected.getLong("status_key_epoch").toULong(), actual.statusKeyEpoch)
                assertEquals(name, expected.getString("status_key_id"), actual.statusKeyId)
                val refs = expected.arr("refs")
                assertEquals(name, refs.size, actual.refs.size)
                for ((actualRef, expectedRef) in actual.refs.zip(refs)) {
                    assertEquals(name, expectedRef.getString("issuer_id"), actualRef.issuerId)
                    assertEquals(name, expectedRef.getString("cert_id"), actualRef.certId)
                }
            }
        }
    }

    private val emptyAudience = object : AudienceProvider {
        override suspend fun memberships(deferred: List<DeferredConstraint>, receiverId: String) = emptyList<AudienceMembership>()
    }

    @Test fun extensionEvaluatorsRunThroughLiveVerifier() = runBlocking {
        val corpus = Corpus.load("verifier-ordering.json")
        val cases = listOf(
            Triple("extension_max_count_pass", "pass", "authorized"),
            Triple("extension_max_count_exceeded", "denied", "constraint_denied"),
            Triple("extension_evaluator_error", "error", "constraint_unverifiable"),
            Triple("extension_evaluator_timeout", "timeout", "constraint_unverifiable"),
        )
        for ((name, mode, reason) in cases) {
            val vectors = corpus.getJSONArray("vectors")
            val vector = (0 until vectors.length()).asSequence().map(vectors::getJSONObject)
                .first { it.getString("name") == name }
            val registration = vector.getJSONArray("constraint_evaluators").getJSONObject(0)
            val evaluator = VectorEvaluator(mode)
            val registry = ConstraintEvaluatorRegistry(if (mode == "timeout") 10u else 1000u,
                listOf(ConstraintEvaluatorRegistration(ConstraintProfileDescriptor(
                    registration.getString("profile"), registration.getString("type")), evaluator)))
            val req = request(name, registry)
            val (trust, status, journal) = vectorProviders(vector, req)
            val outcome = verifyProofBundle(req, CreatedClaimStore(), trust = trust, audience = emptyAudience,
                statusEvidence = status, statusJournal = journal)
            assertEquals(name + ": " + (outcome.errorDetail ?: ""), VerifyStage.COMMITTED, outcome.stage)
            assertEquals(name, reason, JSONObject(String(outcome.committed!!.receiptBody)).getString("decision_reason"))
            assertEquals(name, 1, evaluator.calls.get())
            assertEquals(name, registration.getString("type"), evaluator.observedType)
            org.junit.Assert.assertNotNull(name, evaluator.observedParams)
        }
    }

    private fun stagedPreflightRequest(name: String): PreflightRequest {
        val req = request(name)
        return PreflightRequest(req.bundle, req.expected, req.contextPolicy, req.requiredScope,
            req.verifierNamespace, req.replayEpoch, req.verifierId, req.now,
            req.maxChallengeAgeSeconds, req.futureSkewSeconds)
    }

    @Test fun stagedClaimLocalAssessmentStaysPendingWithoutAuthenticatedStatus() = runBlocking {
        val req = request("allow_bound_context")
        val preflight = preflightProofBundle(stagedPreflightRequest("allow_bound_context"))
        val store = CreatedClaimStore(claimedAt = req.now)
        val staged = claimProofBundle(req.bundle, preflight, req.verifierNamespace,
            req.replayEpoch, req.now, store)
        assertEquals(ClaimDisposition.CREATED, staged.disposition)
        val token = requireNotNull(staged.evaluationToken)
        val root = Fixture.privateKey("root")
        val options = LocalAuthorizationOptions(req.futureSkewSeconds, req.requiredScope,
            root.keyId, root.publicKey, true, req.context, req.tzdbVersion,
            req.contextPolicy, req.expected, token)
        val assessment = evaluateLocalAuthorization(req.bundle, options)
        assertEquals("pending_external_checks", assessment.status)
        org.junit.Assert.assertTrue(assessment.statusChecks.isNotEmpty())
        val second = evaluateLocalAuthorization(req.bundle, options)
        assertEquals("evaluation_in_progress", second.status)
        assertEquals("claim_in_progress", second.reason)
        assertEquals("configuration_invalid", classOf {
            resolveClaimAfterAudience(token, emptyList())
        })
        val replay = claimProofBundle(req.bundle, preflight, req.verifierNamespace,
            req.replayEpoch, req.now, CreatedClaimStore(claimedAt = req.now,
                disposition = ClaimDisposition.IN_PROGRESS))
        assertEquals(ClaimDisposition.IN_PROGRESS, replay.disposition)
        org.junit.Assert.assertNull(replay.evaluationToken)
    }

    @Test fun stagedFinalizeRefusesSameTokenReentry() = runBlocking {
        val req = request("trust_unavailable")
        val payloadStore = CreatedClaimStore(claimedAt = req.now)
        val composed = verifyProofBundle(req, payloadStore, trust = UnavailableTrust())
        assertEquals(VerifyStage.COMMITTED, composed.stage)
        val terminal = requireNotNull(payloadStore.lastTerminalResult)
        val body = requireNotNull(payloadStore.lastReceiptBody)
        lateinit var token: EvaluationToken
        lateinit var store: CreatedClaimStore
        var nestedError: Throwable? = null
        store = CreatedClaimStore(onFinalize = {
            try {
                finalizeClaimProofBundle(token, store, terminal, body)
                org.junit.Assert.fail("same-token reentry succeeded")
            } catch (e: Throwable) { nestedError = e }
        }, claimedAt = req.now)
        val preflight = preflightProofBundle(stagedPreflightRequest("trust_unavailable"))
        val staged = claimProofBundle(req.bundle, preflight, req.verifierNamespace,
            req.replayEpoch, req.now, store)
        token = requireNotNull(staged.evaluationToken)
        val options = LocalAuthorizationOptions(req.futureSkewSeconds, req.requiredScope,
            "", HybridPublicKey(ByteArray(0), ByteArray(0)), false, req.context,
            req.tzdbVersion, req.contextPolicy, req.expected, token)
        assertEquals("trust_unavailable", evaluateLocalAuthorization(req.bundle, options).reason)
        org.junit.Assert.assertTrue(finalizeClaimProofBundle(token, store, terminal, body))
        assertEquals(ErrorClass.CONFIGURATION_INVALID, (nestedError as? RatifyException)?.errorClass)
        assertEquals(1, store.finalizations)
    }

    @Test fun sealedPreflightVectors() {
        preflightProofBundle(stagedPreflightRequest("allow_bound_context"))
        val vectors = Corpus.load("verifier-ordering.json").arr("vectors").filter {
            it.getJSONObject("expected").getString("stage") == "preflight"
        }
        assertEquals(149, vectors.size)
        // The composed verifier also checks request context, status config, hooks and claim storage.
        val stagedSuccess = setOf(
            "config_status_lifetime_above_bound", "request_amount_negative", "request_amount_above_safe_integer",
            "request_currency_lowercase", "request_currency_two_letters", "request_amount_without_has_amount",
            "overflow_status_age_max_safe_integer", "overflow_status_lifetime_max_safe_integer",
            "receiver_binding_hook_rejects", "claim_proof_conflict", "claim_store_unavailable",
            "extension_context_negative_count", "extension_context_bad_name", "extension_context_value_too_long",
            "pre_claim_store_absent", "status_skew_verifier0_status300", "status_skew_verifier300_status0",
            "pre_hook_reject_with_in_progress", "pre_hook_reject_and_claim_absent",
            "config_status_skew_one_above_future_skew",
        )
        val stagedMissingExpected = setOf(
            "pre_config_invalid_and_expected_missing", "pre_reqctx_invalid_and_expected_missing",
            "config_verifier_id_absent_before_expected_challenge", "config_namespace_empty_before_expected_challenge",
        )
        org.junit.Assert.assertTrue((stagedSuccess + stagedMissingExpected +
            "pre_claim_store_absent_before_bad_signature").all { name -> vectors.any { it.getString("name") == name } })
        for (vector in vectors) {
            val name = vector.getString("name")
            val expected = when {
                name in stagedSuccess -> "ok"
                name in stagedMissingExpected -> "expected_challenge_unavailable"
                name == "pre_claim_store_absent_before_bad_signature" -> "invalid_signature"
                else -> vector.getJSONObject("expected").getString("error_class")
            }
            if (name in stagedSuccess || name in stagedMissingExpected ||
                name == "pre_claim_store_absent_before_bad_signature") {
                org.junit.Assert.assertNotEquals(name, expected, vector.getJSONObject("expected").getString("error_class"))
            }
            assertEquals(name, expected,
                classOf { preflightProofBundle(stagedPreflightRequest(name)) })
        }
    }

    @Test fun evaluatorDeadlineWaitsForBlockedCallback() = runBlocking {
        val vector = Corpus.load("verifier-ordering.json").arr("vectors").first {
            it.getString("name") == "extension_evaluator_timeout"
        }
        val registration = vector.getJSONArray("constraint_evaluators").getJSONObject(0)
        val entered = CompletableDeferred<Unit>()
        val deadlineSeen = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val cancelledOnReturn = AtomicBoolean()
        val calls = AtomicInteger()
        val evaluator = object : ConstraintEvaluator {
            override suspend fun evaluate(input: ConstraintEvaluationInput): ConstraintEvaluationResult {
                calls.incrementAndGet()
                entered.complete(Unit)
                val job = currentCoroutineContext()[Job]!!
                try {
                    while (!job.isCancelled && !release.isCompleted) {
                        withContext(NonCancellable) { delay(5) }
                    }
                    deadlineSeen.complete(Unit)
                    withContext(NonCancellable) { release.await() }
                } finally {
                    cancelledOnReturn.set(job.isCancelled)
                }
                return ConstraintEvaluationResult(ConstraintOutcome.PASS)
            }
        }
        val registry = ConstraintEvaluatorRegistry(10u,
            listOf(ConstraintEvaluatorRegistration(ConstraintProfileDescriptor(
                registration.getString("profile"), registration.getString("type")), evaluator)))
        val req = request(vector.getString("name"), registry)
        val (trust, status, journal) = vectorProviders(vector, req)
        val completed = AtomicBoolean()
        val releaseWasOpenAtReturn = AtomicBoolean()
        val call = async(Dispatchers.Default) {
            val result = verifyProofBundle(req, CreatedClaimStore(), trust = trust, audience = emptyAudience,
                statusEvidence = status, statusJournal = journal)
            releaseWasOpenAtReturn.set(release.isCompleted)
            completed.set(true)
            result
        }
        try {
            withTimeout(10_000) { entered.await(); deadlineSeen.await() }
            delay(50)
            org.junit.Assert.assertFalse("calling-thread evaluator must still own the call", completed.get())
        } finally {
            release.complete(Unit)
        }
        val outcome = withTimeout(10_000) { call.await() }
        org.junit.Assert.assertTrue("verification returned before its evaluator", releaseWasOpenAtReturn.get())
        org.junit.Assert.assertTrue("deadline did not cancel the evaluator job", cancelledOnReturn.get())
        assertEquals(1, calls.get())
        assertEquals(VerifyStage.COMMITTED, outcome.stage)
        assertEquals("constraint_unverifiable",
            JSONObject(String(outcome.committed!!.receiptBody)).getString("decision_reason"))

        val fastEvaluator = object : ConstraintEvaluator {
            override suspend fun evaluate(input: ConstraintEvaluationInput) =
                ConstraintEvaluationResult(ConstraintOutcome.PASS)
        }
        val fastRegistry = ConstraintEvaluatorRegistry(1000u,
            listOf(ConstraintEvaluatorRegistration(ConstraintProfileDescriptor(
                registration.getString("profile"), registration.getString("type")), fastEvaluator)))
        val fastRequest = request(vector.getString("name"), fastRegistry)
        val (fastTrust, fastStatus, fastJournal) = vectorProviders(vector, fastRequest)
        val fastOutcome = verifyProofBundle(fastRequest, CreatedClaimStore(), trust = fastTrust,
            audience = emptyAudience, statusEvidence = fastStatus, statusJournal = fastJournal)
        assertEquals(VerifyStage.COMMITTED, fastOutcome.stage)
        assertEquals("authorized",
            JSONObject(String(fastOutcome.committed!!.receiptBody)).getString("decision_reason"))
    }

    private class ExhaustedBarrierStore : RateAtFinalizationClaimStore {
        private var claimed: ChallengeClaim? = null
        private val counters = mutableMapOf<String, Long>()
        var observedBatch: List<RateReservation> = emptyList()
            private set
        val terminalDecisions = mutableListOf<String>()
        var finalizations = 0
            private set
        var allowAttempts = 0
            private set
        private fun key(r: RateReservation) = "${r.issuerId}|${r.certId}|${r.windowSeconds}"
        override suspend fun authoritativeTime(): Long = 1_800_000_000
        override suspend fun claim(claim: ChallengeClaim): ClaimResult = synchronized(this) {
            observedBatch = claim.rateBatch
            claimed = claim
            counters[key(claim.rateBatch.first())] = claim.rateBatch.first().limit
            ClaimResult(ClaimDisposition.CREATED, 1_800_000_000, ByteArray(32) { 7 })
        }
        override suspend fun finalize(claimId: String, ownerToken: ByteArray, terminalResult: ByteArray,
            receiptBody: ByteArray, allowValidUntil: Long): Boolean = synchronized(this) {
            finalizations++
            val decision = JSONObject(String(terminalResult)).getString("decision")
            terminalDecisions.add(decision)
            if (decision == "allow") {
                allowAttempts++
                val batch = claimed!!.rateBatch
                if (batch.any { (counters[key(it)] ?: 0) >= it.limit }) throw StoreError.RateLimitExceeded()
                batch.forEach { counters[key(it)] = (counters[key(it)] ?: 0) + 1 }
            }
            true
        }
        override suspend fun recordProgress(claimId: String, ownerToken: ByteArray, progress: EvaluationProgress) {}
        override suspend fun loadInterrupted(claimId: String): InterruptedClaim = error("not interrupted")
        override suspend fun recoverInterrupted(claimId: String, terminalResult: ByteArray,
            receiptBody: ByteArray): Boolean = false
        fun counterValues(): List<Long> = synchronized(this) { claimed!!.rateBatch.map { counters[key(it)] ?: 0 } }
    }

    @Test fun rateBarrierMapsCapacityRefusalAndRetriesDeny() = runBlocking {
        val corpus = Corpus.load("verifier-ordering.json")
        val vectors = corpus.getJSONArray("vectors")
        val vector = (0 until vectors.length()).asSequence().map(vectors::getJSONObject)
            .first { it.getString("name") == "rate_multi_batch" }
        val batch = vector.getJSONObject("expected").getJSONArray("rate_batch")
        val expectedBatch = (0 until batch.length()).map { index ->
            val item = batch.getJSONObject(index)
            RateReservation(item.getString("issuer_id"), item.getString("cert_id"),
                item.getLong("window_s"), item.getLong("limit"))
        }
        val req = request("rate_multi_batch")
        val (trust, status, journal) = vectorProviders(vector, req)
        val store = ExhaustedBarrierStore()
        val outcome = verifyProofBundle(req, store, trust = trust, audience = emptyAudience,
            statusEvidence = status, statusJournal = journal)
        assertEquals(VerifyStage.COMMITTED, outcome.stage)
        assertEquals("constraint_denied", JSONObject(String(outcome.committed!!.receiptBody)).getString("decision_reason"))
        assertEquals(1, store.allowAttempts)
        assertEquals(2, store.finalizations)
        assertEquals(expectedBatch, store.observedBatch)
        assertEquals(listOf("allow", "deny"), store.terminalDecisions)
        assertEquals(listOf(3L, 0L, 0L), store.counterValues())
    }

    @Test fun trustUnavailabilityCommitsOnlyANonactionableHandoff() = runBlocking {
        val store = CreatedClaimStore()
        val trust = UnavailableTrust()
        val outcome = verifyProofBundle(request("trust_unavailable"), store, trust = trust)
        assertEquals(VerifyStage.COMMITTED, outcome.stage)
        assertEquals(null, outcome.errorClass)
        org.junit.Assert.assertNotNull(outcome.committed)
        assertEquals(1, store.claims)
        assertEquals(2, store.progressWrites)
        assertEquals(1, store.finalizations)
        assertEquals(1, trust.calls)
    }

    @Test fun cancellationAfterStoreCommitPreservesCommittedHandoff() = runBlocking {
        val started = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val store = CreatedClaimStore(onFinalize = { started.complete(Unit); release.await() })
        val trust = UnavailableTrust()
        val observed = AtomicReference<VerifyOutcome?>()
        val request = request("trust_unavailable")
        val call = launch { observed.set(verifyProofBundle(request, store, trust = trust)) }
        started.await()
        call.cancel()
        release.complete(Unit)
        call.join()
        assertEquals(VerifyStage.COMMITTED, observed.get()?.stage)
        org.junit.Assert.assertNotNull(observed.get()?.committed)
    }

    @Test fun replayComparesSealedClaimValuesIncludingBytes() {
        fun claim(stream: ByteArray) = ChallengeClaim("id", "ns", 1, "challenge", "proof", "bundle",
            listOf("issuer"), "scope", "policy", "verifier", "agent", true,
            listOf(RateReservation("issuer", "cert", 60, 2)), 10, 20, 5, 1, stream, 4,
            listOf(ConstraintEvaluatorRef("kind", "digest")))
        val input = byteArrayOf(1, 2)
        val stored = claim(input)
        input[0] = 9
        assertEquals(claim(byteArrayOf(1, 2)), stored)
        assertEquals(claim(byteArrayOf(1, 2)).hashCode(), stored.hashCode())
        org.junit.Assert.assertNotEquals(claim(byteArrayOf(2, 1)), stored)
    }

    private class MissingCommittedStore : CommittedClaimStore {
        var calls = 0
        override suspend fun loadCommitted(claimId: String): CommittedClaim {
            assertEquals("missing", claimId)
            calls++
            throw StoreError.Classified(ErrorClass.CLAIM_NOT_FOUND, "no terminal record")
        }
    }

    private class VectorCommittedStore(private val record: CommittedClaim) : CommittedClaimStore {
        override suspend fun loadCommitted(claimId: String): CommittedClaim = record
    }

    private fun committedClaimFromRecord(step: JSONObject): CommittedClaim {
        val record = JSONObject(String(Base64.getDecoder().decode(step.getString("claim_record_b64"))))
        assertEquals(setOf("agent_id", "bundle_hash", "challenge_digest", "claim_id",
            "clock_skew_seconds", "constraint_evaluators", "context_policy_digest", "expires_at",
            "issued_at", "issuer_ids", "max_age_seconds", "namespace", "proof_digest", "rate_batch",
            "replay_epoch", "required_scope", "requires_rate", "stream_id", "stream_seq", "verifier_id"),
            record.keys().asSequence().toSet())
        val rateBatch = record.arr("rate_batch").map {
            RateReservation(it.getString("issuer_id"), it.getString("cert_id"),
                it.getLong("window_s"), it.getLong("limit"))
        }
        val evaluators = record.arr("constraint_evaluators").map {
            ConstraintEvaluatorRef(it.getString("type"), it.getString("profile_digest"))
        }
        val claim = ChallengeClaim(record.getString("claim_id"), record.getString("namespace"),
            record.getLong("replay_epoch"), record.getString("challenge_digest"),
            record.getString("proof_digest"), record.getString("bundle_hash"),
            record.strings("issuer_ids"), record.getString("required_scope"),
            if (record.isNull("context_policy_digest")) "" else record.get("context_policy_digest") as String,
            record.getString("verifier_id"), record.getString("agent_id"), record.getBoolean("requires_rate"),
            rateBatch, record.getLong("issued_at"), record.getLong("expires_at"),
            record.getLong("max_age_seconds"), record.getLong("clock_skew_seconds"),
            if (record.isNull("stream_id")) null else Base64.getDecoder().decode(record.get("stream_id") as String),
            if (record.isNull("stream_seq")) null else (record.get("stream_seq") as Number).toLong(), evaluators)
        return CommittedClaim(claim, Base64.getDecoder().decode(step.getString("claim_record_b64")),
            Base64.getDecoder().decode(step.getString("terminal_b64")),
            Base64.getDecoder().decode(step.getString("body_b64")),
            if (step.has("allow_valid_until")) step.getLong("allow_valid_until") else 0)
    }

    @Test fun resumePreservesStoreErrorAndCallsOnce() = runBlocking {
        val store = MissingCommittedStore()
        try {
            resumeCommittedClaim(store, "missing")
            fail("missing committed claim returned a handoff")
        } catch (e: RatifyException) {
            assertEquals(ErrorClass.CLAIM_NOT_FOUND, e.errorClass)
        }
        assertEquals(1, store.calls)
    }

    private class PendingReleaseStore(private val committed: CommittedOutcome) : ReleaseClaimStore {
        var loads = 0
        override suspend fun authoritativeTime(): Long = error("no receipt means no clock read")
        override suspend fun loadTerminal(claimId: String): TerminalClaimRecord {
            assertEquals(committed.claimId, claimId)
            loads++
            return TerminalClaimRecord(true, committed.receiptBodyDigest, committed.challengeExpiresAt,
                committed.allowHorizon ?: 0, 1_800_000_000, false, null)
        }
        override suspend fun recordRelease(record: ReleaseRecord): Unit = error("no receipt means no release record")
    }

    private class NoAcknowledgement : ReceiptCheckpoint {
        override suspend fun acknowledge(logId: String, sequence: Long, previousEntryHash: ByteArray,
            entryHash: ByteArray): CheckpointAcknowledgement = error("no receipt means no acknowledgement")
        override suspend fun get(logId: String, sequence: Long): CheckpointAcknowledgement =
            error("no receipt means no checkpoint read")
    }

    @Test fun committedHandoffCannotReleaseBeforeReceiptAppend() = runBlocking {
        val verified = verifyProofBundle(request("trust_unavailable"), CreatedClaimStore(), trust = UnavailableTrust())
        val committed = verified.committed!!
        val keys = Corpus.load("keys.json").getJSONArray("keys")
        val verifier = (0 until keys.length()).asSequence().map(keys::getJSONObject)
            .first { it.getString("name") == "verifier" }
        val store = PendingReleaseStore(committed)
        val result = releaseDecision(committed, null, publicKeyOf(verifier.getJSONObject("public_key")),
            "0123456789abcdef0123456789abcdef", store, NoAcknowledgement())
        assertEquals(ReleaseStatus.PENDING, result.status)
        assertEquals("receipt_not_appended", result.reason)
        assertEquals(null, result.decision)
        assertEquals(1, store.loads)
    }

    private class ReleasedStore(private val committed: CommittedOutcome) : ReleaseClaimStore {
        var recorded: ReleaseRecord? = null
        override suspend fun authoritativeTime(): Long = 1_800_000_000
        override suspend fun loadTerminal(claimId: String): TerminalClaimRecord =
            TerminalClaimRecord(true, committed.receiptBodyDigest, committed.challengeExpiresAt,
                committed.allowHorizon ?: 0, 1_800_000_000, false, recorded)
        override suspend fun recordRelease(record: ReleaseRecord) { recorded = record }
    }

    private class AcknowledgedReceipt(private val digest: ByteArray) : ReceiptCheckpoint {
        override suspend fun acknowledge(logId: String, sequence: Long, previousEntryHash: ByteArray,
            entryHash: ByteArray): CheckpointAcknowledgement = error("release only reads acknowledgement")
        override suspend fun get(logId: String, sequence: Long): CheckpointAcknowledgement =
            CheckpointAcknowledgement(logId, sequence, digest, 1_800_000_000)
    }

    @Test fun signedReceiptNeedsIndependentCheckpointToRelease() = runBlocking {
        val verified = verifyProofBundle(request("trust_unavailable"), CreatedClaimStore(), trust = UnavailableTrust())
        val committed = verified.committed!!
        val keys = Corpus.load("keys.json").getJSONArray("keys")
        val verifier = (0 until keys.length()).asSequence().map(keys::getJSONObject)
            .first { it.getString("name") == "verifier" }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val logId = "0123456789abcdef0123456789abcdef"
        val head = ReceiptHead(logId, key.keyId, 0, ByteArray(48))
        val receipt = signPreparedVerificationReceipt(committed.receiptBody, head, key)
        val wire = encodeVerificationReceipt(receipt)
        val digest = verificationReceiptDigest(receipt)
        val store = ReleasedStore(committed)
        val pending = releaseDecision(committed, wire, key.publicKey, logId, store, NoAcknowledgement())
        assertEquals(ReleaseStatus.PENDING, pending.status)
        assertEquals("acknowledgement_unavailable", pending.reason)
        assertEquals(null, pending.decision)
        assertEquals(null, store.recorded)
        val released = releaseDecision(committed, wire, key.publicKey, logId, store, AcknowledgedReceipt(digest))
        assertEquals(ReleaseStatus.RELEASED, released.status)
        org.junit.Assert.assertArrayEquals(wire, released.decision!!.receiptWire)
        assertEquals(false, released.decision!!.isAllowed(store))
        assertEquals(ReleaseStatus.RELEASED, store.recorded?.outcome)
    }

    @Test fun referenceStoreCommittedReceiptCheckpointAndRelease() = runBlocking {
        val req = request("trust_unavailable")
        val keys = Corpus.load("keys.json").getJSONArray("keys")
        val verifier = (0 until keys.length()).asSequence().map(keys::getJSONObject)
            .first { it.getString("name") == "verifier" }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val logId = "0123456789abcdef0123456789abcdef"
        val store = ReferenceStore(req.now, 30, logId, key)
        store.setAcknowledgementWithheld(true)
        val outcome = verifyProofBundle(req, store, trust = UnavailableTrust())
        assertEquals(VerifyStage.COMMITTED, outcome.stage)
        val committed = outcome.committed!!
        val saved = store.loadCommitted(committed.claimId)
        assertEquals(committed.claimId, saved.claim.claimId)
        assertEquals("trust_unavailable", JSONObject(String(saved.terminalResult)).getString("decision_reason"))
        org.junit.Assert.assertArrayEquals(committed.receiptBody, saved.receiptBody)
        assertEquals(committed.allowHorizon ?: 0, saved.allowHorizon)
        val wire = store.publish(committed.claimId, saved.receiptBody)
        val digest = verificationReceiptDigest(decodeVerificationReceipt(wire))
        val acknowledgement = store.acknowledge(logId, 1, ByteArray(48), digest)
        assertEquals(logId, acknowledgement.logId)
        assertEquals(1L, acknowledgement.sequence)
        org.junit.Assert.assertArrayEquals(digest, acknowledgement.entryHash)
        assertEquals(req.now, acknowledgement.timestamp)
        org.junit.Assert.assertArrayEquals(digest, store.get(logId, 1).entryHash)
        val released = releaseDecision(committed, wire, key.publicKey, logId, store, store)
        assertEquals(ReleaseStatus.RELEASED, released.status)
        assertEquals(ReleaseStatus.RELEASED, store.loadTerminal(committed.claimId).release?.outcome)
    }

    private class WrongEntryCheckpoint(private val store: ReferenceStore) : ReceiptCheckpoint {
        override suspend fun acknowledge(logId: String, sequence: Long, previousEntryHash: ByteArray,
            entryHash: ByteArray): CheckpointAcknowledgement = store.acknowledge(logId, sequence, previousEntryHash, entryHash)
        override suspend fun get(logId: String, sequence: Long): CheckpointAcknowledgement {
            val ack = store.get(logId, sequence)
            val hash = ack.entryHash.copyOf()
            hash[0] = (hash[0].toInt() xor 1).toByte()
            return CheckpointAcknowledgement(ack.logId, ack.sequence, hash, ack.timestamp)
        }
    }

    private class FailingReleaseStore(private val store: ReferenceStore,
        private val stateMismatch: Boolean) : ReleaseClaimStore {
        val recordAttempts = AtomicInteger()
        override suspend fun authoritativeTime(): Long = store.authoritativeTime()
        override suspend fun loadTerminal(claimId: String): TerminalClaimRecord = store.loadTerminal(claimId)
        override suspend fun recordRelease(record: ReleaseRecord) {
            recordAttempts.incrementAndGet()
            if (stateMismatch) throw StoreError.ReleaseStateMismatch()
            throw StoreError.Unavailable("claim store unavailable")
        }
    }

    private fun corruptReceiptSignature(wire: ByteArray): ByteArray {
        val receipt = decodeVerificationReceipt(wire)
        val ed25519 = receipt.signature.ed25519
        ed25519[0] = (ed25519[0].toInt() xor 1).toByte()
        return encodeVerificationReceipt(VerificationReceipt(receipt.version, receipt.logId, receipt.sequence,
            receipt.verifierId, receipt.agentId, receipt.humanId, receipt.bundleHash, receipt.issuerIds,
            receipt.decision, receipt.decisionReason, receipt.identityStatus, receipt.trustAssessment,
            receipt.statusAssessment, receipt.challengeAssessment, receipt.constraintEvaluators,
            receipt.contextAssessment, receipt.contextPolicyDigest, receipt.verifiedAt, receipt.requiredScope,
            receipt.grantedScope, receipt.statusEvidence, receipt.previousReceiptHash,
            HybridSignature(ed25519, receipt.signature.mlDsa65)))
    }

    @Test fun concurrentClaimStormHasOneCommit() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first { it.getString("name") == "same_challenge_claim_storm" }
        val participant = scenario.arr("participants").first()
        assertEquals("verify", participant.getString("op"))
        assertEquals("A", participant.getString("request"))
        assertEquals(8, participant.getInt("count"))
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val keys = Corpus.load("keys.json").getJSONArray("keys")
        val verifier = (0 until keys.length()).map(keys::getJSONObject)
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val req = request("A", corpusName = "lifecycle-scenarios.json")
            val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject("A"), req)
            val calls = List(participant.getInt("count")) {
                async(Dispatchers.Default) { verifyProofBundle(req, store,
                    trust = trust, statusEvidence = status, statusJournal = journal) }
            }
            val outcomes = calls.map { it.await() }
            assertEquals("iteration $iteration", 8, outcomes.size)
            assertEquals("iteration $iteration", 1, outcomes.count { it.stage == VerifyStage.COMMITTED })
            org.junit.Assert.assertTrue("iteration $iteration", outcomes.all { outcome ->
                outcome.stage == VerifyStage.COMMITTED && outcome.committed != null && outcome.errorClass == null ||
                    outcome.stage == VerifyStage.REPLAY && outcome.disposition in
                        setOf(ClaimDisposition.IN_PROGRESS, ClaimDisposition.TERMINAL_REPLAY)
            })
            val body = JSONObject(String(checkNotNull(outcomes.first { it.stage == VerifyStage.COMMITTED }.committed).receiptBody))
            assertEquals("iteration $iteration", "allow", body.getString("decision"))
            assertEquals("iteration $iteration", "authorized", body.getString("decision_reason"))
            val replay = verifyProofBundle(req, store,
                trust = trust, statusEvidence = status, statusJournal = journal)
            assertEquals("iteration $iteration", VerifyStage.REPLAY, replay.stage)
            assertEquals("iteration $iteration", ClaimDisposition.TERMINAL_REPLAY, replay.disposition)
            val winner = checkNotNull(outcomes.first { it.stage == VerifyStage.COMMITTED }.committed)
            val wire = store.publish(winner.claimId, winner.receiptBody)
            assertEquals("iteration $iteration", 1L, decodeVerificationReceipt(wire).sequence)
            org.junit.Assert.assertArrayEquals(wire, store.publish(winner.claimId, winner.receiptBody))
            val released = releaseDecision(winner, wire, key.publicKey, inputs.getString("log_id"), store, store)
            assertEquals("iteration $iteration", ReleaseStatus.RELEASED, released.status)
            assertEquals("iteration $iteration", "allow", released.decision?.decision)
            assertEquals("iteration $iteration", scenario.getLong("start_time"), released.decision?.releaseTime)
        }
    }

    @Test fun concurrentClaimsRecoverOnceAfterLease() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first {
            it.getString("name") == "same_challenge_claim_storm_store_level"
        }
        val participant = scenario.arr("participants").first()
        assertEquals("claim_only", participant.getString("op"))
        assertEquals(8, participant.getInt("count"))
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val expected = checkNotNull(req.expected)
        val bundle = decodeProofBundle(req.bundle)
        val hash = bundleHash(bundle)
        val claim = ChallengeClaim(protocolClaimId(expected.verifierNamespace, expected.replayEpoch, expected.value),
            expected.verifierNamespace, expected.replayEpoch, "sha384:" + challengeClaimDigest(expected.value).hex(),
            hash, hash, bundle.delegations.map { it.issuerId }.distinct().sorted(), req.requiredScope,
            req.contextPolicy?.digest ?: "", expected.verifierId, bundle.agentId, false, emptyList(),
            expected.issuedAt, expected.expiresAt, req.maxChallengeAgeSeconds, req.futureSkewSeconds,
            bundle.streamId, bundle.streamSeq, emptyList())
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val calls = List(participant.getInt("count")) { async(Dispatchers.Default) { store.claim(claim) } }
            val results = calls.map { it.await() }
            assertEquals("iteration $iteration", 1, results.count { it.disposition == ClaimDisposition.CREATED })
            org.junit.Assert.assertTrue("iteration $iteration", results.all {
                it.disposition in setOf(ClaimDisposition.CREATED, ClaimDisposition.IN_PROGRESS)
            })
            val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject("A"), req)
            val replay = verifyProofBundle(req, store,
                trust = trust, statusEvidence = status, statusJournal = journal)
            assertEquals("iteration $iteration", VerifyStage.REPLAY, replay.stage)
            assertEquals("iteration $iteration", ClaimDisposition.IN_PROGRESS, replay.disposition)
            store.setTime(scenario.arr("after")[1].getLong("time"))
            val recovered = recoverInterruptedClaim(store, claim.claimId)
            val body = JSONObject(String(recovered.receiptBody))
            assertEquals("iteration $iteration", "indeterminate", body.getString("decision"))
            assertEquals("iteration $iteration", "evaluation_interrupted", body.getString("decision_reason"))
            val wire = store.publish(recovered.claimId, recovered.receiptBody)
            assertEquals("iteration $iteration", 1L, decodeVerificationReceipt(wire).sequence)
        }
    }

    @Test fun concurrentReleaseIsIdentical() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first { it.getString("name") == "concurrent_release_of_one_decision" }
        val participant = scenario.arr("participants").first()
        assertEquals("release", participant.getString("op"))
        assertEquals(8, participant.getInt("count"))
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject("A"), req)
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val verified = verifyProofBundle(req, store,
                trust = trust, statusEvidence = status, statusJournal = journal)
            val committed = checkNotNull(verified.committed) { "iteration $iteration" }
            val wire = store.publish(committed.claimId, committed.receiptBody)
            val calls = List(participant.getInt("count")) {
                async(Dispatchers.Default) {
                    releaseDecision(committed, wire, key.publicKey, inputs.getString("log_id"), store, store)
                }
            }
            val releases = calls.map { it.await() }
            assertEquals("iteration $iteration", 8, releases.size)
            for (result in releases) {
                assertEquals("iteration $iteration", ReleaseStatus.RELEASED, result.status)
                assertEquals("iteration $iteration", "allow", result.decision?.decision)
                assertEquals("iteration $iteration", scenario.getLong("start_time"), result.decision?.releaseTime)
                org.junit.Assert.assertArrayEquals(wire, result.decision?.receiptWire)
            }
            org.junit.Assert.assertArrayEquals(wire, store.publish(committed.claimId, committed.receiptBody))
        }
    }

    @Test fun concurrentStreamAdvanceAdmitsOneSequenceTwo() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first { it.getString("name") == "concurrent_stream_advances" }
        val participants = scenario.arr("participants")
        assertEquals(listOf("S2", "S2b"), participants.map { it.getString("request") })
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            suspend fun verify(name: String): VerifyOutcome {
                val req = request(name, corpusName = "lifecycle-scenarios.json")
                val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject(name), req)
                return verifyProofBundle(req, store, trust = trust, statusEvidence = status, statusJournal = journal)
            }
            assertEquals("iteration $iteration", VerifyStage.COMMITTED,
                verify(scenario.arr("setup")[0].getString("request")).stage)
            val calls = participants.flatMap { participant ->
                List(participant.getInt("count")) {
                    async(Dispatchers.Default) {
                        participant.getString("request") to verify(participant.getString("request"))
                    }
                }
            }
            val results = calls.map { it.await() }
            assertEquals("iteration $iteration", 6, results.size)
            val winners = results.filter { it.second.stage == VerifyStage.COMMITTED }
            assertEquals("iteration $iteration", 1, winners.size)
            val winner = winners.single().first
            for ((name, outcome) in results) {
                if (name == winner) {
                    org.junit.Assert.assertTrue("iteration $iteration", outcome.stage == VerifyStage.COMMITTED ||
                        outcome.stage == VerifyStage.REPLAY && outcome.disposition in
                        setOf(ClaimDisposition.TERMINAL_REPLAY, ClaimDisposition.IN_PROGRESS))
                } else {
                    assertEquals("iteration $iteration", VerifyStage.PREFLIGHT, outcome.stage)
                    assertEquals("iteration $iteration", ErrorClass.STREAM_SEQUENCE_MISMATCH, outcome.errorClass)
                }
            }
            val skipped = verify(scenario.arr("after")[0].getString("request"))
            assertEquals("iteration $iteration", VerifyStage.PREFLIGHT, skipped.stage)
            assertEquals("iteration $iteration", ErrorClass.STREAM_SEQUENCE_MISMATCH, skipped.errorClass)
            assertEquals("iteration $iteration", VerifyStage.COMMITTED,
                verify(scenario.arr("after")[1].getString("request")).stage)
        }
    }

    @Test fun concurrentRateAdmissionHasTwoWinners() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first { it.getString("name") == "rate_admission_under_contention" }
        val participants = scenario.arr("participants")
        assertEquals(listOf("R1", "R2", "R3", "R4"), participants.map { it.getString("request") })
        org.junit.Assert.assertTrue(scenario.getBoolean("rate_at_finalization"))
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val rateStore = store.withRateAtFinalization()
            val calls = participants.flatMap { participant ->
                val name = participant.getString("request")
                val req = request(name, corpusName = "lifecycle-scenarios.json")
                val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject(name), req)
                List(participant.getInt("count")) {
                    async(Dispatchers.Default) {
                        name to verifyProofBundle(req, rateStore,
                            trust = trust, statusEvidence = status, statusJournal = journal)
                    }
                }
            }
            val results = calls.map { it.await() }
            assertEquals("iteration $iteration", 8, results.size)
            val committed = results.filter { it.second.stage == VerifyStage.COMMITTED }
            assertEquals("iteration $iteration", 4, committed.size)
            assertEquals("iteration $iteration", 4, committed.map { it.first }.toSet().size)
            val decisions = committed.map {
                val body = JSONObject(String(checkNotNull(it.second.committed).receiptBody))
                body.getString("decision") to body.getString("decision_reason")
            }
            assertEquals("iteration $iteration", 2, decisions.count { it == ("allow" to "authorized") })
            assertEquals("iteration $iteration", 2, decisions.count { it == ("deny" to "constraint_denied") })
            org.junit.Assert.assertTrue("iteration $iteration", results.all {
                it.second.stage == VerifyStage.COMMITTED || it.second.stage == VerifyStage.REPLAY &&
                    it.second.disposition in setOf(ClaimDisposition.TERMINAL_REPLAY, ClaimDisposition.IN_PROGRESS)
            })
        }
    }

    @Test fun concurrentTwoCounterRateAdmissionIsAtomic() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first {
            it.getString("name") == "rate_two_counter_admission_under_contention"
        }
        val participants = scenario.arr("participants")
        assertEquals(listOf("T1", "T2"), participants.map { it.getString("request") })
        org.junit.Assert.assertTrue(scenario.getBoolean("rate_at_finalization"))
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val rateStore = store.withRateAtFinalization()
            val calls = participants.flatMap { participant ->
                val name = participant.getString("request")
                val req = request(name, corpusName = "lifecycle-scenarios.json")
                val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject(name), req)
                List(participant.getInt("count")) {
                    async(Dispatchers.Default) {
                        name to verifyProofBundle(req, rateStore,
                            trust = trust, statusEvidence = status, statusJournal = journal)
                    }
                }
            }
            val results = calls.map { it.await() }
            assertEquals("iteration $iteration", 4, results.size)
            val committed = results.filter { it.second.stage == VerifyStage.COMMITTED }
            assertEquals("iteration $iteration", 2, committed.size)
            assertEquals("iteration $iteration", setOf("T1", "T2"), committed.map { it.first }.toSet())
            val decisions = committed.map {
                val body = JSONObject(String(checkNotNull(it.second.committed).receiptBody))
                body.getString("decision") to body.getString("decision_reason")
            }
            assertEquals("iteration $iteration", setOf("allow" to "authorized", "deny" to "constraint_denied"),
                decisions.toSet())
            org.junit.Assert.assertTrue("iteration $iteration", results.all {
                it.second.stage == VerifyStage.COMMITTED || it.second.stage == VerifyStage.REPLAY &&
                    it.second.disposition in setOf(ClaimDisposition.TERMINAL_REPLAY, ClaimDisposition.IN_PROGRESS)
            })
            val later = scenario.arr("after").first()
            store.setTime(later.getLong("time"))
            val req = request("T3", corpusName = "lifecycle-scenarios.json", atTime = later.getLong("time"))
            val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject("T3"), req)
            val outcome = verifyProofBundle(req, rateStore, trust = trust, statusEvidence = status, statusJournal = journal)
            assertEquals("iteration $iteration", VerifyStage.COMMITTED, outcome.stage)
            val body = JSONObject(String(checkNotNull(outcome.committed).receiptBody))
            assertEquals("iteration $iteration", "allow", body.getString("decision"))
            assertEquals("iteration $iteration", "authorized", body.getString("decision_reason"))
        }
    }

    @Test fun concurrentConflictingProofsSealOneChallenge() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first {
            it.getString("name") == "conflicting_proofs_for_one_challenge"
        }
        val participants = scenario.arr("participants")
        assertEquals(listOf("R1", "R1x"), participants.map { it.getString("request") })
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val rateStore = store.withRateAtFinalization()
            val calls = participants.flatMap { participant ->
                val name = participant.getString("request")
                val req = request(name, corpusName = "lifecycle-scenarios.json")
                val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject(name), req)
                List(participant.getInt("count")) {
                    async(Dispatchers.Default) {
                        name to verifyProofBundle(req, rateStore,
                            trust = trust, statusEvidence = status, statusJournal = journal)
                    }
                }
            }
            val results = calls.map { it.await() }
            assertEquals("iteration $iteration", 8, results.size)
            val winners = results.filter { it.second.stage == VerifyStage.COMMITTED }
            assertEquals("iteration $iteration", 1, winners.size)
            val winner = winners.single().first
            val body = JSONObject(String(checkNotNull(winners.single().second.committed).receiptBody))
            assertEquals("iteration $iteration", "allow", body.getString("decision"))
            for ((name, outcome) in results) {
                if (name == winner) {
                    org.junit.Assert.assertTrue("iteration $iteration", outcome.stage == VerifyStage.COMMITTED ||
                        outcome.stage == VerifyStage.REPLAY && outcome.disposition in
                        setOf(ClaimDisposition.TERMINAL_REPLAY, ClaimDisposition.IN_PROGRESS))
                } else {
                    assertEquals("iteration $iteration", VerifyStage.PREFLIGHT, outcome.stage)
                    assertEquals("iteration $iteration", ErrorClass.CLAIM_REPLAY, outcome.errorClass)
                }
            }
            val nextName = scenario.arr("after")[0].getString("request")
            val nextReq = request(nextName, corpusName = "lifecycle-scenarios.json")
            val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject(nextName), nextReq)
            val next = verifyProofBundle(nextReq, rateStore,
                trust = trust, statusEvidence = status, statusJournal = journal)
            assertEquals("iteration $iteration", VerifyStage.COMMITTED, next.stage)
            val nextBody = JSONObject(String(checkNotNull(next.committed).receiptBody))
            assertEquals("iteration $iteration", "allow", nextBody.getString("decision"))
        }
    }

    @Test fun concurrentResumeAndReleaseOfOneAllow() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first {
            it.getString("name") == "concurrent_resumes_and_releases_of_one_allow"
        }
        val participants = scenario.arr("participants")
        assertEquals(listOf("resume", "release"), participants.map { it.getString("op") })
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val logId = inputs.getString("log_id")
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject("A"), req)
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"), logId, key)
            val verified = verifyProofBundle(req, store,
                trust = trust, statusEvidence = status, statusJournal = journal)
            val committed = checkNotNull(verified.committed) { "iteration $iteration" }
            val wire = store.publish(committed.claimId, committed.receiptBody)
            val calls = participants.flatMap { participant ->
                List(participant.getInt("count")) {
                    async(Dispatchers.Default) {
                        if (participant.getString("op") == "resume") {
                            val resumed = resumeCommittedClaim(store, committed.claimId)
                            releaseDecision(resumed, wire, key.publicKey, logId, store, store) to resumed.receiptBody
                        } else {
                            releaseDecision(committed, wire, key.publicKey, logId, store, store) to null
                        }
                    }
                }
            }
            val results = calls.map { it.await() }
            assertEquals("iteration $iteration", 10, results.size)
            assertEquals("iteration $iteration", participants[0].getInt("count"), results.count { it.second != null })
            for ((result, resumedBody) in results) {
                if (resumedBody != null) org.junit.Assert.assertArrayEquals(committed.receiptBody, resumedBody)
                assertEquals("iteration $iteration", ReleaseStatus.RELEASED, result.status)
                assertEquals("iteration $iteration", "allow", result.decision?.decision)
                assertEquals("iteration $iteration", scenario.getLong("start_time"), result.decision?.releaseTime)
                org.junit.Assert.assertArrayEquals(wire, result.decision?.receiptWire)
            }
            val resumed = resumeCommittedClaim(store, committed.claimId)
            org.junit.Assert.assertArrayEquals(committed.receiptBody, resumed.receiptBody)
            val after = releaseDecision(committed, wire, key.publicKey, logId, store, store)
            assertEquals("iteration $iteration", ReleaseStatus.RELEASED, after.status)
            org.junit.Assert.assertArrayEquals(wire, after.decision?.receiptWire)
        }
    }

    @Test fun concurrentReleaseWhileAcknowledgementLands() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first {
            it.getString("name") == "release_while_acknowledgement_lands"
        }
        val participants = scenario.arr("participants")
        assertEquals(listOf("release", "acknowledge"), participants.map { it.getString("op") })
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val logId = inputs.getString("log_id")
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject("A"), req)
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"), logId, key)
            store.setAcknowledgementWithheld(true)
            val verified = verifyProofBundle(req, store,
                trust = trust, statusEvidence = status, statusJournal = journal)
            val committed = checkNotNull(verified.committed) { "iteration $iteration" }
            val wire = store.publish(committed.claimId, committed.receiptBody)
            val receipt = decodeVerificationReceipt(wire)
            val digest = verificationReceiptDigest(receipt)
            val calls = participants.flatMap { participant ->
                List(participant.getInt("count")) {
                    async(Dispatchers.Default) {
                        if (participant.getString("op") == "acknowledge") {
                            val ack = store.acknowledge(logId, receipt.sequence, receipt.previousReceiptHash, digest)
                            "acknowledged/${ack.timestamp}"
                        } else {
                            val result = releaseDecision(committed, wire, key.publicKey, logId, store, store)
                            result.decision?.let {
                                "released/${it.decision}/${it.releaseTime}/${receipt.sequence}"
                            } ?: "${result.status.spelling}/${result.reason}"
                        }
                    }
                }
            }
            val results = calls.map { it.await() }
            assertEquals("iteration $iteration", 7, results.size)
            assertEquals("iteration $iteration", listOf("acknowledged/1800000000"),
                results.filter { it.startsWith("acknowledged/") })
            org.junit.Assert.assertTrue("iteration $iteration", results.filterNot { it.startsWith("acknowledged/") }
                .all { it in setOf("pending/acknowledgement_unavailable", "released/allow/1800000000/1") })
            val after = releaseDecision(committed, wire, key.publicKey, logId, store, store)
            assertEquals("iteration $iteration", ReleaseStatus.RELEASED, after.status)
            org.junit.Assert.assertArrayEquals(wire, after.decision?.receiptWire)
        }
    }

    @Test fun concurrentCancellationAgainstFinalization() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first { it.getString("name") == "cancel_races_finalization" }
        val participants = scenario.arr("participants")
        assertEquals(listOf("verify", "cancel"), participants.map { it.getString("op") })
        assertEquals(participants[0].getString("group"), participants[1].getString("target"))
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject("A"), req)
        val probe = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
            inputs.getString("log_id"), key)
        val began = System.nanoTime()
        verifyProofBundle(req, probe, trust = trust, statusEvidence = status, statusJournal = journal)
        val spanMillis = maxOf(1L, (System.nanoTime() - began) / 1_000_000)
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val observed = CompletableDeferred<VerifyOutcome>()
            val call = launch(Dispatchers.Default) {
                try {
                    observed.complete(verifyProofBundle(req, store,
                        trust = trust, statusEvidence = status, statusJournal = journal))
                } catch (e: Throwable) { observed.completeExceptionally(e) }
            }
            val canceller = launch(Dispatchers.Default) {
                delay(spanMillis * (iteration % 13) / 10)
                call.cancel()
            }
            val outcome = observed.await()
            canceller.join()
            call.join()
            val label = if (outcome.stage == VerifyStage.COMMITTED) {
                val body = JSONObject(String(checkNotNull(outcome.committed).receiptBody))
                "committed/${body.getString("decision")}/${body.getString("decision_reason")}"
            } else "${outcome.stage.spelling}/${outcome.errorClass?.spelling ?: ""}"
            org.junit.Assert.assertTrue("iteration $iteration: $label", label in setOf(
                "committed/allow/authorized", "preflight/evaluation_cancelled", "evaluating/evaluation_cancelled"))
            val retry = verifyProofBundle(req, store, trust = trust, statusEvidence = status, statusJournal = journal)
            when (label) {
                "committed/allow/authorized" -> {
                    assertEquals("iteration $iteration", VerifyStage.REPLAY, retry.stage)
                    assertEquals("iteration $iteration", ClaimDisposition.TERMINAL_REPLAY, retry.disposition)
                }
                "evaluating/evaluation_cancelled" -> {
                    assertEquals("iteration $iteration", VerifyStage.REPLAY, retry.stage)
                    assertEquals("iteration $iteration", ClaimDisposition.IN_PROGRESS, retry.disposition)
                }
                else -> {
                    assertEquals("iteration $iteration", VerifyStage.COMMITTED, retry.stage)
                    val body = JSONObject(String(checkNotNull(retry.committed).receiptBody))
                    assertEquals("iteration $iteration", "allow", body.getString("decision"))
                }
            }
        }
    }

    @Test fun concurrentResumeDuringLeaseExpiryRecovery() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first { it.getString("name") == "resume_races_lease_expiry_recovery" }
        val participants = scenario.arr("participants")
        assertEquals(listOf("resume", "recover", "set_time"), participants.map { it.getString("op") })
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val expected = checkNotNull(req.expected)
        val bundle = decodeProofBundle(req.bundle)
        val hash = bundleHash(bundle)
        val claim = ChallengeClaim(protocolClaimId(expected.verifierNamespace, expected.replayEpoch, expected.value),
            expected.verifierNamespace, expected.replayEpoch, "sha384:" + challengeClaimDigest(expected.value).hex(),
            hash, hash, bundle.delegations.map { it.issuerId }.distinct().sorted(), req.requiredScope,
            req.contextPolicy?.digest ?: "", expected.verifierId, bundle.agentId, false, emptyList(),
            expected.issuedAt, expected.expiresAt, req.maxChallengeAgeSeconds, req.futureSkewSeconds,
            bundle.streamId, bundle.streamSeq, emptyList())
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val expiryTime = participants[2].getLong("time")
        val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject("A"), req)
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val claimed = store.claim(claim)
            assertEquals("iteration $iteration", ClaimDisposition.CREATED, claimed.disposition)
            val resumers = List(participants[0].getInt("count")) {
                async(Dispatchers.Default) {
                    try {
                        val value = resumeCommittedClaim(store, claim.claimId)
                        val receipt = JSONObject(String(value.receiptBody))
                        "resume/committed/${receipt.getString("decision")}/${receipt.getString("decision_reason")}"
                    } catch (e: RatifyException.Protocol) { "resume/error/${e.errorClass.spelling}" }
                }
            }
            val recoverers = List(participants[1].getInt("count")) {
                async(Dispatchers.Default) {
                    try {
                        val value = recoverInterruptedClaim(store, claim.claimId)
                        val receipt = JSONObject(String(value.receiptBody))
                        "recover/committed/${receipt.getString("decision")}/${receipt.getString("decision_reason")}"
                    } catch (e: RatifyException.Protocol) { "recover/error/${e.errorClass.spelling}" }
                }
            }
            val clock = async(Dispatchers.Default) { store.setTime(expiryTime); "clock/set" }
            val results = resumers.map { it.await() } + recoverers.map { it.await() } + clock.await()
            assertEquals("iteration $iteration", 10, results.size)
            assertEquals("iteration $iteration", 1, results.count { it == "clock/set" })
            org.junit.Assert.assertTrue("iteration $iteration: $results", results.filter { it.startsWith("resume/") }
                .all { it in setOf("resume/error/claim_lease_live", "resume/error/claim_lease_lost",
                    "resume/committed/indeterminate/evaluation_interrupted") })
            org.junit.Assert.assertTrue("iteration $iteration: $results", results.filter { it.startsWith("recover/") }
                .all { it in setOf("recover/error/claim_lease_live",
                    "recover/committed/indeterminate/evaluation_interrupted") })
            val recovered = recoverInterruptedClaim(store, claim.claimId)
            val resumed = resumeCommittedClaim(store, claim.claimId)
            org.junit.Assert.assertArrayEquals(recovered.receiptBody, resumed.receiptBody)
            val wire = store.publish(claim.claimId, recovered.receiptBody)
            assertEquals("iteration $iteration", 1L, decodeVerificationReceipt(wire).sequence)
            val replay = verifyProofBundle(req, store, trust = trust, statusEvidence = status, statusJournal = journal)
            assertEquals("iteration $iteration", ClaimDisposition.TERMINAL_REPLAY, replay.disposition)
        }
    }

    @Test fun concurrentResumeAndReleaseDuringOwnerAllowFinalize() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first { it.getString("name") == "resume_races_owner_allow_finalize" }
        val participants = scenario.arr("participants")
        assertEquals(listOf("finalize", "resume", "resume"), participants.map { it.getString("op") })
        assertEquals("release", participants[2].getString("mode"))
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val expected = checkNotNull(req.expected)
        val bundle = decodeProofBundle(req.bundle)
        val hash = bundleHash(bundle)
        val claim = ChallengeClaim(protocolClaimId(expected.verifierNamespace, expected.replayEpoch, expected.value),
            expected.verifierNamespace, expected.replayEpoch, "sha384:" + challengeClaimDigest(expected.value).hex(),
            hash, hash, bundle.delegations.map { it.issuerId }.distinct().sorted(), req.requiredScope,
            req.contextPolicy?.digest ?: "", expected.verifierId, bundle.agentId, false, emptyList(),
            expected.issuedAt, expected.expiresAt, req.maxChallengeAgeSeconds, req.futureSkewSeconds,
            bundle.streamId, bundle.streamSeq, emptyList())
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val terminal = participants[0].b64("terminal_b64")
        val body = participants[0].b64("body_b64")
        val allowHorizon = participants[0].getLong("allow_valid_until")
        val logId = inputs.getString("log_id")
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"), logId, key)
            val claimed = store.claim(claim)
            assertEquals("iteration $iteration", ClaimDisposition.CREATED, claimed.disposition)
            val owner = async(Dispatchers.Default) {
                try {
                    "owner/" + if (store.finalize(claim.claimId, claimed.ownerToken, terminal, body, allowHorizon))
                        "committed" else "identical"
                } catch (e: StoreError.Classified) { "owner/error/${e.errorClass.spelling}" }
            }
            val resumers = List(participants[1].getInt("count")) {
                async(Dispatchers.Default) {
                    try {
                        val value = resumeCommittedClaim(store, claim.claimId)
                        val receipt = JSONObject(String(value.receiptBody))
                        "resume/committed/${receipt.getString("decision")}/${receipt.getString("decision_reason")}"
                    } catch (e: RatifyException.Protocol) { "resume/error/${e.errorClass.spelling}" }
                }
            }
            val releasers = List(participants[2].getInt("count")) {
                async(Dispatchers.Default) {
                    try {
                        val value = resumeCommittedClaim(store, claim.claimId)
                        val release = releaseDecision(value, null, key.publicKey, logId, store, store)
                        "release/${release.status.spelling}/${release.reason}"
                    } catch (e: RatifyException.Protocol) { "release/error/${e.errorClass.spelling}" }
                }
            }
            val results = listOf(owner.await()) + resumers.map { it.await() } + releasers.map { it.await() }
            assertEquals("iteration $iteration", 9, results.size)
            assertEquals("iteration $iteration", 1, results.count { it == "owner/committed" })
            org.junit.Assert.assertTrue("iteration $iteration: $results", results.filter { it.startsWith("resume/") }
                .all { it in setOf("resume/error/claim_lease_live", "resume/committed/allow/authorized") })
            org.junit.Assert.assertTrue("iteration $iteration: $results", results.filter { it.startsWith("release/") }
                .all { it in setOf("release/error/claim_lease_live", "release/pending/receipt_not_appended") })
            val resumed = resumeCommittedClaim(store, claim.claimId)
            org.junit.Assert.assertArrayEquals(body, resumed.receiptBody)
            assertEquals("iteration $iteration", allowHorizon, resumed.allowHorizon)
            val wire = store.publish(claim.claimId, body)
            assertEquals("iteration $iteration", 1L, decodeVerificationReceipt(wire).sequence)
            val release = releaseDecision(resumed, wire, key.publicKey, logId, store, store)
            assertEquals("iteration $iteration", ReleaseStatus.RELEASED, release.status)
            assertEquals("iteration $iteration", "allow", release.decision?.decision)
        }
    }

    @Test fun concurrentOwnerFinalizeAgainstLeaseExpiryRecovery() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first {
            it.getString("name") == "owner_finalize_races_lease_expiry_and_recovery"
        }
        val participants = scenario.arr("participants")
        assertEquals(listOf("finalize", "recover_direct", "set_time"), participants.map { it.getString("op") })
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val expected = checkNotNull(req.expected)
        val bundle = decodeProofBundle(req.bundle)
        val hash = bundleHash(bundle)
        val claim = ChallengeClaim(protocolClaimId(expected.verifierNamespace, expected.replayEpoch, expected.value),
            expected.verifierNamespace, expected.replayEpoch, "sha384:" + challengeClaimDigest(expected.value).hex(),
            hash, hash, bundle.delegations.map { it.issuerId }.distinct().sorted(), req.requiredScope,
            req.contextPolicy?.digest ?: "", expected.verifierId, bundle.agentId, false, emptyList(),
            expected.issuedAt, expected.expiresAt, req.maxChallengeAgeSeconds, req.futureSkewSeconds,
            bundle.streamId, bundle.streamSeq, emptyList())
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val ownerTerminal = participants[0].b64("terminal_b64")
        val ownerBody = participants[0].b64("body_b64")
        val recoveryTerminal = participants[1].b64("terminal_b64")
        val recoveryBody = participants[1].b64("body_b64")
        val expiryTime = participants[2].getLong("time")
        val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject("A"), req)
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val claimed = store.claim(claim)
            assertEquals("iteration $iteration", ClaimDisposition.CREATED, claimed.disposition)
            val owner = async(Dispatchers.Default) {
                try {
                    "owner/" + if (store.finalize(claim.claimId, claimed.ownerToken, ownerTerminal, ownerBody, 0))
                        "committed" else "identical"
                } catch (e: StoreError.Classified) { "owner/error/${e.errorClass.spelling}" }
            }
            val recoverers = List(participants[1].getInt("count")) {
                async(Dispatchers.Default) {
                    try {
                        "recover/" + if (store.recoverInterrupted(claim.claimId, recoveryTerminal, recoveryBody))
                            "committed" else "identical"
                    } catch (e: StoreError.Classified) { "recover/error/${e.errorClass.spelling}" }
                }
            }
            val clock = async(Dispatchers.Default) { store.setTime(expiryTime); "clock/set" }
            val results = listOf(owner.await()) + recoverers.map { it.await() } + clock.await()
            assertEquals("iteration $iteration", 5, results.size)
            assertEquals("iteration $iteration", 1, results.count { it == "clock/set" })
            org.junit.Assert.assertTrue("iteration $iteration: $results",
                results.count { it in setOf("owner/committed", "recover/committed") } <= 1)
            org.junit.Assert.assertTrue("iteration $iteration: $results", results.filter { it.startsWith("owner/") }
                .all { it in setOf("owner/committed", "owner/error/claim_lease_lost",
                    "owner/error/claim_already_terminal") })
            org.junit.Assert.assertTrue("iteration $iteration: $results", results.filter { it.startsWith("recover/") }
                .all { it in setOf("recover/committed", "recover/identical", "recover/error/claim_lease_live",
                    "recover/error/claim_already_terminal") })
            if (results.contains("owner/committed")) {
                try {
                    recoverInterruptedClaim(store, claim.claimId)
                    fail("owner terminal result was replaced at iteration $iteration")
                } catch (e: RatifyException.Protocol) {
                    assertEquals("iteration $iteration", ErrorClass.CLAIM_ALREADY_TERMINAL, e.errorClass)
                }
            } else {
                val recovered = recoverInterruptedClaim(store, claim.claimId)
                org.junit.Assert.assertArrayEquals(recoveryBody, recovered.receiptBody)
            }
            val replay = verifyProofBundle(req, store, trust = trust, statusEvidence = status, statusJournal = journal)
            assertEquals("iteration $iteration", ClaimDisposition.TERMINAL_REPLAY, replay.disposition)
        }
    }

    @Test fun concurrentLateOwnerCannotReplaceRecovery() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first { it.getString("name") == "late_worker_finalize_after_recovery" }
        val participants = scenario.arr("participants")
        assertEquals(listOf("finalize", "recover"), participants.map { it.getString("op") })
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val expected = checkNotNull(req.expected)
        val bundle = decodeProofBundle(req.bundle)
        val hash = bundleHash(bundle)
        val claim = ChallengeClaim(protocolClaimId(expected.verifierNamespace, expected.replayEpoch, expected.value),
            expected.verifierNamespace, expected.replayEpoch, "sha384:" + challengeClaimDigest(expected.value).hex(),
            hash, hash, bundle.delegations.map { it.issuerId }.distinct().sorted(), req.requiredScope,
            req.contextPolicy?.digest ?: "", expected.verifierId, bundle.agentId, false, emptyList(),
            expected.issuedAt, expected.expiresAt, req.maxChallengeAgeSeconds, req.futureSkewSeconds,
            bundle.streamId, bundle.streamSeq, emptyList())
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val terminal = participants[0].b64("terminal_b64")
        val body = participants[0].b64("body_b64")
        val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject("A"), req)
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val claimed = store.claim(claim)
            assertEquals("iteration $iteration", ClaimDisposition.CREATED, claimed.disposition)
            store.setTime(scenario.arr("setup")[1].getLong("time"))
            val owners = List(participants[0].getInt("count")) {
                async(Dispatchers.Default) {
                    try {
                        store.finalize(claim.claimId, claimed.ownerToken, terminal, body, 0)
                        "owner/unexpected" to null
                    } catch (e: StoreError.Classified) {
                        "owner/error/${e.errorClass.spelling}" to null
                    }
                }
            }
            val recoverers = List(participants[1].getInt("count")) {
                async(Dispatchers.Default) {
                    try {
                        val value = recoverInterruptedClaim(store, claim.claimId)
                        "recover/committed" to value.receiptBody
                    } catch (e: RatifyException.Protocol) { "recover/error/${e.errorClass.spelling}" to null }
                }
            }
            val results = (owners + recoverers).map { it.await() }
            assertEquals("iteration $iteration", 5, results.size)
            org.junit.Assert.assertTrue("iteration $iteration: $results", results.filter { it.first.startsWith("owner/") }
                .all { it.first in setOf("owner/error/claim_lease_lost", "owner/error/claim_already_terminal") })
            val recovered = results.filter { it.first.startsWith("recover/") }
            assertEquals("iteration $iteration", 3, recovered.size)
            org.junit.Assert.assertTrue("iteration $iteration", recovered.all { it.first == "recover/committed" })
            recovered.forEach { org.junit.Assert.assertArrayEquals(recovered[0].second, it.second) }
            val resumed = resumeCommittedClaim(store, claim.claimId)
            org.junit.Assert.assertArrayEquals(recovered[0].second, resumed.receiptBody)
            val replay = verifyProofBundle(req, store, trust = trust, statusEvidence = status, statusJournal = journal)
            assertEquals("iteration $iteration", ClaimDisposition.TERMINAL_REPLAY, replay.disposition)
            val wire = store.publish(claim.claimId, resumed.receiptBody)
            assertEquals("iteration $iteration", 1L, decodeVerificationReceipt(wire).sequence)
            val release = releaseDecision(resumed, wire, key.publicKey, inputs.getString("log_id"), store, store)
            assertEquals("iteration $iteration", ReleaseStatus.RELEASED, release.status)
            assertEquals("iteration $iteration", "indeterminate", release.decision?.decision)
        }
    }

    @Test fun concurrentResumeSeesOwnerFinalizeOrLiveLease() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first { it.getString("name") == "resume_races_owner_finalize" }
        val participants = scenario.arr("participants")
        assertEquals(listOf("finalize", "resume"), participants.map { it.getString("op") })
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val expected = checkNotNull(req.expected)
        val bundle = decodeProofBundle(req.bundle)
        val hash = bundleHash(bundle)
        val claim = ChallengeClaim(protocolClaimId(expected.verifierNamespace, expected.replayEpoch, expected.value),
            expected.verifierNamespace, expected.replayEpoch, "sha384:" + challengeClaimDigest(expected.value).hex(),
            hash, hash, bundle.delegations.map { it.issuerId }.distinct().sorted(), req.requiredScope,
            req.contextPolicy?.digest ?: "", expected.verifierId, bundle.agentId, false, emptyList(),
            expected.issuedAt, expected.expiresAt, req.maxChallengeAgeSeconds, req.futureSkewSeconds,
            bundle.streamId, bundle.streamSeq, emptyList())
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val terminal = participants[0].b64("terminal_b64")
        val body = participants[0].b64("body_b64")
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val claimed = store.claim(claim)
            assertEquals("iteration $iteration", ClaimDisposition.CREATED, claimed.disposition)
            val owner = async(Dispatchers.Default) {
                try {
                    "owner/" + if (store.finalize(claim.claimId, claimed.ownerToken, terminal, body, 0))
                        "committed" else "identical"
                } catch (e: StoreError.Classified) { "owner/error/${e.errorClass.spelling}" }
            }
            val resumers = List(participants[1].getInt("count")) {
                async(Dispatchers.Default) {
                    try {
                        val value = resumeCommittedClaim(store, claim.claimId)
                        val receipt = JSONObject(String(value.receiptBody))
                        "resume/committed/${receipt.getString("decision")}/${receipt.getString("decision_reason")}"
                    } catch (e: RatifyException.Protocol) {
                        "resume/error/${e.errorClass.spelling}"
                    }
                }
            }
            val results = listOf(owner.await()) + resumers.map { it.await() }
            assertEquals("iteration $iteration", 7, results.size)
            assertEquals("iteration $iteration", 1, results.count { it == "owner/committed" })
            org.junit.Assert.assertTrue("iteration $iteration: $results", results.filter { it.startsWith("resume/") }
                .all { it in setOf("resume/error/claim_lease_live",
                    "resume/committed/indeterminate/status_unavailable") })
            val resumed = resumeCommittedClaim(store, claim.claimId)
            org.junit.Assert.assertArrayEquals(body, resumed.receiptBody)
            val wire = store.publish(claim.claimId, body)
            assertEquals("iteration $iteration", 1L, decodeVerificationReceipt(wire).sequence)
            val release = releaseDecision(resumed, wire, key.publicKey, inputs.getString("log_id"), store, store)
            assertEquals("iteration $iteration", ReleaseStatus.RELEASED, release.status)
            assertEquals("iteration $iteration", "indeterminate", release.decision?.decision)
        }
    }

    @Test fun concurrentIdenticalFinalizationsAndProofRetries() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first { it.getString("name") == "concurrent_identical_retries" }
        val participants = scenario.arr("participants")
        assertEquals(listOf("finalize", "verify"), participants.map { it.getString("op") })
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val expected = checkNotNull(req.expected)
        val bundle = decodeProofBundle(req.bundle)
        val hash = bundleHash(bundle)
        val claim = ChallengeClaim(protocolClaimId(expected.verifierNamespace, expected.replayEpoch, expected.value),
            expected.verifierNamespace, expected.replayEpoch, "sha384:" + challengeClaimDigest(expected.value).hex(),
            hash, hash, bundle.delegations.map { it.issuerId }.distinct().sorted(), req.requiredScope,
            req.contextPolicy?.digest ?: "", expected.verifierId, bundle.agentId, false, emptyList(),
            expected.issuedAt, expected.expiresAt, req.maxChallengeAgeSeconds, req.futureSkewSeconds,
            bundle.streamId, bundle.streamSeq, emptyList())
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val terminal = participants[0].b64("terminal_b64")
        val body = participants[0].b64("body_b64")
        val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject("A"), req)
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val claimed = store.claim(claim)
            assertEquals("iteration $iteration", ClaimDisposition.CREATED, claimed.disposition)
            val owners = List(participants[0].getInt("count")) {
                async(Dispatchers.Default) {
                    "owner" to if (store.finalize(claim.claimId, claimed.ownerToken, terminal, body, 0))
                        "committed" else "identical"
                }
            }
            val retries = List(participants[1].getInt("count")) {
                async(Dispatchers.Default) {
                    val value = verifyProofBundle(req, store,
                        trust = trust, statusEvidence = status, statusJournal = journal)
                    "retry" to "${value.stage.spelling}/${value.disposition?.spelling ?: ""}"
                }
            }
            val results = (owners + retries).map { it.await() }
            assertEquals("iteration $iteration", 10, results.size)
            assertEquals("iteration $iteration", 1, results.count { it == ("owner" to "committed") })
            org.junit.Assert.assertTrue("iteration $iteration", results.filter { it.first == "owner" }
                .all { it.second in setOf("committed", "identical") })
            org.junit.Assert.assertTrue("iteration $iteration: $results", results.filter { it.first == "retry" }
                .all { it.second in setOf("replay/terminal_replay", "replay/in_progress") })
            val after = verifyProofBundle(req, store, trust = trust, statusEvidence = status, statusJournal = journal)
            assertEquals("iteration $iteration", VerifyStage.REPLAY, after.stage)
            assertEquals("iteration $iteration", ClaimDisposition.TERMINAL_REPLAY, after.disposition)
            val wire = store.publish(claim.claimId, body)
            assertEquals("iteration $iteration", 1L, decodeVerificationReceipt(wire).sequence)
        }
    }

    @Test fun concurrentRecoveryCannotReplaceCommittedAllow() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first {
            it.getString("name") == "recovery_races_after_owner_committed"
        }
        val participants = scenario.arr("participants")
        assertEquals(listOf("recover_direct", "recover"), participants.map { it.getString("op") })
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val (trust, status, journal) = vectorProviders(inputs.getJSONObject("requests").getJSONObject("A"), req)
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            val verified = verifyProofBundle(req, store, trust = trust, statusEvidence = status, statusJournal = journal)
            val committed = checkNotNull(verified.committed) { "iteration $iteration" }
            store.setTime(scenario.arr("setup")[1].getLong("time"))
            val calls = participants.flatMap { participant ->
                List(participant.getInt("count")) {
                    async(Dispatchers.Default) {
                        try {
                            if (participant.getString("op") == "recover_direct")
                                store.recoverInterrupted(committed.claimId,
                                    participant.b64("terminal_b64"), participant.b64("body_b64"))
                            else recoverInterruptedClaim(store, committed.claimId)
                            "unexpected/success"
                        } catch (e: StoreError.Classified) {
                            "error/${e.errorClass.spelling}"
                        } catch (e: RatifyException.Protocol) {
                            "error/${e.errorClass.spelling}"
                        }
                    }
                }
            }
            val results = calls.map { it.await() }
            assertEquals("iteration $iteration", 6, results.size)
            org.junit.Assert.assertTrue("iteration $iteration: $results",
                results.all { it == "error/claim_already_terminal" })
            val replay = verifyProofBundle(req, store, trust = trust, statusEvidence = status, statusJournal = journal)
            assertEquals("iteration $iteration", VerifyStage.REPLAY, replay.stage)
            assertEquals("iteration $iteration", ClaimDisposition.TERMINAL_REPLAY, replay.disposition)
            val wire = store.publish(committed.claimId, committed.receiptBody)
            assertEquals("iteration $iteration", 1L, decodeVerificationReceipt(wire).sequence)
            org.junit.Assert.assertArrayEquals(wire, store.publish(committed.claimId, committed.receiptBody))
        }
    }

    @Test fun concurrentIdenticalRecoveriesCommitOnce() = runBlocking {
        val corpus = Corpus.load("concurrency-scenarios.json")
        val scenario = corpus.arr("scenarios").first { it.getString("name") == "concurrent_identical_recoveries" }
        val participant = scenario.arr("participants").first()
        assertEquals("recover_direct", participant.getString("op"))
        val inputs = Corpus.load("lifecycle-scenarios.json")
        val req = request("A", corpusName = "lifecycle-scenarios.json")
        val expected = checkNotNull(req.expected)
        val bundle = decodeProofBundle(req.bundle)
        val hash = bundleHash(bundle)
        val claim = ChallengeClaim(protocolClaimId(expected.verifierNamespace, expected.replayEpoch, expected.value),
            expected.verifierNamespace, expected.replayEpoch, "sha384:" + challengeClaimDigest(expected.value).hex(),
            hash, hash, bundle.delegations.map { it.issuerId }.distinct().sorted(), req.requiredScope,
            req.contextPolicy?.digest ?: "", expected.verifierId, bundle.agentId, false, emptyList(),
            expected.issuedAt, expected.expiresAt, req.maxChallengeAgeSeconds, req.futureSkewSeconds,
            bundle.streamId, bundle.streamSeq, emptyList())
        val verifier = Corpus.load("keys.json").getJSONArray("keys")
            .let { keys -> (0 until keys.length()).map(keys::getJSONObject) }
            .first { it.getString("name") == inputs.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val terminal = participant.b64("terminal_b64")
        val body = participant.b64("body_b64")
        repeat(corpus.getInt("default_iterations")) { iteration ->
            val store = ReferenceStore(scenario.getLong("start_time"), inputs.getLong("lease_seconds"),
                inputs.getString("log_id"), key)
            assertEquals("iteration $iteration", ClaimDisposition.CREATED, store.claim(claim).disposition)
            store.setTime(scenario.arr("setup")[1].getLong("time"))
            val calls = List(participant.getInt("count")) {
                async(Dispatchers.Default) { store.recoverInterrupted(claim.claimId, terminal, body) }
            }
            val results = calls.map { it.await() }
            assertEquals("iteration $iteration", 6, results.size)
            assertEquals("iteration $iteration", 1, results.count { it })
            val recovered = recoverInterruptedClaim(store, claim.claimId)
            org.junit.Assert.assertArrayEquals(body, recovered.receiptBody)
            val wire = store.publish(claim.claimId, body)
            assertEquals("iteration $iteration", 1L, decodeVerificationReceipt(wire).sequence)
            org.junit.Assert.assertArrayEquals(wire, store.publish(claim.claimId, body))
        }
    }

    @Test fun lifecycleBasicReleaseScenarios() = runBlocking {
        val corpus = Corpus.load("lifecycle-scenarios.json")
        val names = setOf("allow_published_acknowledged_released", "release_without_receipt_is_pending",
            "forged_committed_outcome_is_rejected",
            "release_without_acknowledgement_is_pending_then_late_ack_releases",
            "late_ack_at_challenge_expiry_is_withheld", "release_one_second_before_challenge_expiry",
            "release_at_challenge_expiry_is_withheld", "release_at_allow_horizon_is_withheld",
            "release_before_allow_horizon", "signer_failure_then_retry", "head_of_line_blocking",
            "acknowledgement_for_another_entry_is_rejected", "repeated_release_reverifies_acknowledgement",
            "receipt_of_another_claim_is_rejected", "corrupt_receipt_signature_is_rejected",
            "resume_replaces_lost_allow_handoff", "resume_abandoned_claim", "crash_after_claim_lease_recovery",
            "resume_refuses_claims_without_a_committed_record", "clock_regression_at_resume_and_recovery",
            "clock_beyond_timestamp_domain_at_resume_and_recovery",
            "lease_expires_during_status_then_recovery", "clock_regression_during_evaluation",
            "clock_regression_at_release_is_withheld", "withheld_after_recorded_release_records_nothing",
            "receipt_abandoned", "clock_regression_at_claim", "different_proof_for_claimed_challenge_is_replay",
            "stream_sequence_rules", "outbox_retained_past_challenge_expiry",
            "finalize_rejects_body_with_other_verifier_id", "finalize_rejects_body_with_other_agent_id",
            "finalize_rejects_body_with_other_bundle_hash", "finalize_rejects_body_with_other_issuer_ids",
            "finalize_rejects_body_with_other_required_scope", "finalize_rejects_body_with_other_context_policy_digest",
            "finalize_rejects_body_with_other_constraint_evaluators", "finalize_rejects_body_with_other_terminal_decision",
            "finalize_rejects_body_with_other_terminal_identity_status", "finalize_rejects_body_with_other_terminal_members",
            "finalize_rejects_body_with_other_terminal_spelling", "finalize_rejects_body_with_other_terminal_without_identity_status",
            "finalize_rejects_body_with_null_context_policy_digest_unverified", "finalize_rejects_body_with_null_context_policy_digest_unbound",
            "finalize_rejects_allow_without_allow_horizon", "finalize_rejects_negative_allow_horizon_on_non_allow",
            "finalize_rejects_allow_horizon_beyond_timestamp_domain", "finalize_rejects_allow_horizon_on_non_allow",
            "finalize_rejects_body_with_context_policy_digest_not_evaluated", "resume_finalized_claim_without_handoff",
            "recover_rejects_malformed_body", "recover_rejects_body_for_another_claim",
            "recover_rejects_context_policy_digest_not_evaluated", "recover_rejects_other_decision",
            "recover_rejects_terminal_result_other_than_body", "recover_direct_accepts_canonical_interrupted_body",
            "recover_rejects_terminal_result_with_other_members", "recover_rejects_terminal_result_not_canonical",
            "recover_rejects_terminal_result_without_identity_status", "recover_rejects_terminal_result_other_identity_status",
            "resume_rejects_record_for_another_claim", "resume_rejects_record_of_another_well_formed_claim",
            "resume_rejects_record_claim_id_not_derived_from_replay_key", "resume_rejects_record_uppercase_challenge_digest",
            "resume_rejects_record_non_sha384_challenge_digest", "resume_rejects_record_body_for_another_agent",
            "resume_rejects_record_terminal_result_other_than_body", "resume_rejects_record_terminal_result_other_identity_status",
            "resume_rejects_record_terminal_result_with_other_members", "resume_rejects_record_allow_without_allow_horizon",
            "resume_rejects_record_allow_horizon_beyond_timestamp_domain", "resume_rejects_record_allow_horizon_on_non_allow",
            "resume_rejects_record_body_for_another_verifier", "resume_rejects_record_body_for_another_bundle",
            "resume_rejects_record_body_for_another_scope", "resume_rejects_record_body_with_another_context_policy_digest",
            "resume_rejects_record_body_with_unsealed_constraint_evaluators", "resume_rejects_record_claim_without_context_policy",
            "resume_rejects_record_negative_allow_horizon", "resume_rejects_record_negative_allow_horizon_on_non_allow",
            "resume_rejects_record_non_canonical_claim_record",
            "resume_accepts_interrupted_record", "resume_substituted_record_rejected_at_release",
            "resume_accepts_allow_horizon_at_timestamp_domain_end", "resume_forged_record_longer_allow_horizon",
            "resume_forged_record_later_challenge_expiry", "resume_forged_record_allow_for_unheld_claim",
            "resume_forged_record_allow_over_evaluating_claim", "resume_forged_record_allow_over_interrupted_claim",
            "resume_accepts_honest_record", "restore_exact_state", "restore_lost_state_with_epoch_bump",
            "release_of_claim_the_store_does_not_hold", "planted_release_record_does_not_replace_acknowledgement",
            "recorded_withheld_answers_before_receipt_checks", "withheld_when_recording_fails",
            "withheld_record_conflict_is_rejected", "checkpoint_fork_freezes_log",
            "checkpoint_refusal_without_fork_does_not_freeze", "concurrent_stream_advances",
            "cancel_before_claim_consumes_nothing", "cancel_after_claim_keeps_claim_recoverable",
            "late_worker_fenced_after_recovery", "rate_admission_at_finalization",
            "rate_admission_is_all_or_none", "rate_retry_and_changed_batch_count_once",
            "rate_clock_rollback_keeps_admissions_blocking", "rate_counts_only_allow")
        val scenarios = corpus.arr("scenarios").filter { it.getString("name") in names }
        assertEquals(names.size, scenarios.size)
        val counts = mapOf("allow_published_acknowledged_released" to 6, "release_without_receipt_is_pending" to 2,
            "forged_committed_outcome_is_rejected" to 1,
            "release_without_acknowledgement_is_pending_then_late_ack_releases" to 7,
            "late_ack_at_challenge_expiry_is_withheld" to 6, "release_one_second_before_challenge_expiry" to 4,
            "release_at_challenge_expiry_is_withheld" to 4, "release_at_allow_horizon_is_withheld" to 4,
            "release_before_allow_horizon" to 3, "signer_failure_then_retry" to 5, "head_of_line_blocking" to 8,
            "acknowledgement_for_another_entry_is_rejected" to 4, "repeated_release_reverifies_acknowledgement" to 5,
            "receipt_of_another_claim_is_rejected" to 7, "corrupt_receipt_signature_is_rejected" to 5,
            "resume_replaces_lost_allow_handoff" to 5, "resume_abandoned_claim" to 6,
            "crash_after_claim_lease_recovery" to 9,
            "resume_refuses_claims_without_a_committed_record" to 7,
            "clock_regression_at_resume_and_recovery" to 7,
            "clock_beyond_timestamp_domain_at_resume_and_recovery" to 7,
            "lease_expires_during_status_then_recovery" to 5, "clock_regression_during_evaluation" to 3,
            "clock_regression_at_release_is_withheld" to 7, "withheld_after_recorded_release_records_nothing" to 8,
            "receipt_abandoned" to 8, "clock_regression_at_claim" to 5,
            "different_proof_for_claimed_challenge_is_replay" to 3, "stream_sequence_rules" to 7,
            "outbox_retained_past_challenge_expiry" to 6,
            "finalize_rejects_body_with_other_verifier_id" to 5, "finalize_rejects_body_with_other_agent_id" to 5,
            "finalize_rejects_body_with_other_bundle_hash" to 5, "finalize_rejects_body_with_other_issuer_ids" to 5,
            "finalize_rejects_body_with_other_required_scope" to 5, "finalize_rejects_body_with_other_context_policy_digest" to 5,
            "finalize_rejects_body_with_other_constraint_evaluators" to 5, "finalize_rejects_body_with_other_terminal_decision" to 5,
            "finalize_rejects_body_with_other_terminal_identity_status" to 5, "finalize_rejects_body_with_other_terminal_members" to 5,
            "finalize_rejects_body_with_other_terminal_spelling" to 5, "finalize_rejects_body_with_other_terminal_without_identity_status" to 5,
            "finalize_rejects_body_with_null_context_policy_digest_unverified" to 4, "finalize_rejects_body_with_null_context_policy_digest_unbound" to 4,
            "finalize_rejects_allow_without_allow_horizon" to 4, "finalize_rejects_negative_allow_horizon_on_non_allow" to 3,
            "finalize_rejects_allow_horizon_beyond_timestamp_domain" to 3, "finalize_rejects_allow_horizon_on_non_allow" to 4,
            "finalize_rejects_body_with_context_policy_digest_not_evaluated" to 4, "resume_finalized_claim_without_handoff" to 6,
            "recover_rejects_malformed_body" to 6, "recover_rejects_body_for_another_claim" to 6,
            "recover_rejects_context_policy_digest_not_evaluated" to 6, "recover_rejects_other_decision" to 6,
            "recover_rejects_terminal_result_other_than_body" to 6, "recover_direct_accepts_canonical_interrupted_body" to 7,
            "recover_rejects_terminal_result_with_other_members" to 6, "recover_rejects_terminal_result_not_canonical" to 6,
            "recover_rejects_terminal_result_without_identity_status" to 6, "recover_rejects_terminal_result_other_identity_status" to 6,
            "resume_rejects_record_for_another_claim" to 5, "resume_rejects_record_of_another_well_formed_claim" to 5,
            "resume_rejects_record_claim_id_not_derived_from_replay_key" to 5, "resume_rejects_record_uppercase_challenge_digest" to 5,
            "resume_rejects_record_non_sha384_challenge_digest" to 5, "resume_rejects_record_body_for_another_agent" to 5,
            "resume_rejects_record_terminal_result_other_than_body" to 5, "resume_rejects_record_terminal_result_other_identity_status" to 5,
            "resume_rejects_record_terminal_result_with_other_members" to 5, "resume_rejects_record_allow_without_allow_horizon" to 5,
            "resume_rejects_record_allow_horizon_beyond_timestamp_domain" to 5, "resume_rejects_record_allow_horizon_on_non_allow" to 5,
            "resume_rejects_record_body_for_another_verifier" to 5, "resume_rejects_record_body_for_another_bundle" to 5,
            "resume_rejects_record_body_for_another_scope" to 5, "resume_rejects_record_body_with_another_context_policy_digest" to 5,
            "resume_rejects_record_body_with_unsealed_constraint_evaluators" to 5, "resume_rejects_record_claim_without_context_policy" to 5,
            "resume_rejects_record_negative_allow_horizon" to 5, "resume_rejects_record_negative_allow_horizon_on_non_allow" to 5,
            "resume_rejects_record_non_canonical_claim_record" to 5,
            "resume_accepts_interrupted_record" to 1, "resume_substituted_record_rejected_at_release" to 6,
            "resume_accepts_allow_horizon_at_timestamp_domain_end" to 1, "resume_forged_record_longer_allow_horizon" to 6,
            "resume_forged_record_later_challenge_expiry" to 6, "resume_forged_record_allow_for_unheld_claim" to 3,
            "resume_forged_record_allow_over_evaluating_claim" to 4, "resume_forged_record_allow_over_interrupted_claim" to 8,
            "resume_accepts_honest_record" to 5, "restore_exact_state" to 5,
            "restore_lost_state_with_epoch_bump" to 6, "release_of_claim_the_store_does_not_hold" to 4,
            "planted_release_record_does_not_replace_acknowledgement" to 8,
            "recorded_withheld_answers_before_receipt_checks" to 7, "withheld_when_recording_fails" to 7,
            "withheld_record_conflict_is_rejected" to 7, "checkpoint_fork_freezes_log" to 11,
            "checkpoint_refusal_without_fork_does_not_freeze" to 11, "concurrent_stream_advances" to 4,
            "cancel_before_claim_consumes_nothing" to 5, "cancel_after_claim_keeps_claim_recoverable" to 7,
            "late_worker_fenced_after_recovery" to 4, "rate_admission_at_finalization" to 5,
            "rate_admission_is_all_or_none" to 5, "rate_retry_and_changed_batch_count_once" to 5,
            "rate_clock_rollback_keeps_admissions_blocking" to 9, "rate_counts_only_allow" to 7)
        val stepKeys = mapOf("verify" to setOf("op", "request", "expect"),
            "publish" to setOf("op", "request", "mode", "expect"),
            "release" to setOf("op", "request", "checkpoint", "expect"),
            "release_forged" to setOf("op", "expect"),
            "set_time" to setOf("op", "time", "expect"),
            "set_ack_withheld" to setOf("op", "withheld", "expect"),
            "resume" to setOf("op", "request", "expect"),
            "abandon" to setOf("op", "expect"), "claim_only" to setOf("op", "request", "expect"),
            "recover" to setOf("op", "request", "expect"),
            "finalize" to setOf("op", "request", "terminal_b64", "body_b64", "expect"),
            "recover_direct" to setOf("op", "request", "terminal_b64", "body_b64", "expect"),
            "restore" to setOf("op", "mode", "expect"),
            "plant_release" to setOf("op", "request", "time", "expect"),
            "acknowledge" to setOf("op", "request", "mode", "expect"),
            "verify_concurrent" to setOf("op", "requests", "expect"))
        val keys = Corpus.load("keys.json").getJSONArray("keys")
        val verifier = (0 until keys.length()).asSequence().map(keys::getJSONObject)
            .first { it.getString("name") == corpus.getString("verifier_key") }
        val key = SoftwarePrivateKey.fromSeeds(verifier.hex("ed25519_seed_hex"), verifier.hex("ml_dsa_65_seed_hex"))
        val logId = corpus.getString("log_id")
        for (scenario in scenarios) {
            val name = scenario.getString("name")
            assertEquals(name, counts[name], scenario.arr("steps").size)
            var store = ReferenceStore(scenario.getLong("start_time"), corpus.getLong("lease_seconds"), logId, key)
            val rateStore = if (scenario.optBoolean("rate_at_finalization")) store.withRateAtFinalization() else null
            var rateTime = scenario.getLong("start_time")
            var scenarioLogId = logId
            var replayEpochOverride: Long? = null
            val committed = mutableMapOf<String, CommittedOutcome>()
            val claimed = mutableMapOf<String, ChallengeClaim>()
            val owners = mutableMapOf<String, ByteArray>()
            val receipts = mutableMapOf<String, ByteArray>()
            val publishedWires = mutableMapOf<String, ByteArray>()
            for ((index, step) in scenario.arr("steps").withIndex()) {
                val op = step.getString("op")
                val requestName = step.optString("request")
                val want = step.getJSONObject("expect")
                val at = "$name step $index $op"
                if (op == "resume" && step.has("mode")) assertEquals(at, "record_bytes", step.getString("mode"))
                val expectedStepKeys = stepKeys[op].orEmpty() +
                    (if (op == "release" && step.has("receipt_of")) setOf("receipt_of") else emptySet()) +
                    (if (op == "release" && step.has("mode")) setOf("mode") else emptySet()) +
                    (if (op == "restore" && step.getString("mode") == "lost_state_epoch_bump")
                        setOf("log_id", "replay_epoch") else emptySet()) +
                    (if (op == "verify" && step.has("mode")) setOf("mode", "time") else emptySet()) +
                    (if (op == "finalize" && step.has("allow_valid_until")) setOf("allow_valid_until") else emptySet()) +
                    (if (op == "resume" && step.has("claim_record_b64"))
                        setOf("claim_record_b64", "terminal_b64", "body_b64") +
                            (if (step.has("allow_valid_until")) setOf("allow_valid_until") else emptySet()) +
                            (if (step.has("claim_id")) setOf("claim_id") else emptySet()) +
                            (if (step.has("mode")) setOf("mode") else emptySet())
                        else emptySet())
                assertEquals(at, expectedStepKeys, step.keys().asSequence().toSet())
                when (op) {
                    "set_time" -> {
                        store.setTime(step.getLong("time"))
                        rateTime = step.getLong("time")
                        assertEquals(at, 0, want.length())
                    }
                    "set_ack_withheld" -> {
                        store.setAcknowledgementWithheld(step.getBoolean("withheld"))
                        assertEquals(at, 0, want.length())
                    }
                    "restore" -> {
                        assertEquals(at, 0, want.length())
                        assertEquals(at, null, rateStore)
                        if (step.getString("mode") == "exact") store = store.cloneStore()
                        else {
                            assertEquals(at, "lost_state_epoch_bump", step.getString("mode"))
                            scenarioLogId = step.getString("log_id")
                            replayEpochOverride = step.getLong("replay_epoch")
                            store = ReferenceStore(store.now(), corpus.getLong("lease_seconds"), scenarioLogId, key)
                        }
                    }
                    "plant_release" -> {
                        assertEquals(at, 0, want.length())
                        store.plantReleaseTestOnly(checkNotNull(committed[requestName]) { at }.claimId,
                            step.getLong("time"))
                    }
                    "acknowledge" -> {
                        assertEquals(at, if (want.has("failed")) setOf("failed") else setOf("ack_timestamp"),
                            want.keys().asSequence().toSet())
                        val receipt = decodeVerificationReceipt(checkNotNull(receipts[requestName]) { at })
                        val entry = verificationReceiptDigest(receipt)
                        val mode = step.getString("mode")
                        org.junit.Assert.assertTrue(at, mode == "exact" || mode == "fork")
                        if (mode == "fork") {
                            assertEquals(at, true, want.getBoolean("failed"))
                            entry[0] = (entry[0].toInt() xor 1).toByte()
                        }
                        try {
                            val ack = store.acknowledge(receipt.logId, receipt.sequence, receipt.previousReceiptHash, entry)
                            org.junit.Assert.assertFalse(at, want.has("failed"))
                            assertEquals(at, want.getLong("ack_timestamp"), ack.timestamp)
                            assertEquals(at, receipt.sequence, ack.sequence)
                            org.junit.Assert.assertArrayEquals(at, entry, ack.entryHash)
                        } catch (e: StoreError) {
                            assertEquals(at, true, want.getBoolean("failed"))
                        }
                    }
                    "verify_concurrent" -> {
                        assertEquals(at, setOf("outcomes"), want.keys().asSequence().toSet())
                        val names = step.strings("requests")
                        assertEquals(at, 2, names.size)
                        assertEquals(at, 2, names.toSet().size)
                        val first = request(names[0], corpusName = "lifecycle-scenarios.json")
                        val second = request(names[1], corpusName = "lifecycle-scenarios.json")
                        val (firstTrust, firstStatus, firstJournal) = vectorProviders(
                            corpus.getJSONObject("requests").getJSONObject(names[0]), first)
                        val (secondTrust, secondStatus, secondJournal) = vectorProviders(
                            corpus.getJSONObject("requests").getJSONObject(names[1]), second)
                        val firstCall = async(Dispatchers.Default) { verifyProofBundle(first, store,
                            trust = firstTrust, statusEvidence = firstStatus, statusJournal = firstJournal) }
                        val secondCall = async(Dispatchers.Default) { verifyProofBundle(second, store,
                            trust = secondTrust, statusEvidence = secondStatus, statusJournal = secondJournal) }
                        val outcomes = listOf(firstCall.await(), secondCall.await())
                        val labels = names.zip(outcomes).map { (requestName, result) ->
                            if (result.stage == VerifyStage.COMMITTED)
                                committed[requestName] = checkNotNull(result.committed) { at }
                            else assertEquals(at, null, result.committed)
                            result.stage.spelling + (result.errorClass?.let { "/" + it.spelling } ?: "")
                        }
                        assertEquals(at, want.strings("outcomes"), labels.sorted())
                    }
                    "claim_only" -> {
                        assertEquals(at, setOf("disposition"), want.keys().asSequence().toSet())
                        val req = request(requestName, corpusName = "lifecycle-scenarios.json")
                        val expected = checkNotNull(req.expected) { at }
                        val bundle = decodeProofBundle(req.bundle)
                        org.junit.Assert.assertTrue(at, bundle.delegations.all { cert ->
                            cert.constraints.all { it.kind == "max_rate" }
                        })
                        val rateBatch = bundle.delegations.flatMap { cert -> cert.constraints.map {
                            RateReservation(cert.issuerId, cert.certId, it.windowS, it.count)
                        } }
                        assertEquals(at, rateStore == null, rateBatch.isEmpty())
                        val hash = bundleHash(bundle)
                        val claim = ChallengeClaim(protocolClaimId(expected.verifierNamespace, expected.replayEpoch, expected.value),
                            expected.verifierNamespace, expected.replayEpoch, "sha384:" + challengeClaimDigest(expected.value).hex(),
                            hash, hash, bundle.delegations.map { it.issuerId }.distinct().sorted(), req.requiredScope,
                            req.contextPolicy?.digest ?: "", expected.verifierId, bundle.agentId,
                            rateBatch.isNotEmpty(), rateBatch,
                            expected.issuedAt, expected.expiresAt, req.maxChallengeAgeSeconds, req.futureSkewSeconds,
                            bundle.streamId, bundle.streamSeq, emptyList())
                        claimed[requestName] = claim
                        val result = store.claim(claim)
                        assertEquals(at, want.getString("disposition"), result.disposition.spelling)
                        owners[requestName] = result.ownerToken
                    }
                    "finalize", "recover_direct" -> {
                        val claim = checkNotNull(claimed[requestName]) { at }
                        val terminal = Base64.getDecoder().decode(step.getString("terminal_b64"))
                        val body = Base64.getDecoder().decode(step.getString("body_b64"))
                        try {
                            val changed = if (op == "finalize") store.finalize(claim.claimId,
                                checkNotNull(owners[requestName]) { at }, terminal, body,
                                if (step.has("allow_valid_until")) step.getLong("allow_valid_until") else 0)
                                else store.recoverInterrupted(claim.claimId, terminal, body)
                            assertEquals(at, setOf("finalize_result"), want.keys().asSequence().toSet())
                            assertEquals(at, want.getString("finalize_result"), if (changed) "committed" else "identical")
                        } catch (e: StoreError.Classified) {
                            assertEquals(at, setOf("error_class"), want.keys().asSequence().toSet())
                            assertEquals(at, want.getString("error_class"), e.errorClass.spelling)
                        }
                    }
                    "verify" -> {
                        assertEquals(at, if (want.has("recovered")) setOf("stage", "error_class", "recovered")
                            else if (want.has("error_class")) setOf("stage", "error_class")
                            else if (want.has("decision"))
                            if (want.has("allow_horizon")) setOf("stage", "decision", "decision_reason", "allow_horizon")
                            else setOf("stage", "decision", "decision_reason")
                            else setOf("stage", "disposition"), want.keys().asSequence().toSet())
                        val fixtureRequest = request(requestName, corpusName = "lifecycle-scenarios.json")
                        val currentTime = store.now()
                        if (name == "crash_after_claim_lease_recovery" && index == 6 ||
                            name == "lease_expires_during_status_then_recovery" && index == 1 ||
                            name == "late_worker_fenced_after_recovery" && index == 1) {
                            assertEquals(at, scenario.getLong("start_time"), fixtureRequest.now)
                            assertEquals(at, 1_800_000_030L, currentTime)
                        } else if (name == "clock_regression_at_claim" && index == 2) {
                            assertEquals(at, scenario.getLong("start_time"), fixtureRequest.now)
                            assertEquals(at, 1_799_999_999L, currentTime)
                        } else if (name.startsWith("recover_") &&
                            (index == 5 || name == "recover_direct_accepts_canonical_interrupted_body" && index == 6)) {
                            assertEquals(at, 1_800_000_030L, currentTime)
                        } else if (name == "outbox_retained_past_challenge_expiry" && index == 5) {
                            assertEquals(at, scenario.getLong("start_time"), fixtureRequest.now)
                            assertEquals(at, 1_800_000_290L, currentTime)
                        } else if (name == "checkpoint_fork_freezes_log" && index == 6) {
                            assertEquals(at, scenario.getLong("start_time"), fixtureRequest.now)
                            assertEquals(at, 1_800_000_007L, currentTime)
                        } else if (rateStore != null) {
                            assertEquals(at, scenario.getLong("start_time"), fixtureRequest.now)
                            assertEquals(at, rateTime, currentTime)
                        } else assertEquals(at, fixtureRequest.now, currentTime)
                        val req = if (fixtureRequest.now == currentTime && replayEpochOverride == null) fixtureRequest
                            else request(requestName, corpusName = "lifecycle-scenarios.json", atTime = currentTime,
                                replayEpochOverride = replayEpochOverride)
                        val mode = step.optString("mode")
                        if (mode.isNotEmpty()) org.junit.Assert.assertTrue(at,
                            mode in setOf("expire_lease_during_status", "regress_clock_during_status",
                                "cancel_before_claim", "cancel_during_status", "recover_during_status"))
                        val callbackTime = if (mode.isEmpty()) null else step.getLong("time")
                        if (mode == "expire_lease_during_status") org.junit.Assert.assertTrue(at, callbackTime!! > currentTime)
                        if (mode == "regress_clock_during_status") org.junit.Assert.assertTrue(at, callbackTime!! < currentTime)
                        if (mode == "recover_during_status") org.junit.Assert.assertTrue(at, callbackTime!! > currentTime)
                        if (mode == "cancel_before_claim" || mode == "cancel_during_status")
                            assertEquals(at, currentTime, callbackTime)
                        val (trust, status, journal) = vectorProviders(corpus.getJSONObject("requests").getJSONObject(requestName),
                            req, callbackTime?.takeUnless { mode.startsWith("cancel_") || mode == "recover_during_status" }
                                ?.let { time -> { store.setTime(time) } })
                        val result: VerifyOutcome
                        if (mode == "cancel_before_claim") {
                            assertEquals(at, null, rateStore)
                            val receiver = GatedReceiver()
                            val observed = AtomicReference<VerifyOutcome?>()
                            val verifyStore = store
                            val call = launch(Dispatchers.Default) {
                                observed.set(verifyProofBundle(req, verifyStore, receiverBinding = receiver,
                                    trust = trust, statusEvidence = status, statusJournal = journal))
                            }
                            val reached = receiver.started.await(10, TimeUnit.SECONDS)
                            call.cancel()
                            receiver.release.countDown()
                            call.join()
                            org.junit.Assert.assertTrue(at, reached)
                            result = checkNotNull(observed.get()) { "$at: cancelled call did not return an outcome" }
                        } else if (mode == "recover_during_status") {
                            val started = CompletableDeferred<Unit>()
                            val release = CompletableDeferred<Unit>()
                            val observed = AtomicReference<VerifyOutcome?>()
                            val verifyStore = store
                            val call = launch(Dispatchers.Default) {
                                observed.set(verifyProofBundle(req, verifyStore,
                                    trust = trust, statusEvidence = GatedStatus(status, started, release),
                                    statusJournal = journal))
                            }
                            val reached = withTimeoutOrNull(10_000) { started.await(); true } == true
                            if (!reached) {
                                call.cancel()
                                release.complete(Unit)
                                call.join()
                                fail("$at: status callback was not reached")
                            }
                            var recoveredBodyData: ByteArray? = null
                            try {
                                store.setTime(callbackTime!!)
                                val expected = checkNotNull(req.expected) { at }
                                val claimId = protocolClaimId(expected.verifierNamespace, expected.replayEpoch, expected.value)
                                val recovered = recoverInterruptedClaim(store, claimId)
                                recoveredBodyData = recovered.receiptBody
                                org.junit.Assert.assertArrayEquals(at, recovered.receiptBody,
                                    store.loadCommitted(claimId).receiptBody)
                                val recoveredBody = JSONObject(String(recovered.receiptBody))
                                val expectedRecovery = want.getJSONObject("recovered")
                                assertEquals(at, setOf("stage", "decision", "decision_reason", "trust_assessment",
                                    "status_assessment", "context_assessment"), expectedRecovery.keys().asSequence().toSet())
                                assertEquals(at, "committed", expectedRecovery.getString("stage"))
                                for (field in listOf("decision", "decision_reason", "trust_assessment", "status_assessment",
                                    "context_assessment"))
                                    assertEquals(at, expectedRecovery.getString(field), recoveredBody.getString(field))
                                committed[requestName] = recovered
                            } finally { release.complete(Unit) }
                            call.join()
                            result = checkNotNull(observed.get()) { "$at: late verifier did not return an outcome" }
                            org.junit.Assert.assertArrayEquals(at, recoveredBodyData,
                                store.loadCommitted(result.claim.claimId).receiptBody)
                        } else if (mode == "cancel_during_status") {
                            assertEquals(at, null, rateStore)
                            val started = CompletableDeferred<Unit>()
                            val release = CompletableDeferred<Unit>()
                            val observed = AtomicReference<VerifyOutcome?>()
                            val verifyStore = store
                            val call = launch(Dispatchers.Default) {
                                observed.set(verifyProofBundle(req, verifyStore,
                                    trust = trust, statusEvidence = GatedStatus(status, started, release),
                                    statusJournal = journal))
                            }
                            val reached = withTimeoutOrNull(10_000) { started.await(); true } == true
                            call.cancel()
                            release.complete(Unit)
                            call.join()
                            org.junit.Assert.assertTrue(at, reached)
                            result = checkNotNull(observed.get()) { "$at: cancelled call did not return an outcome" }
                        } else if (rateStore != null) result = verifyProofBundle(req, rateStore, trust = trust,
                            statusEvidence = status, statusJournal = journal)
                        else result = verifyProofBundle(req, store, trust = trust,
                            statusEvidence = status, statusJournal = journal)
                        assertEquals(at, want.getString("stage"), result.stage.spelling)
                        claimed[requestName]?.let { assertEquals(at, it, result.claim) }
                        if (want.has("error_class")) {
                            assertEquals(at, if (mode == "recover_during_status") setOf("stage", "error_class", "recovered")
                                else setOf("stage", "error_class"), want.keys().asSequence().toSet())
                            assertEquals(at, want.getString("error_class"), result.errorClass?.spelling)
                            if (result.stage == VerifyStage.EVALUATING) {
                                assertEquals(at, ClaimDisposition.CREATED, result.disposition)
                                claimed[requestName] = result.claim
                            } else {
                                assertEquals(at, VerifyStage.PREFLIGHT, result.stage)
                                assertEquals(at, null, result.disposition)
                            }
                            assertEquals(at, null, result.committed)
                        } else if (want.has("disposition")) assertEquals(at, want.getString("disposition"), result.disposition?.spelling)
                        else assertEquals(at, ClaimDisposition.CREATED, result.disposition)
                        if (want.has("decision")) {
                            val value = checkNotNull(result.committed) { at }
                            committed[requestName] = value
                            val body = JSONObject(String(value.receiptBody))
                            assertEquals(at, want.getString("decision"), body.getString("decision"))
                            assertEquals(at, want.getString("decision_reason"), body.getString("decision_reason"))
                            assertEquals(at, if (want.has("allow_horizon")) want.getLong("allow_horizon") else null,
                                value.allowHorizon)
                        } else assertEquals(at, null, result.committed)
                    }
                    "resume" -> {
                        val claimId = (if (step.has("claim_id")) step.getString("claim_id") else null)
                            ?: committed[requestName]?.claimId ?: claimed[requestName]?.claimId ?: run {
                            val expected = checkNotNull(request(requestName, corpusName = "lifecycle-scenarios.json").expected) { at }
                            protocolClaimId(expected.verifierNamespace, expected.replayEpoch, expected.value)
                        }
                        val resumeStore: CommittedClaimStore = if (step.has("claim_record_b64"))
                            VectorCommittedStore(committedClaimFromRecord(step)) else store
                        if (want.has("error_class")) {
                            assertEquals(at, setOf("error_class"), want.keys().asSequence().toSet())
                            try {
                                resumeCommittedClaim(resumeStore, claimId)
                                fail("$at: resume unexpectedly succeeded")
                            } catch (e: RatifyException.Protocol) {
                                assertEquals(at, want.getString("error_class"), e.errorClass.spelling)
                            }
                        } else {
                            assertEquals(at, if (want.has("allow_horizon"))
                                setOf("stage", "decision", "decision_reason", "allow_horizon")
                                else setOf("stage", "decision", "decision_reason"), want.keys().asSequence().toSet())
                            assertEquals(at, "committed", want.getString("stage"))
                            val value = resumeCommittedClaim(resumeStore, claimId)
                            committed[requestName] = value
                            val body = JSONObject(String(value.receiptBody))
                            assertEquals(at, want.getString("decision"), body.getString("decision"))
                            assertEquals(at, want.getString("decision_reason"), body.getString("decision_reason"))
                            assertEquals(at, if (want.has("allow_horizon")) want.getLong("allow_horizon") else null,
                                value.allowHorizon)
                        }
                    }
                    "recover" -> {
                        val claimId = claimed[requestName]?.claimId ?: run {
                            val expected = checkNotNull(request(requestName, corpusName = "lifecycle-scenarios.json").expected) { at }
                            protocolClaimId(expected.verifierNamespace, expected.replayEpoch, expected.value)
                        }
                        if (want.has("error_class")) {
                            assertEquals(at, setOf("error_class"), want.keys().asSequence().toSet())
                            try {
                                recoverInterruptedClaim(store, claimId)
                                fail("$at: recovery unexpectedly succeeded")
                            } catch (e: RatifyException.Protocol) {
                                assertEquals(at, want.getString("error_class"), e.errorClass.spelling)
                            }
                        } else {
                            val fields = if (name == "resume_forged_record_allow_over_interrupted_claim" && index == 2)
                                listOf("decision", "decision_reason") else
                                listOf("decision", "decision_reason", "trust_assessment", "status_assessment", "context_assessment")
                            assertEquals(at, (listOf("stage") + fields).toSet(), want.keys().asSequence().toSet())
                            assertEquals(at, "committed", want.getString("stage"))
                            val value = recoverInterruptedClaim(store, claimId)
                            committed[requestName]?.let { org.junit.Assert.assertArrayEquals(at, it.receiptBody, value.receiptBody) }
                            committed[requestName] = value
                            val body = JSONObject(String(value.receiptBody))
                            for (field in fields)
                                assertEquals(at, want.getString(field), body.getString(field))
                            assertEquals(at, null, value.allowHorizon)
                        }
                    }
                    "abandon" -> {
                        assertEquals(at, setOf("abandoned"), want.keys().asSequence().toSet())
                        val expectedIds = want.getJSONArray("abandoned").strings().map {
                            checkNotNull(committed[it]) { at }.claimId
                        }
                        assertEquals(at, expectedIds, store.abandonPendingReceipts())
                    }
                    "publish" -> {
                        assertEquals(at, if (want.has("failed")) setOf("failed", "publish_error")
                            else setOf("receipt_sequence"), want.keys().asSequence().toSet())
                        val mode = step.getString("mode")
                        org.junit.Assert.assertTrue(at, mode in setOf("ok", "signer_failure", "corrupt_signature"))
                        if (mode == "signer_failure") assertEquals(at, "signer_unavailable", want.getString("publish_error"))
                        if (mode == "corrupt_signature") org.junit.Assert.assertFalse(at, want.has("failed"))
                        val value = checkNotNull(committed[requestName]) { at }
                        if (mode == "signer_failure") store.setSignerFailure(true)
                        if (want.has("failed")) {
                            org.junit.Assert.assertTrue(at, want.getBoolean("failed"))
                            val failureCode = want.getString("publish_error")
                            val messages = mapOf("signer_unavailable" to "v2reference: receipt signer unavailable",
                                "head_of_line_blocked" to "v2reference: an earlier receipt-log entry is still pending",
                                "log_frozen" to "v2reference: the receipt log is frozen after abandonment")
                            val expected = checkNotNull(messages[failureCode]) { at }
                            if (mode == "ok") org.junit.Assert.assertTrue(at,
                                failureCode == "head_of_line_blocked" || failureCode == "log_frozen")
                            try {
                                store.publish(value.claimId, value.receiptBody)
                                fail("$at: publication unexpectedly succeeded")
                            } catch (e: StoreError.Unavailable) {
                                assertEquals(at, expected, e.message)
                            }
                        } else {
                            val wire = store.publish(value.claimId, value.receiptBody)
                            publishedWires[requestName]?.let { org.junit.Assert.assertArrayEquals(at, it, wire) }
                            publishedWires[requestName] = wire
                            assertEquals(at, want.getLong("receipt_sequence"), decodeVerificationReceipt(wire).sequence)
                            receipts[requestName] = if (mode == "corrupt_signature") corruptReceiptSignature(wire) else wire
                        }
                        if (mode == "signer_failure") store.setSignerFailure(false)
                    }
                    "release" -> {
                        val checkpointMode = step.getString("checkpoint")
                        val releaseMode = step.optString("mode")
                        org.junit.Assert.assertTrue(at, releaseMode in setOf("", "no_receipt",
                            "record_release_unavailable", "record_release_state_mismatch"))
                        org.junit.Assert.assertTrue(at, checkpointMode == "reference" || checkpointMode == "wrong_entry")
                        assertEquals(at, if (want.has("decision"))
                            setOf("release_status", "decision", "release_time", "receipt_sequence")
                            else setOf("release_status", "release_reason"), want.keys().asSequence().toSet())
                        val value = checkNotNull(committed[requestName]) { at }
                        val checkpoint: ReceiptCheckpoint = if (checkpointMode == "wrong_entry") WrongEntryCheckpoint(store) else store
                        val receiptName = if (step.has("receipt_of")) step.getString("receipt_of") else requestName
                        if (step.has("receipt_of")) {
                            org.junit.Assert.assertNotEquals(at, requestName, receiptName)
                            checkNotNull(receipts[receiptName]) { at }
                        }
                        val failingStore = if (releaseMode.startsWith("record_release_"))
                            FailingReleaseStore(store, releaseMode == "record_release_state_mismatch") else null
                        val releaseStore: ReleaseClaimStore = failingStore ?: store
                        val result = releaseDecision(value, if (releaseMode == "no_receipt") null else receipts[receiptName],
                            key.publicKey, scenarioLogId, releaseStore, checkpoint)
                        if (failingStore != null) assertEquals(at, 1, failingStore.recordAttempts.get())
                        assertEquals(at, want.getString("release_status"), result.status.spelling)
                        if (want.has("release_reason")) assertEquals(at, want.getString("release_reason"), result.reason)
                        else assertEquals(at, "", result.reason)
                        if (want.has("decision")) {
                            val decision = checkNotNull(result.decision) { at }
                            assertEquals(at, want.getString("decision"), decision.decision)
                            org.junit.Assert.assertArrayEquals(at, checkNotNull(receipts[requestName]) { at }, decision.receiptWire)
                            assertEquals(at, want.getLong("release_time"), decision.releaseTime)
                            assertEquals(at, want.getLong("receipt_sequence"), decodeVerificationReceipt(decision.receiptWire).sequence)
                        } else assertEquals(at, null, result.decision)
                    }
                    "release_forged" -> {
                        assertEquals(at, setOf("release_status", "release_reason"), want.keys().asSequence().toSet())
                        val result = releaseDecision(ReferenceStore.forgedCommittedOutcome(), null,
                            key.publicKey, logId, store, store)
                        assertEquals(at, want.getString("release_status"), result.status.spelling)
                        assertEquals(at, want.getString("release_reason"), result.reason)
                        assertEquals(at, null, result.decision)
                    }
                    else -> error("$at: unsupported operation")
                }
            }
        }
        Manifest.record("lifecycle-scenarios.json", scenarios.size)
    }
}
