package com.ratifyprotocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class EvaluatorRegistryTest {
    @Test fun registryValidatesAndFreezesProfiles() {
        val descriptor = ConstraintProfileDescriptor("com.example.limit/v1", "com.example.limit")
        val entry = ConstraintEvaluatorRegistration(descriptor, object : ConstraintEvaluator {
            override suspend fun evaluate(input: ConstraintEvaluationInput) =
                ConstraintEvaluationResult(ConstraintOutcome.PASS)
        })
        val registry = ConstraintEvaluatorRegistry(100u, listOf(entry))
        assertEquals(100uL, registry.timeoutMilliseconds)
        assertEquals(listOf("com.example.limit"), registry.refs().map { it.kind })
        assertEquals(constraintProfileDigest(descriptor), registry.refs().first().profileDigest)
        assertTrue(runCatching { ConstraintEvaluatorRegistry(0u, listOf(entry)) }.isFailure)
        assertTrue(runCatching { ConstraintEvaluatorRegistry(100u, listOf(entry, entry)) }.isFailure)
    }

    /** SPEC-v2 §5.2: with hasAmount the amount must be supplied, never read as 0. */
    @Test fun hasAmountRequiresAnAmount() {
        val e = runCatching { validateRequestContext(ConstraintContext(requestedCurrency = "USD", hasAmount = true)) }
            .exceptionOrNull()
        assertEquals(ErrorClass.CONFIGURATION_INVALID, (e as? RatifyException)?.errorClass)
        validateRequestContext(ConstraintContext(requestedAmountMicros = 0, requestedCurrency = "USD", hasAmount = true))
        validateRequestContext(ConstraintContext())
    }

    /**
     * Request-context text that is not valid Unicode cannot cross to the core
     * as UTF-8; it is configuration_invalid, not an internal panic.
     */
    @Test fun unpairedSurrogateInContextIsConfigurationInvalid() {
        for (context in listOf(
            ConstraintContext(hasResource = true, requestedResourceId = "\uD800"),
            ConstraintContext(hasResource = true, requestedResourceId = "r", requestedPath = "/a\uDC00"),
            ConstraintContext(extensionValues = mapOf("k" to "\uD800x")),
        )) {
            val e = runCatching { validateRequestContext(context) }.exceptionOrNull()
            assertEquals(ErrorClass.CONFIGURATION_INVALID, (e as? RatifyException)?.errorClass)
        }
        // A valid surrogate pair is ordinary text.
        validateRequestContext(ConstraintContext(hasResource = true, requestedResourceId = "\uD83D\uDE00"))
    }
}
