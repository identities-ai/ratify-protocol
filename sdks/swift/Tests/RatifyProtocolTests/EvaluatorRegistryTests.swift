import XCTest
import RatifyProtocol

final class EvaluatorRegistryTests: XCTestCase {
    struct PassingEvaluator: ConstraintEvaluator {
        func evaluate(_ input: ConstraintEvaluationInput) -> ConstraintEvaluationResult {
            ConstraintEvaluationResult(outcome: .pass)
        }
    }

    func testRegistryValidatesAndFreezesProfiles() throws {
        let entry = ConstraintEvaluatorRegistration(
            descriptor: ConstraintProfileDescriptor(profile: "com.example.limit/v1", type: "com.example.limit"),
            evaluator: PassingEvaluator())
        let registry = try ConstraintEvaluatorRegistry(timeoutMilliseconds: 100, registrations: [entry])
        XCTAssertEqual(registry.timeoutMilliseconds, 100)
        XCTAssertEqual(try registry.refs().map(\.kind), ["com.example.limit"])
        XCTAssertEqual(try registry.refs().first?.profileDigest,
            try Ratify.constraintProfileDigest(entry.descriptor))
        XCTAssertThrowsError(try ConstraintEvaluatorRegistry(timeoutMilliseconds: 0, registrations: [entry]))
        XCTAssertThrowsError(try ConstraintEvaluatorRegistry(timeoutMilliseconds: 100, registrations: [entry, entry]))
    }

    /// SPEC-v2 §5.2: with hasAmount the amount must be supplied; an omitted
    /// amount is configuration_invalid, never read as 0.
    func testHasAmountRequiresAnAmount() throws {
        XCTAssertThrowsError(try Ratify.validateRequestContext(
            ConstraintContext(requestedCurrency: "USD", hasAmount: true))) { error in
            XCTAssertEqual((error as? RatifyError)?.errorClass, .configurationInvalid)
        }
        XCTAssertNoThrow(try Ratify.validateRequestContext(
            ConstraintContext(requestedAmountMicros: 0, requestedCurrency: "USD", hasAmount: true)))
        XCTAssertNoThrow(try Ratify.validateRequestContext(ConstraintContext()))
    }
}
