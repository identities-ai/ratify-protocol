// The v1 time_window name list must be exactly the zone names of the pinned
// archive that v2 evaluates against.

import { test } from "node:test";
import assert from "node:assert/strict";
import { IANA_ZONE_NAMES_2025C } from "../src/tzdb_names_2025c.js";
import { TZDB_VERSION_V2, tzdbZoneNamesV2 } from "../src/tzdb_v2.js";

test("v1 zone names equal the pinned archive's zone names", () => {
  assert.equal(TZDB_VERSION_V2, "2025c", "regenerate src/tzdb_names_<release>.ts with npm run generate:tzdb-names");
  assert.deepEqual([...IANA_ZONE_NAMES_2025C], tzdbZoneNamesV2());
});
