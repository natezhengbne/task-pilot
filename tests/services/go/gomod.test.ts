import { describe, expect, test } from "bun:test";
import {
  analyzeGoMod,
  checkPackageSatisfiedInGoMod,
  parseGoMod,
} from "../../../src/services/go/gomod.ts";

const SAMPLE_GO_MOD = `
module github.com/acme-org/demo-monorepo/services/mock-api

go 1.22.5

require (
\tgithub.com/gin-gonic/gin v1.10.0
\tgolang.org/x/net v0.23.0 // indirect
)

require golang.org/x/text v0.14.0 // indirect
`;

describe("services/go/gomod", () => {
  test("parses module path, go version, and direct/indirect require directives", () => {
    const doc = parseGoMod(SAMPLE_GO_MOD);
    expect(doc).not.toBeNull();
    expect(doc?.modulePath).toBe(
      "github.com/acme-org/demo-monorepo/services/mock-api",
    );
    expect(doc?.goVersion).toBe("1.22.5");
    expect(doc?.requires.get("github.com/gin-gonic/gin")).toEqual({
      module: "github.com/gin-gonic/gin",
      version: "v1.10.0",
      indirect: false,
    });
    expect(doc?.requires.get("golang.org/x/net")).toEqual({
      module: "golang.org/x/net",
      version: "v0.23.0",
      indirect: true,
    });
    expect(doc?.requires.get("golang.org/x/text")).toEqual({
      module: "golang.org/x/text",
      version: "v0.14.0",
      indirect: true,
    });
  });

  test("returns null when module directive is missing", () => {
    expect(parseGoMod("not a valid go.mod")).toBeNull();
  });

  test("analyzes go.mod upgrades and classifies minor/major/not_found", () => {
    const minor = analyzeGoMod(
      SAMPLE_GO_MOD,
      "acme-org/demo-monorepo",
      "golang.org/x/net",
      "0.23.0",
      "0.33.0",
    );
    expect(minor.upgradeKind).toBe("minor");
    expect(minor.strategy).toBe("upgrade_direct");
    expect(minor.direct).toBe(false);
    expect(minor.paths).toEqual([
      [
        "github.com/acme-org/demo-monorepo/services/mock-api",
        "golang.org/x/net",
      ],
    ]);

    const missing = analyzeGoMod(
      SAMPLE_GO_MOD,
      "acme-org/demo-monorepo",
      "golang.org/x/crypto",
      "0.20.0",
      "0.31.0",
    );
    expect(missing.strategy).toBe("not_found");
  });

  test("checks whether go.mod satisfies >= fixVersion or removes module", () => {
    const doc = parseGoMod(SAMPLE_GO_MOD)!;

    const failed = checkPackageSatisfiedInGoMod(doc, "golang.org/x/net", "0.33.0");
    expect(failed.satisfied).toBe(false);
    expect(failed.status).toBe("failed");
    expect(failed.resolvedVersions).toEqual(["v0.23.0"]);

    const passed = checkPackageSatisfiedInGoMod(doc, "golang.org/x/net", "0.23.0");
    expect(passed.satisfied).toBe(true);
    expect(passed.status).toBe("passed");

    const removed = checkPackageSatisfiedInGoMod(doc, "golang.org/x/crypto", "0.31.0");
    expect(removed.satisfied).toBe(true);
    expect(removed.status).toBe("passed");
    expect(removed.resolvedVersions).toEqual([]);
  });
});
