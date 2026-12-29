import { test, expect } from "@playwright/test";

test("repository is the default and polls until finished (mock API)", async ({
  page,
}) => {
  const repoUrl = "https://github.com/example/project";
  const scan = { scanId: "mock", repoUrl, source: "repository" };
  let polls = 0;
  await page.route("**/api/scans", (route) => route.fulfill({ json: [] }));
  await page.route("**/api/scan", (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ repoUrl });
    return route.fulfill({
      status: 202,
      json: { scanId: scan.scanId, status: "Queued" },
    });
  });
  await page.route("**/api/scan/mock?*", (route) =>
    route.fulfill({
      json:
        ++polls === 1
          ? { ...scan, status: "Scanning" }
          : {
              ...scan,
              status: "Finished",
              criticalCount: 0,
              criticalVulnerabilities: [],
              metrics: { bytes: 42, processed: 0, durationMs: 42, peakRss: 42 },
            },
    }),
  );
  await page.goto("/");
  await page.getByLabel("GitHub repository URL").fill(repoUrl);
  await page.getByRole("button", { name: "Start" }).click();
  await expect(page.getByText("Scanning repository…")).toBeVisible();
  await expect(
    page.getByText("No critical findings in this report."),
  ).toBeVisible();
  await expect(
    page.getByText("Sampled worker RSS excludes Git and Trivy."),
  ).toBeVisible();
  expect(polls).toBe(2);
});

test("demo polls for the finished report and opens a finding", async ({
  page,
}) => {
  let polls = 0;
  if (!process.env.E2E_URL) {
    const scan = {
      scanId: "example",
      status: "Scanning",
      createdAt: new Date().toISOString(),
      repoUrl: "https://github.com/OWASP/NodeGoat",
      source: "demo",
    };
    const row = {
      vulnerabilityId: "DEMO-000001",
      packageName: "example",
      target: "demo/package-lock.json",
      installedVersion: "1.0",
      fixedVersion: "1.1",
      severity: "CRITICAL",
    };
    await page.route("**/api/scans", (route) => route.fulfill({ json: [] }));
    await page.route("**/api/demo", (route) => {
      expect(route.request().postDataJSON()).toEqual({ repoUrl: scan.repoUrl });
      return route.fulfill({
        status: 202,
        json: { scanId: scan.scanId, status: "Queued" },
      });
    });
    await page.route("**/api/scan/example?*", (route) => {
      expect(new URL(route.request().url()).searchParams.get("limit")).toBe(
        "25",
      );
      return route.fulfill({
        json:
          ++polls === 1
            ? scan
            : {
                ...scan,
                status: "Finished",
                criticalCount: 1,
                criticalVulnerabilities: [row],
              },
      });
    });
  }
  await page.goto("/");
  await page.getByRole("button", { name: "Demo", exact: true }).click();
  const ticket = page.waitForResponse("**/api/demo");
  await page.getByRole("button", { name: "Run demo" }).click();
  const { scanId } = await (await ticket).json();
  await expect(page.getByText(scanId, { exact: true })).toBeVisible({
    timeout: 15000,
  });
  await page
    .getByText("DEMO-000001", { exact: true })
    .click({ timeout: 15000 });
  await expect(page.getByText("demo/package-lock.json").first()).toBeVisible();
  if (!process.env.E2E_URL) expect(polls).toBe(2);
});

test("mobile upload sends the file as raw JSON and shows a failed report", async ({
  page,
}) => {
  const content = '{"Results":[';
  if (!process.env.E2E_URL) {
    await page.route("**/api/scans", (route) => route.fulfill({ json: [] }));
    await page.route("**/api/reports?*", (route) => {
      expect(route.request().postData()).toBe(content);
      return route.fulfill({
        status: 202,
        json: { scanId: "example", status: "Queued" },
      });
    });
    await page.route("**/api/scan/example?*", (route) =>
      route.fulfill({
        json: {
          scanId: "example",
          status: "Failed",
          repoUrl: "https://github.com/OWASP/NodeGoat",
          source: "upload",
          error: { code: "PROCESSING_FAILED" },
        },
      }),
    );
  }
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/");
  await page.getByRole("button", { name: "Upload JSON" }).click();
  await page.getByLabel("Trivy JSON report").setInputFiles({
    name: "report.json",
    mimeType: "application/json",
    buffer: Buffer.from(content),
  });
  const ticket = page.waitForResponse("**/api/reports?*");
  await page.getByRole("button", { name: "Process report" }).click();
  const { scanId } = await (await ticket).json();
  await expect(page.getByText(scanId, { exact: true })).toBeVisible({
    timeout: 15000,
  });
  await expect(page.getByRole("alert")).toContainText("PROCESSING_FAILED", {
    timeout: 15000,
  });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    360,
  );
});

// Opt in explicitly: unlike the deterministic fixture this uses GitHub and
// the scanner database. Never depend on a particular set of advisory IDs.
const fork = process.env.NODEGOAT_FORK;
if (process.env.E2E_URL && fork) {
  test("live NodeGoat fork completes through the dashboard", async ({
    page,
  }) => {
    test.setTimeout(300_000);
    await page.goto("/");
    await page.getByLabel("GitHub repository URL").fill(fork);
    const queued = page.waitForResponse("**/api/scan");
    await page.getByRole("button", { name: "Start" }).click();
    const response = await queued;
    expect(response.status()).toBe(202);
    const { scanId, status } = await response.json();
    expect(status).toBe("Queued");
    const result = page.locator("section.result");
    await expect(result.getByText(scanId, { exact: true })).toBeVisible();
    await expect(result).toContainText("Repository scan");
    await expect(result.locator(".status")).toHaveText(/Finished|Failed/, {
      timeout: 285_000,
    });
    await expect(result.locator(".status")).toHaveText("Finished");
    await expect(result.getByText("Processed", { exact: true })).toBeVisible();
    await expect(
      result.getByRole("link", { name: /^Commit [a-f0-9]{8}$/i }),
    ).toBeVisible();
    await expect(result.locator(".provenance")).toContainText(
      /Trivy \d+\.\d+\.\d+/,
    );
    await expect(
      result.getByRole("heading", { name: /Critical findings/ }),
    ).toBeVisible();
  });
}

test("reports only measured parsing progress and links the scanned revision", async ({
  page,
}) => {
  await page.setViewportSize({ width: 360, height: 800 });
  const scan = {
    repoUrl: "https://github.com/example/synthetic.git/",
    scanId: "synthetic",
    source: "repository",
    status: "Scanning",
    createdAt: "2026-01-01T10:00:00Z",
    attempt: 2,
    commitSha: "abcd1234".repeat(5),
    scannerVersion: "0.77.0",
    processed: 0,
    progressPercent: 0,
  };
  let stage = "RunningTrivy";
  await page.route("**/api/scans", (route) => route.fulfill({ json: [scan] }));
  await page.route("**/api/scan/synthetic?*", (route) =>
    route.fulfill({
      json: {
        ...scan,
        stage,
        ...(stage === "ParsingReport"
          ? { processed: 512, progressPercent: 64 }
          : {}),
      },
    }),
  );
  await page.goto("/");
  await expect(page.getByText("Running Trivy…")).toBeVisible();
  await expect(page.getByRole("progressbar")).toHaveCount(0);
  await expect(
    page.getByRole("link", { name: /Commit abcd1234/ }),
  ).toHaveAttribute(
    "href",
    `https://github.com/example/synthetic/commit/${scan.commitSha}`,
  );
  await expect(page.getByText("Trivy 0.77.0")).toBeVisible();
  await expect(page.getByText("Attempt 2")).toBeVisible();
  stage = "ParsingReport";
  await expect(page.getByRole("progressbar")).toHaveAttribute("value", "64");
  await expect(page.getByText("512 processed")).toBeVisible();
  await expect(page.locator('[aria-current="step"]')).toHaveText("Parse");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    360,
  );
  stage = "RetryWait";
  await expect(page.getByText("Waiting to retry…")).toBeVisible();
  await expect(page.getByRole("progressbar")).toHaveCount(0);
});
