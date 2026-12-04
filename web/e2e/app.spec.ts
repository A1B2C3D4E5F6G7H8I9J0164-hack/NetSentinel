import { expect, test } from "@playwright/test";

test("landing page renders editorial sections and real stats", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /Every packet read/i })).toBeVisible();
  await expect(page.getByText("01 · PIPELINE")).toBeVisible();
  await expect(page.getByText("02 · PACKET ANATOMY")).toBeVisible();
  await expect(page.getByText("03 · DETECTION")).toBeVisible();
  await expect(page.getByText("04 · RESULTS")).toBeVisible();
  await expect(page.getByText("05 · MITIGATION")).toBeVisible();
  await expect(page.getByText("0.856").first()).toBeVisible();
  await expect(page.getByText("0.31%")).toBeVisible();
});

test("console login and dashboard render", async ({ page }) => {
  await page.goto("/login");
  const demoBtn = page.getByRole("button", { name: /Enter Local Console/i });
  await expect(demoBtn).toBeVisible();
  await demoBtn.click();

  await page.waitForURL("**/dashboard");
  await expect(page.getByText("Packet throughput", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Network topology" })).toBeVisible();
  await expect(page.getByRole("heading", { name: /Attack Lab/i })).toBeVisible();
});

test("dashboard navigation stays visible on mobile", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/login");
  await page.getByRole("button", { name: /Enter Local Console/i }).click();
  await page.waitForURL("**/dashboard");

  for (const label of ["Overview", "Alerts", "Topology", "Blocked IPs", "Attack lab", "Model metrics"]) {
    const control = page.getByRole(label === "Model metrics" ? "link" : "button", { name: label });
    await expect(control).toBeVisible();
  }
});
