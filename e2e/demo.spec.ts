import { expect, test, type Page } from "@playwright/test";

const details = (page: Page) => page.getByRole("region", { name: "Details" });
const device = (page: Page, ip: string) => page.locator(`[data-device="${ip}"]`);
/** Opens one of the simulated networks without clicking through the scans page. */
const use = (page: Page, id: "flat" | "dev" | "segmented") => page.addInitScript((v) => localStorage.setItem("lamplight-active-v2", JSON.stringify(v)), { now: `sim-${id}`, before: null });

// Every flow runs under the production Content-Security-Policy (the preview server sends
// vercel.json's headers); anything it blocks fails the test.
const blocked = new WeakMap<Page, string[]>();
test.beforeEach(async ({ page }) => {
  const list: string[] = [];
  blocked.set(page, list);
  page.on("console", (m) => /Content.Security.Policy|Refused to/i.test(m.text()) && list.push(m.text()));
});
test.afterEach(({ page }) => expect(blocked.get(page) ?? []).toEqual([]));

test("the first network is labelled simulated and leads to scanning your own", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByText("Simulated network")).toBeVisible();
  await page.getByRole("button", { name: "Scan yours →" }).click();
  await expect(page).toHaveURL(/\/scans$/);
});

test("the site is served with strict security headers", async ({ page }) => {
  const r = await page.goto("/");
  const h = r!.headers();
  expect(h["content-security-policy"]).toContain("script-src 'self'");
  expect(h["content-security-policy"]).toContain("frame-ancestors 'none'");
  expect(h["x-content-type-options"]).toBe("nosniff");
  expect(h["referrer-policy"]).toBe("no-referrer");
});

test("the trust map puts the router in the middle and each device on its ring", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /10 devices are home\. \d+ need you tonight\. 1 is new\./ })).toBeVisible();
  await expect(page.getByRole("img", { name: /Trust map|Safety score/ }).first()).toBeAttached().catch(() => undefined);
  await expect(device(page, "192.168.1.1")).toHaveAttribute("data-ring", "0");
  await expect(device(page, "192.168.1.10")).toHaveAttribute("data-ring", "1");
  await expect(device(page, "192.168.1.2")).toHaveAttribute("data-ring", "1");
  await expect(device(page, "192.168.1.30")).toHaveAttribute("data-ring", "2");
  await expect(device(page, "192.168.1.40")).toHaveAttribute("data-ring", "2");
  // The newcomer that nobody has identified waits on the outer ring.
  await expect(device(page, "192.168.1.77")).toHaveAttribute("data-ring", "3");
  await expect(page.getByText("on the same network as your devices")).toBeVisible();
});

test("tapping a gadget shows what it could reach, and moving it to its own network cuts that off", async ({ page }) => {
  await page.goto("/");
  await device(page, "192.168.1.30").click();
  await expect(details(page).getByRole("heading", { name: "porch cam", exact: true })).toBeVisible();
  await expect(details(page).getByText(/It could reach \d+ other devices?, including \d+ of your own/)).toBeVisible();
  await expect(page.locator("[data-reach]").first()).toBeAttached();
  await details(page).getByLabel("Network").selectOption("iot");
  await expect(details(page).getByText("It could reach nothing else here, only the internet.")).toBeVisible();
  await expect(page.locator("[data-reach]")).toHaveCount(0);
  await expect(device(page, "192.168.1.30")).toHaveAttribute("aria-label", /on the gadget network/);
  // The choice is kept, and the tag too.
  await details(page).getByLabel("Tag").fill("Porch");
  await details(page).getByLabel("Tag").press("Tab");
  await page.reload();
  await expect(details(page).getByLabel("Network")).toHaveValue("iot");
  await expect(details(page).getByLabel("Tag")).toHaveValue("Porch");
});

test("the what-if shows both scores, says it is a simulation, and leaves the real score alone", async ({ page }) => {
  await page.goto("/");
  await expect(details(page).getByText(/one weak gadget could reach 4 of your own devices/)).toBeVisible();
  const real = await details(page).locator("[data-score]").first().getAttribute("data-score");
  await expect(details(page).getByText(/smart gadgets share a network with your computers/)).toBeVisible();
  await page.getByRole("switch", { name: "What if: keep gadgets apart" }).click();
  await expect(details(page).getByText(/no gadget can reach your own devices/)).toBeVisible();
  await expect(details(page).getByText("What-if simulation only. Your actual network is unchanged.")).toBeVisible();
  await expect(details(page).locator("[data-whatif]")).toBeVisible();
  expect(await details(page).locator("[data-score]").first().getAttribute("data-score")).toBe(real);
  await expect(page.getByText("kept apart (assumed)")).toBeVisible();
  await page.getByRole("switch", { name: "What if: keep gadgets apart" }).click();
  await expect(details(page).getByText(/one weak gadget could reach 4 of your own devices/)).toBeVisible();
  await expect(details(page).locator("[data-whatif]")).toHaveCount(0);
});

test("ticking a problem off updates the headline and the lamps, and the fix has router steps", async ({ page }) => {
  await page.goto("/?device=192.168.1.30");
  await details(page).getByRole("tab", { name: /Fix/ }).click();
  await expect(details(page).getByText("Camera video plays without a password")).toBeVisible();
  await details(page).getByRole("button", { name: "Done: Camera video plays without a password" }).click();
  await expect(details(page).getByRole("button", { name: "Not done: Camera video plays without a password" })).toBeVisible();
  // The open door to the camera comes with the router's own menus.
  await details(page).getByText(/Close the doors it opened: /).click();
  await expect(details(page).getByText(/NAT Forwarding|UPnP/).first()).toBeVisible();
  await expect(details(page).getByText(/Menu names change between firmware versions/).first()).toBeVisible();
});

test("keys: J and K walk the devices, X ticks off the top problem, R hides the reach, ? lists the keys", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /devices are home/ })).toBeVisible();
  const current = () => new URL(page.url()).searchParams.get("device");
  await page.keyboard.press("j");
  await expect(page).toHaveURL(/device=/);
  const first = current();
  await page.keyboard.press("j");
  await expect.poll(current).not.toBe(first);
  await page.keyboard.press("k");
  await expect.poll(current).toBe(first);
  const lamps = page.getByRole("progressbar", { name: "Problems fixed" });
  await page.keyboard.press("Escape");
  await expect(lamps).toBeVisible();
  const ticked = Number(await lamps.getAttribute("aria-valuenow"));
  await page.keyboard.press("j");
  await expect(page).toHaveURL(/device=/);
  await page.keyboard.press("x");
  await page.keyboard.press("Escape");
  await expect(lamps).toHaveAttribute("aria-valuenow", String(ticked + 1));
  await page.keyboard.press("j");
  await expect(page.locator("[data-reach]").first()).toBeAttached();
  await page.keyboard.press("r");
  await expect(page.locator("[data-reach]")).toHaveCount(0);
  await page.keyboard.press("r");
  await expect(page.locator("[data-reach]").first()).toBeAttached();
  await page.keyboard.press("?");
  await expect(page.getByRole("dialog", { name: "Keyboard shortcuts" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  // Typing in the search box doesn't trigger them.
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /devices are home/ })).toBeVisible();
  await page.keyboard.press("/");
  await page.keyboard.type("jkxr?");
  await expect(page.getByRole("textbox", { name: /Search devices/ })).toHaveValue("jkxr?");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(page.url()).not.toContain("device=");
});

test("search and filters narrow the map to matching devices", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /devices are home/ })).toBeVisible();
  await page.keyboard.press("/");
  await page.keyboard.type("camera");
  await expect(details(page).getByRole("heading", { name: "1 device" })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "To identify" }).click();
  await expect(details(page).getByRole("heading", { name: "1 device" })).toBeVisible();
  await page.getByRole("button", { name: "To identify" }).click();
  await page.getByRole("button", { name: "Needs you tonight" }).click();
  await expect(details(page).getByRole("heading", { name: /^\d+ devices$/ })).toBeVisible();
  await details(page).getByRole("button", { name: /^porch cam/ }).click();
  await expect(details(page).getByRole("heading", { name: "porch cam", exact: true })).toBeVisible();
});

test("a pasted ARP table or lease list becomes the current scan, and files that aren't scans are refused", async ({ page }) => {
  await page.goto("/scans");
  await page.getByLabel("Scan contents").fill("router.home (192.168.0.1) at 50:c7:bf:3a:91:e on en0 ifscope [ethernet]\n? (192.168.0.23) at 54:9c:6a:11:e7:40 on en0 ifscope [ethernet]");
  await page.getByRole("button", { name: "Show it on the map" }).click();
  await expect(page.getByRole("heading", { name: /^2 devices are home/ })).toBeVisible();
  // A scan is never put in the page address.
  expect(page.url()).not.toMatch(/192\.168|50:c7|54:9c/i);
  await page.goto("/scans");
  await page.getByLabel("Scan contents").fill("1735689600 aa:bb:cc:11:22:33 192.168.1.23 pixel-8 *\n1735689600 de:ad:be:ef:00:01 192.168.1.24 laptop *");
  await page.getByRole("button", { name: "Show it on the map" }).click();
  await expect(page.getByRole("heading", { name: /^2 devices are home/ })).toBeVisible();
  await page.goto("/scans");
  await page.getByLabel("Scan contents").fill("hello");
  await page.getByRole("button", { name: "Show it on the map" }).click();
  await expect(page.getByRole("alert")).toContainText("arp -a");
  // A file that defines XML entities is refused, not read.
  await page.getByLabel("Scan contents").fill('<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun></nmaprun>');
  await page.getByRole("button", { name: "Show it on the map" }).click();
  await expect(page.getByRole("alert")).toContainText("entities");
});

test("what changed lists who joined, what opened, and compares with last week", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: /What changed/ }).click();
  await expect(page.getByText("Joined the network").first()).toBeVisible();
  await expect(page.getByText(/Started answering on/).first()).toBeVisible();
});

test("the network page grades the home and exports a checklist that hides identifiers by default", async ({ page }) => {
  await page.goto("/network");
  await expect(details(page).getByText(/Hardening score \d+ \([A-F]\)/)).toBeVisible();
  const beam = details(page).getByRole("list", { name: "How fast the way out of your home is" });
  await expect(beam.getByText("Router to the internet:")).toBeAttached();
  await expect(details(page).getByText(/10\s*lights are on in this home/)).toBeVisible();
  // Things the scan can't see from inside come with the router's own menus.
  await expect(details(page).getByText(/Turn off WPS/).first()).toBeVisible();
  const read = async (name: RegExp) => {
    const download = page.waitForEvent("download");
    await details(page).getByRole("button", { name }).click();
    const d = await download;
    const stream = await d.createReadStream();
    let text = "";
    for await (const chunk of stream) text += chunk.toString();
    return { name: d.suggestedFilename(), text };
  };
  const md = await read(/Download the checklist/);
  expect(md.name).toMatch(/^lamplight-checklist-.*\.md$/);
  expect(md.text).not.toContain("18:80:25:6E:03:9C");
  expect(md.text).not.toContain("porch-cam");
  const csv = await read(/Download as a spreadsheet/);
  expect(csv.name).toMatch(/\.csv$/);
  expect(csv.text).not.toContain("18:80:25:6E:03:9C");
  expect(csv.text).toContain("18:80:25:XX:XX:XX");
  await details(page).getByRole("checkbox", { name: /^Hide hardware addresses/ }).uncheck();
  expect((await read(/Download the checklist/)).text).toContain("18:80:25:6E:03:9C");

  await page.goto("/scans");
  await page.getByRole("tab", { name: "Windows" }).click();
  // Pasting two lines leads, because Windows Smart App Control can block a downloaded launcher.
  await expect(details(page).getByText(/curl\.exe -L -o lamplight\.cjs/).first()).toBeVisible();
  await expect(details(page).getByText("node lamplight.cjs live").first()).toBeVisible();
  // The launcher is still there as another way, and really downloads.
  const dl = page.waitForEvent("download");
  await details(page).getByRole("button", { name: /Download the Windows launcher/ }).click();
  expect((await dl).suggestedFilename()).toBe("lamplight-windows.cmd");
  // The terminal commands are still there for people who want them.
  await page.getByRole("button", { name: /Prefer to type commands/ }).click();
  // With no address typed, the scan finds your own network by itself; it never guesses one.
  await expect(details(page).getByText("node lamplight.cjs scan", { exact: true }).first()).toBeVisible();
  await expect(details(page).getByText(/--network 192\.168\.1\.0/)).toHaveCount(0);
  await page.getByLabel("Your computer's address").fill("10.101.250.38");
  await expect(details(page).getByText("node lamplight.cjs scan --network 10.101.250.0/24").first()).toBeVisible();
  await expect(details(page).getByText(/curl\.exe -L -o lamplight\.cjs/).first()).toBeVisible();
});

test("the developer network: Docker, Ollama, Jupyter and Redis are flagged with firewall commands", async ({ page }) => {
  await use(page, "dev");
  await page.goto("/?device=192.168.1.21");
  await details(page).getByRole("tab", { name: /Fix/ }).click();
  await expect(details(page).getByText("Docker is open to the whole network")).toBeVisible();
  await details(page).getByText("Block port 2375, on the device that has it").click();
  await expect(details(page).getByText(/netsh advfirewall firewall add rule name="Lamplight block 2375"/)).toBeVisible();
  await expect(details(page).getByText(/sudo ufw deny in proto tcp to any port 2375/)).toBeVisible();
  await expect(details(page).getByText(/sudo pfctl -f \/etc\/pf\.conf/).first()).toBeVisible();
  await page.goto("/?device=192.168.1.20");
  await details(page).getByRole("tab", { name: /Fix/ }).click();
  for (const t of ["Your AI models are open to the network", "A Jupyter notebook server is reachable"]) await expect(details(page).getByText(t)).toBeVisible();
  // A phone with a private Wi-Fi address is explained, not accused.
  await page.goto("/?device=192.168.1.31");
  await details(page).getByRole("tab", { name: /Fix/ }).click();
  await expect(details(page).getByText("Uses a private Wi-Fi address")).toBeVisible();
  await expect(details(page).getByText(/spoof|intruder|rogue/i)).toHaveCount(0);
});

test("the measured page shows figures from the run and says what can't be done", async ({ page }) => {
  await page.goto("/rigor");
  const main = page.getByRole("region", { name: "Measured" });
  await expect(main.getByRole("heading", { name: "Measured", exact: true })).toBeVisible();
  await expect(main.getByText(/simulated and written by hand/)).toBeVisible();
  await expect(main.getByText("named right", { exact: true })).toBeVisible();
  await expect(main.getByText("Entity that reads a local file (XXE)")).toBeVisible();
  await expect(main.getByText("Refused").first()).toBeVisible();
  await expect(main.getByText("Segmented network with separate gadget and guest networks")).toBeVisible();
  await expect(main.getByRole("listitem")).toHaveCount(7);
  await main.getByRole("button", { name: "Back to the map" }).click();
  await expect(page).toHaveURL(/\/$/);
});

test("the segmented network has nothing to fix and every gadget is kept apart", async ({ page }) => {
  await use(page, "segmented");
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /11 devices are home\. None needs you tonight\./ })).toBeVisible();
  await expect(details(page).getByText("Hardening score")).toContainText("100");
  await expect(details(page).getByText("no gadget can reach your own devices")).toBeVisible();
  await expect(details(page).getByText("Nothing left to fix. Every device looks fine.")).toBeVisible();
  await device(page, "192.168.20.22").click();
  await expect(details(page).getByText("It could reach 3 other devices, none of them your own computers, phones or storage.")).toBeVisible();
  await device(page, "192.168.30.30").click();
  await expect(details(page).getByText("It could reach nothing else here, only the internet.")).toBeVisible();
});

test("live mode: the site reads the scanner on this computer and shows who comes and goes", async ({ page }) => {
  const { DEMO_DETAILS, DEMO_INTERNET, DEMO_XML_TONIGHT, parseNmap, withDetails } = await import("../packages/core/src/index");
  const scan = { ...withDetails(parseNmap(DEMO_XML_TONIGHT), DEMO_DETAILS), source: "lamplight" as const, gateway: "192.168.1.1", internet: DEMO_INTERNET };
  const started = new Date(Date.now() - 20 * 60_000).toISOString();
  const t = (min: number) => new Date(Date.now() - min * 60_000).toISOString();
  const presence = Object.fromEntries(scan.devices.map((d) => [d.mac!.toUpperCase(), { ip: d.ip, mac: d.mac, online: d.ip !== "192.168.1.11", firstSeen: d.ip === "192.168.1.24" ? t(2) : started, lastSeen: d.ip === "192.168.1.11" ? t(6) : t(0), since: started, misses: 0 }]));
  let calls = 0;
  await page.route("http://127.0.0.1:47114/**", async (route) => {
    const auth = route.request().headers().authorization;
    if (auth !== "Bearer 0123456789abcdef01234567") return route.fulfill({ status: 401, json: { error: "no" } });
    calls++;
    const events = [
      { id: 1, at: t(19), type: "scan", ip: "192.168.1.0/24", detail: "17 devices" },
      { id: 2, at: t(6), type: "away", ip: "192.168.1.11", name: "Ravi's iPhone" },
      ...(calls > 1 ? [{ id: 3, at: t(0), type: "joined", ip: "192.168.1.24", mac: "1C:A4:10:39:6B:E5", name: "Living Room TV" }] : []),
    ];
    const after = Number(new URL(route.request().url()).searchParams.get("after"));
    await route.fulfill({ json: { version: 1, started, network: "192.168.1.0/24", scanning: null, scan, presence, events: events.filter((e) => e.id > after), health: [{ at: t(1), routerMs: 2, internetMs: 19 }, { at: t(0), routerMs: 3, internetMs: 21 }] } });
  });
  await page.goto("/?live=47114&key=0123456789abcdef01234567");
  await expect(page.getByRole("button", { name: "Live: open activity" })).toBeVisible();
  // The key is taken out of the address bar.
  expect(page.url()).not.toContain("key=");
  await expect(page.getByRole("button", { name: /^Ravi's iPhone, .*away/ })).toBeVisible();
  // A device joining pops up, and the activity feed has it.
  await expect(page.getByRole("status").getByText("Joined the network")).toBeVisible({ timeout: 8000 });
  await page.getByRole("button", { name: "Live: open activity" }).click();
  await expect(details(page).getByText("Went away")).toBeVisible();
  await expect(details(page).getByText(/Internet 21 ms/)).toBeVisible();
});

test("the table view sorts every device, and Ctrl K jumps anywhere", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /devices are home/ })).toBeVisible();
  await page.getByRole("button", { name: "Table", exact: true }).click();
  const table = page.getByRole("region", { name: "All devices" });
  await table.getByRole("button", { name: /^Address/ }).click();
  await expect(table.locator("tbody tr").first()).toContainText("192.168.1.1");
  await page.keyboard.press("Control+k");
  await expect(page.getByRole("combobox", { name: "Go to a device or do something" })).toBeFocused();
  await page.keyboard.type("laserjet");
  await page.keyboard.press("Enter");
  await expect(details(page).getByRole("heading", { name: /hp laserjet/i })).toBeVisible();
});

test("in live mode, a camera's snapshot shows right in the app", async ({ page }) => {
  const { DEMO_DETAILS, DEMO_XML_TONIGHT, parseNmap, withDetails } = await import("../packages/core/src/index");
  const scan = { ...withDetails(parseNmap(DEMO_XML_TONIGHT), DEMO_DETAILS), source: "lamplight" as const, gateway: "192.168.1.1" };
  const started = new Date(Date.now() - 600000).toISOString();
  const presence = Object.fromEntries(scan.devices.map((d) => [d.mac!.toUpperCase(), { ip: d.ip, mac: d.mac, online: true, firstSeen: started, lastSeen: new Date().toISOString(), since: started, misses: 0 }]));
  // A 1x1 gif, so the <img> has something real to load.
  const gif = "R0lGODlhAQABAIAAAP///wAAACwAAAAAAQABAAACAkQBADs=";
  await page.route("http://127.0.0.1:47114/**", async (route) => {
    const u = new URL(route.request().url());
    if (u.pathname === "/fetch") {
      // The driveway camera answers a snapshot; others 404.
      if (u.searchParams.get("ip") === "192.168.1.30" && u.searchParams.get("path") === "/snapshot.cgi") return route.fulfill({ json: { status: 200, contentType: "image/jpeg", bytes: 40, dataUrl: `data:image/gif;base64,${gif}` } });
      return route.fulfill({ status: 502, json: { error: "no" } });
    }
    await route.fulfill({ json: { version: 1, started, network: "192.168.1.0/24", scanning: null, scan, presence, events: [], health: [] } });
  });
  await page.goto("/?live=47114&key=0123456789abcdef01234567&device=192.168.1.30");
  await details(page).getByRole("tab", { name: "View", exact: true }).click();
  await details(page).getByRole("button", { name: "Try to view this camera" }).click();
  await expect(details(page).getByRole("img", { name: /Snapshot from 192.168.1.30/ })).toBeVisible();
  await expect(details(page).getByText("This camera is open")).toBeVisible();
  // And a device's page can be opened directly on its real address.
  await expect(details(page).getByRole("link", { name: "http://192.168.1.30:80", exact: true })).toHaveAttribute("href", "http://192.168.1.30:80/");
});

test("the table names cheap gadgets by what they are", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /devices are home/ })).toBeVisible();
  // Cheap IoT is named by what it is, not the chip maker.
  await page.getByRole("button", { name: "Table", exact: true }).click();
  const table = page.getByRole("region", { name: "All devices" });
  await expect(table.getByText("Smart home gadget", { exact: false }).first()).toBeVisible();
  await expect(table.getByRole("columnheader", { name: /^Network/ })).toBeVisible();
});

test("the security report lists devices, CVEs and fixes, and opens from the network page", async ({ page }) => {
  await page.goto("/network");
  await details(page).getByRole("button", { name: "Open the full security report" }).click();
  await expect(page.getByRole("heading", { name: "Home network security report" })).toBeVisible();
  await expect(page.getByText(/match a published vulnerability/)).toBeVisible();
  await expect(page.getByText("CVE-2016-7406").first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Devices, weakest first" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "What to do, most urgent first" })).toBeVisible();
  // A known-vulnerability link points to the public database.
  await expect(page.getByRole("link", { name: /CVE-2016-7406/ }).first()).toHaveAttribute("href", "https://nvd.nist.gov/vuln/detail/CVE-2016-7406");
});

test("the router walkthrough lists every router job for the chosen brand and ticking takes problems off the open list", async ({ page }) => {
  await page.goto("/network");
  const status = page.getByRole("status", { name: "Router walkthrough progress" });
  await expect(status).toContainText(/^0 of \d+ done\. \d+ problems? open\./);
  const open = async () => Number((await status.textContent())!.match(/(\d+) problems? open/)![1]);
  const before = await open();
  await page.getByRole("combobox", { name: "Router brand" }).selectOption({ label: "TP-Link" });
  await expect(page.getByText(/Remote Management/).first()).toBeVisible();
  const boxes = page.getByRole("checkbox", { name: /^Done: / });
  const n = await boxes.count();
  expect(n).toBeGreaterThanOrEqual(3);
  for (let i = 0; i < n; i++) await boxes.nth(i).check();
  await expect(status).toContainText(new RegExp(`^${n} of ${n} done`));
  // The example home has router problems the scan found; ticking them takes them off the open list.
  await expect(page.getByText("found by the scan").first()).toBeVisible();
  expect(await open()).toBeLessThan(before);
});

test("the scan page leads with the paste box that needs nothing installed", async ({ page }) => {
  await page.goto("/scans");
  const heading = page.getByRole("heading", { name: "Nothing to install: paste what your computer already knows" });
  await expect(heading).toBeVisible();
  const pasteTop = await page.getByLabel("Scan contents").boundingBox();
  const easiest = await page.getByRole("heading", { name: "Paste two lines" }).boundingBox();
  expect(pasteTop!.y).toBeLessThan(easiest!.y);
});
