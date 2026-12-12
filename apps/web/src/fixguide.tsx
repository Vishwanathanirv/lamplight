import { useState } from "react";
import { BRANDS, brandOf, firewall, routerSteps, topicOf, TOPIC_NAME, UNSEEN, type Brand, type Issue, type Topic } from "@lamplight/core";
import type { DeviceReport } from "@lamplight/core";
import { issueKey, keyOf, toggleDone, useDone, useHardening, useHome, useZones } from "./lib";

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [ok, setOk] = useState(false);
  return (
    <button
      className="rounded-full bg-[color-mix(in_oklab,var(--ink)_9%,transparent)] px-3 py-1 text-[12.5px] font-semibold hover:text-accent"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setOk(true);
          setTimeout(() => setOk(false), 1300);
        } catch {
          /* clipboard blocked */
        }
      }}
    >
      {ok ? "Copied" : label}
    </button>
  );
}

/** The steps for one router job, for the brand of router the scan found, with a way to pick another. */
export function RouterChecklist({ topic, open = false }: { topic: Topic; open?: boolean }) {
  const { report } = useHome();
  const router = report.devices.find((d) => d.kind === "router");
  const [brand, setBrand] = useState<Brand>(() => (router ? brandOf(router) : "other"));
  const name = BRANDS.find((b) => b.id === brand)!.name;
  return (
    <details className="mt-2 rounded-xl border border-line bg-panel-2 px-3 py-2" open={open}>
      <summary className="cursor-pointer text-[13.5px] font-semibold">{TOPIC_NAME[topic]}: {name}</summary>
      <label className="mt-2 block text-[12.5px] font-semibold text-muted">
        Your router
        <select className="field mt-1 py-1 text-[14px] font-normal text-ink" value={brand} onChange={(e) => setBrand(e.target.value as Brand)}>
          {BRANDS.map((b) => (
            <option key={b.id} value={b.id}>
              {b.name}
            </option>
          ))}
        </select>
      </label>
      <ol className="mt-2 list-decimal space-y-1 pl-5 text-[14px] leading-relaxed">
        {routerSteps(brand, topic).map((s) => (
          <li key={s}>{s}</li>
        ))}
      </ol>
    </details>
  );
}

/** Problems that live on a computer and can be blocked with its own firewall. */
const FIREWALL_IDS = new Set(["docker-api", "ollama", "jupyter", "ssh-computer", "database", "vnc", "rdp", "ftp", "adb"]);

export function FirewallCommands({ port }: { port: number }) {
  const f = firewall(port);
  if (!f) return null;
  const rows: [string, string][] = [
    ["Windows (run as administrator)", f.win],
    ["Linux with ufw", f.ufw],
    ["Linux with nftables", f.nft],
    ["Mac with pf (macOS updates can reset this file)", f.pf],
  ];
  return (
    <details className="mt-2 rounded-xl border border-line bg-panel-2 px-3 py-2">
      <summary className="cursor-pointer text-[13.5px] font-semibold">Block port {port}, on the device that has it</summary>
      <p className="mt-2 text-[13px] font-semibold text-warn">Don't lock yourself out. If you reach this computer over SSH or remote desktop, make sure that is not the port you block.</p>
      <p className="mt-1 text-[13px] text-muted">Run these on the device that shows this problem, not on the one you are reading this on. For a printer, camera or storage box, use its own settings instead. These stop other devices reaching the port. The program still works on the computer itself. They have not been run on your computer. Linux and Mac need sudo; Windows needs an administrator prompt.</p>
      {rows.map(([t, cmd]) => (
        <div key={t} className="mt-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[12.5px] font-semibold text-muted">{t}</span>
            <CopyButton text={cmd} />
          </div>
          <pre className="mt-1 overflow-x-auto whitespace-pre rounded-lg bg-bg px-2.5 py-2 font-mono text-[12px] leading-relaxed">{cmd}</pre>
        </div>
      ))}
    </details>
  );
}

/** What goes under an issue's own steps: the router's menus and the computer's firewall commands. */
export function Extras({ issue }: { issue: Issue }) {
  const topic = topicOf(issue.id);
  return (
    <>
      {topic && <RouterChecklist topic={topic} />}
      {issue.port && FIREWALL_IDS.has(issue.id) && <FirewallCommands port={issue.port} />}
    </>
  );
}

/**
 * Every router job in one place, for the brand picked. A tick on a job the scan found takes it off the
 * list and moves the score; the jobs a scan can't see from inside are ticked for your own record.
 */
export function RouterWalkthrough({ router }: { router: DeviceReport }) {
  const { report } = useHome();
  const done = useDone();
  const { zones } = useZones(report.devices);
  const hard = useHardening(report, zones);
  const [brand, setBrand] = useState<Brand>(() => brandOf(router));
  const rk = keyOf(router);
  const found = new Map<Topic, { key: string; issue: Issue }[]>();
  for (const [k, list] of [
    [rk, router.issues],
    [undefined, report.network],
  ] as const)
    for (const i of list) {
      const t = topicOf(i.id);
      if (t && i.severity !== "info") found.set(t, [...(found.get(t) ?? []), { key: issueKey(k, i), issue: i }]);
    }
  const jobs: { topic: Topic; keys: string[]; seen: boolean }[] = [
    ...[...found].map(([topic, l]) => ({ topic, keys: l.map((x) => x.key), seen: true })),
    ...UNSEEN.filter((t) => !found.has(t)).map((topic) => ({ topic, keys: [issueKey(rk, { id: `unseen-${topic}` })], seen: false })),
  ];
  const tick = (keys: string[], target: boolean) => keys.forEach((k) => !!done[k] !== target && toggleDone(k));
  const finished = jobs.filter((j) => j.keys.every((k) => !!done[k])).length;
  return (
    <div>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <label className="block text-[12.5px] font-semibold text-muted">
          Your router
          <select className="field mt-1 block py-1 text-[14px] font-normal text-ink" value={brand} onChange={(e) => setBrand(e.target.value as Brand)} aria-label="Router brand">
            {BRANDS.map((b) => (
              <option key={b.id} value={b.id}>
                {b.name}
              </option>
            ))}
          </select>
        </label>
        <p className="text-[13.5px] text-muted" role="status" aria-label="Router walkthrough progress">
          {finished} of {jobs.length} done. <b className="text-ink tabular-nums">{hard.open}</b> {hard.open === 1 ? "problem" : "problems"} open.
        </p>
      </div>
      <ol className="mt-3 space-y-2">
        {jobs.map((j) => {
          const on = j.keys.every((k) => !!done[k]);
          return (
            <li key={j.topic} className="rounded-xl border border-line bg-panel-2 px-3 py-2">
              <label className="flex cursor-pointer items-start gap-2.5">
                <input type="checkbox" className="mt-1" checked={on} onChange={() => tick(j.keys, !on)} aria-label={`Done: ${TOPIC_NAME[j.topic]}`} />
                <span className="min-w-0">
                  <span className={`text-[14px] font-semibold ${on ? "text-muted line-through" : ""}`}>{TOPIC_NAME[j.topic]}</span>
                  <span className="ml-2 text-[12.5px] text-muted">{j.seen ? "found by the scan" : "a scan can't see this; tick for your own record"}</span>
                </span>
              </label>
              {!on && (
                <ol className="mt-2 list-decimal space-y-1 pl-9 text-[14px] leading-relaxed">
                  {routerSteps(brand, j.topic).map((s) => (
                    <li key={s}>{s}</li>
                  ))}
                </ol>
              )}
            </li>
          );
        })}
      </ol>
    </div>
  );
}
