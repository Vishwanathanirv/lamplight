import { useNavigate } from "react-router";
import data from "./rigor.json";

const pct = (n: number) => `${(n * 100).toFixed(1)}%`;
const KIND: Record<string, string> = { router: "Router", computer: "Computer", phone: "Phone or tablet", tv: "TV or streaming box", speaker: "Smart speaker", camera: "Camera or doorbell", printer: "Printer", nas: "Network storage", console: "Games console", smart: "Smart home gadget" };

function Block({ title, note, children }: { title: string; note?: string; children: React.ReactNode }) {
  return (
    <section className="mt-12">
      <h2 className="text-[1.2rem] font-bold">{title}</h2>
      {note && <p className="mt-1 max-w-xl text-[14px] leading-relaxed text-muted">{note}</p>}
      <div className="mt-4">{children}</div>
    </section>
  );
}

const Th = ({ children, right }: { children: React.ReactNode; right?: boolean }) => <th className={`pb-2 text-[12.5px] font-semibold text-faint ${right ? "text-right" : "text-left"}`}>{children}</th>;
const Td = ({ children, right }: { children: React.ReactNode; right?: boolean }) => <td className={`border-t border-line py-2 text-[14px] tabular-nums ${right ? "text-right" : ""}`}>{children}</td>;

export function RigorPage() {
  const navigate = useNavigate();
  const f = data.fingerprint;
  return (
    <div className="scroll-y fixed inset-0 z-50 bg-bg" role="region" aria-label="Measured">
      <div className="mx-auto max-w-3xl px-5 pb-24 pt-8">
        <button className="text-[13.5px] font-semibold text-accent" onClick={() => navigate("/")}>
          Back to the map
        </button>
        <h1 className="mt-5 text-[2rem] font-bold leading-tight tracking-[-0.01em]">Measured</h1>
        <p className="mt-2 max-w-xl text-[15px] leading-relaxed text-muted">
          Every figure here comes from one run of <span className="font-mono text-[13px]">npm run rigor</span>. The devices and networks are simulated and written by hand, so these figures show how Lamplight handles clear cases. They are not a promise about your home.
        </p>

        <Block title="Naming devices" note={`${data.profiles.total} simulated device profiles across ${data.profiles.kinds} types, each judged against what the device really is.`}>
          <dl className="grid grid-cols-2 gap-x-6 gap-y-5 sm:grid-cols-4">
            {[
              [pct(f.full.accuracy), `${f.full.right} of ${f.full.total} named right`],
              [pct(f.noName.accuracy), "with the device's own name removed"],
              [`${f.privateAddress.correctWithName} of ${f.privateAddress.devices}`, "private-address devices named right"],
              [String(f.privateAddress.warned), "private-address devices warned about"],
            ].map(([v, l]) => (
              <div key={l}>
                <dd className="text-[1.7rem] font-bold tabular-nums">{v}</dd>
                <dt className="text-[13px] text-muted">{l}</dt>
              </div>
            ))}
          </dl>
          <table className="mt-6 w-full">
            <thead>
              <tr>
                <Th>Type</Th>
                <Th right>Profiles</Th>
                <Th right>Found</Th>
                <Th right>Right when it says it</Th>
              </tr>
            </thead>
            <tbody>
              {f.full.per.map((k) => (
                <tr key={k.kind}>
                  <Td>{KIND[k.kind]}</Td>
                  <Td right>{k.profiles}</Td>
                  <Td right>{pct(k.recall)}</Td>
                  <Td right>{pct(k.precision)}</Td>
                </tr>
              ))}
            </tbody>
          </table>
          {f.full.wrong.length > 0 && (
            <p className="mt-3 text-[14px] text-muted">
              Missed: {f.full.wrong.map((w) => `${w.name} (called ${KIND[w.said]?.toLowerCase() ?? w.said}, is ${KIND[w.truth].toLowerCase()})`).join("; ")}.
            </p>
          )}
        </Block>

        <Block title="Files that aren't scans" note="Each is refused before anything in it is read. The limit is 5 ms.">
          <table className="w-full">
            <thead>
              <tr>
                <Th>File</Th>
                <Th>Result</Th>
                <Th right>Median time</Th>
              </tr>
            </thead>
            <tbody>
              {data.hostile.map((h) => (
                <tr key={h.name}>
                  <Td>{h.name}</Td>
                  <Td>
                    <span className={h.refused ? "text-ok" : "text-risk"}>{h.refused ? "Refused" : "Read"}</span>
                  </Td>
                  <Td right>{h.ms} ms</Td>
                </tr>
              ))}
            </tbody>
          </table>
        </Block>

        <Block title="Reading scans" note="Median of 9 runs in Node. Browsers differ.">
          <table className="w-full">
            <thead>
              <tr>
                <Th>Devices</Th>
                <Th right>nmap XML</Th>
                <Th right>Time</Th>
                <Th right>Speed</Th>
                <Th right>Scan JSON</Th>
                <Th right>Time</Th>
              </tr>
            </thead>
            <tbody>
              {data.speed.map((s) => (
                <tr key={s.hosts}>
                  <Td>{s.hosts.toLocaleString()}</Td>
                  <Td right>{s.xmlKB.toLocaleString()} KB</Td>
                  <Td right>{s.xmlMs} ms</Td>
                  <Td right>{s.xmlMBs} MB/s</Td>
                  <Td right>{s.jsonKB.toLocaleString()} KB</Td>
                  <Td right>{s.jsonMs} ms</Td>
                </tr>
              ))}
            </tbody>
          </table>
        </Block>

        <Block title="Hardened networks" note="Networks with nothing wrong. Anything flagged would be a false alarm.">
          <table className="w-full">
            <thead>
              <tr>
                <Th>Network</Th>
                <Th right>Devices</Th>
                <Th right>Flagged</Th>
              </tr>
            </thead>
            <tbody>
              {data.falseAlarms.map((n) => (
                <tr key={n.name}>
                  <Td>{n.name}</Td>
                  <Td right>{n.devices}</Td>
                  <Td right>{n.flagged}</Td>
                </tr>
              ))}
            </tbody>
          </table>
        </Block>

        <Block title="Planted problems" note="Problems the author put into the flat and developer networks. The author also wrote the checks, so this shows the checks fire on their own examples.">
          <table className="w-full">
            <thead>
              <tr>
                <Th>Network</Th>
                <Th right>Planted</Th>
                <Th right>Found</Th>
              </tr>
            </thead>
            <tbody>
              {data.planted.map((p) => (
                <tr key={p.network}>
                  <Td>{p.network}</Td>
                  <Td right>{p.expected}</Td>
                  <Td right>{p.found}</Td>
                </tr>
              ))}
            </tbody>
          </table>
        </Block>

        <Block title="What it can't do">
          <ol className="space-y-5">
            {data.limits.map((l) => (
              <li key={l.title}>
                <div className="font-semibold">{l.title}</div>
                <p className="mt-0.5 max-w-xl text-[14px] leading-relaxed text-muted">{l.text}</p>
                <p className="mt-1 text-[13px]" style={{ color: l.checked ? (l.ok ? "var(--ok)" : "var(--risk)") : "var(--faint)" }}>
                  {l.checked ? `${l.ok ? "Checked on this run" : "Check failed on this run"}: ${l.how}` : "Can't be tested from inside a scan."}
                </p>
              </li>
            ))}
          </ol>
        </Block>
      </div>
    </div>
  );
}
