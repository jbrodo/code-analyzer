import { useState } from "react";
import { Link } from "react-router";

import type { Schemas } from "@/api/client";
import { useClient } from "@/auth/session";
import { LEVELS, LEVEL_LABEL } from "@/lib/format";
import type { Level } from "@/lib/format";
import { useResource } from "@/lib/useResource";
import { ErrorBlock, plural } from "./OverviewPage";

type Trend = Schemas["Trend"];
type Point = Schemas["TrendPoint"];
type Change = Schemas["LevelChange"];
type Weeks = 4 | 12;

const WEEKS_WORD: Record<Weeks, string> = { 4: "quattro", 12: "dodici" };
const MEASURE: Record<Schemas["MeasureChangeKind"], string> = {
  strumento_aggiunto: "strumento aggiunto",
  strumento_tolto: "strumento tolto",
  strumento_fallito: "strumento fallito",
  configurazione_livelli: "configurazione dei livelli cambiata",
};
const AGE: Record<Schemas["AgeBucket"]["age"], string> = {
  fino_a_7_giorni: "Fino a 7 giorni",
  da_8_a_30_giorni: "8–30 giorni",
  da_31_a_90_giorni: "31–90 giorni",
  oltre_90_giorni: "Oltre 90 giorni",
};
const MINUS = "−";

const shortDate = new Intl.DateTimeFormat("it", { day: "numeric", month: "short", timeZone: "UTC" });

/** Il giorno che chiude il punto: la domenica per le settimane chiuse (il punto è lunedì alle 00:00), oggi per l'ultimo. */
export function pointDay(point: Point, last: boolean): string {
  const at = new Date(point.at);
  return shortDate.format(last ? at : new Date(at.getTime() - 1));
}

export const signed = (n: number) => (n > 0 ? `+${String(n)}` : n < 0 ? `${MINUS}${String(-n)}` : "0");

function DirectionWord({ change }: { change: Change }) {
  const word = { migliora: "Migliora", peggiora: "Peggiora", stabile: "Stabile" }[change.direction];
  const className = { migliora: "trend-better", peggiora: "trend-worse", stabile: "muted" }[change.direction];
  return (
    <span className={className}>
      {word}
      {change.change !== 0 && `, ${signed(change.change)}`}
    </span>
  );
}

const VERB: Record<Change["direction"], [string, string]> = {
  migliora: ["migliorano", "trend-better"],
  peggiora: ["peggiorano", "trend-worse"],
  stabile: ["restano stabili", ""],
};

/** La frase che dice dove vanno gli aperti e dove vanno i critici, anche se in direzioni opposte. */
export function Sentence({ data }: { data: Trend }) {
  const total = data.changes.find((c) => c.level === "totale");
  const critical = data.changes.find((c) => c.level === "critico");
  if (total === undefined || critical === undefined) return null;
  const [verb, tone] = VERB[total.direction];
  const [cverb, ctone] = VERB[critical.direction];
  return (
    <p className="trend-sentence">
      I finding aperti <strong className={tone}>{verb}</strong>: {total.end}, erano {total.start}{" "}
      {WEEKS_WORD[data.weeks]} settimane fa.{" "}
      {critical.start === 0 && critical.end === 0 ? (
        "Nessun critico, né allora né ora."
      ) : (
        <>
          I critici <strong className={ctone}>{cverb}</strong>: da {critical.start} a {critical.end}.
        </>
      )}
    </p>
  );
}

function LevelLine({ data, level }: { data: Trend; level: Level }) {
  const values = data.points.map((p) => p.open.by_level[level]);
  const change = data.changes.find((c) => c.level === level);
  const max = Math.max(...values, 1);
  const last = values.length - 1;
  const x = (i: number) => (last === 0 ? 100 : (i / last) * 100);
  const y = (v: number) => 100 - (v / max) * 100;
  const first = data.points[0];
  const end = data.points[last];
  if (first === undefined || end === undefined || change === undefined) return null;
  const label = `${LEVEL_LABEL[level]}: da ${String(change.start)} a ${String(change.end)} aperti in ${String(data.weeks)} settimane`;
  return (
    <div className="trend-level">
      <h3>{LEVEL_LABEL[level]}</h3>
      <div className="trend-figure">
        <span className="trend-big">{change.end}</span>
        <DirectionWord change={change} />
      </div>
      <div className="trend-plot" role="img" aria-label={label}>
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
          <polyline
            points={values.map((v, i) => `${x(i).toFixed(2)},${y(v).toFixed(2)}`).join(" ")}
            fill="none"
            stroke="var(--color-accent)"
            strokeWidth="2"
            strokeLinejoin="round"
            vectorEffect="non-scaling-stroke"
          />
        </svg>
        <span className="trend-end" style={{ left: "100%", top: `${y(values[last] ?? 0).toFixed(2)}%` }} />
        {data.points.map((point, i) => (
          <div key={point.at} className="trend-hit" style={{ left: `${(x(i) - 50 / Math.max(last, 1)).toFixed(2)}%`, width: `${(100 / Math.max(last, 1)).toFixed(2)}%` }}>
            <span className="trend-tip" style={i < last / 2 ? { left: 0 } : { right: 0 }}>
              {pointDay(point, i === last)}: {plural(point.open.by_level[level], "aperto", "aperti")}
            </span>
          </div>
        ))}
      </div>
      <div className="trend-axis" aria-hidden="true">
        <span>{pointDay(first, false)}: {first.open.by_level[level]}</span>
        <span>{pointDay(end, true)}</span>
      </div>
    </div>
  );
}

function Flows({ data }: { data: Trend }) {
  const weeks = data.points.slice(1);
  const flows = weeks.map((p) => p.flows ?? { new: 0, reentered: 0, closed: 0 });
  const max = Math.max(...flows.map((f) => Math.max(f.new + f.reentered, f.closed)), 1);
  const sum = (key: "new" | "reentered" | "closed") => flows.reduce((n, f) => n + f[key], 0);
  const width = 100 / Math.max(weeks.length, 1);
  const lastIndex = weeks.length - 1;
  const changed = weeks.filter((p) => p.measure_changes.length > 0);
  return (
    <div className="trend-panel">
      <h3>Nuovi e chiusi ogni settimana</h3>
      <p className="trend-keys">
        <span className="trend-key"><i className="key-up" aria-hidden="true" />{plural(sum("new"), "nuovo", "nuovi")}</span>
        <span className="trend-key"><i className="key-again" aria-hidden="true" />{plural(sum("reentered"), "rientrato", "rientrati")}</span>
        <span className="trend-key"><i className="key-down" aria-hidden="true" />{plural(sum("closed"), "chiuso", "chiusi")}</span>
      </p>
      <div
        className="trend-plot trend-flows"
        role="img"
        aria-label={`${plural(sum("new"), "nuovo", "nuovi")}, ${plural(sum("reentered"), "rientrato", "rientrati")} e ${plural(sum("closed"), "chiuso", "chiusi")} in ${String(data.weeks)} settimane`}
      >
        {weeks.map((point, i) => {
          const f = flows[i] ?? { new: 0, reentered: 0, closed: 0 };
          const pct = (n: number) => `${((n / max) * 48).toFixed(2)}%`;
          return (
            <div key={point.at} className="trend-hit" style={{ left: `${(i * width).toFixed(2)}%`, width: `${width.toFixed(2)}%` }}>
              <span className="trend-bar up" style={{ bottom: "calc(52% + 1px)", height: pct(f.new) }} />
              <span className="trend-bar again" style={{ bottom: `calc(52% + ${pct(f.new)} + 3px)`, height: pct(f.reentered) }} />
              <span className="trend-bar down" style={{ top: "calc(48% + 1px)", height: pct(f.closed) }} />
              {point.measure_changes.length > 0 && <span className="trend-flag" aria-hidden="true">!</span>}
              <span className="trend-tip" style={i < lastIndex / 2 ? { left: 0 } : { right: 0 }}>
                Settimana al {pointDay(point, i === lastIndex)}: {plural(f.new, "nuovo", "nuovi")}, {plural(f.reentered, "rientrato", "rientrati")}, {plural(f.closed, "chiuso", "chiusi")}
              </span>
            </div>
          );
        })}
      </div>
      <p className="muted small">
        Chiusi: risolti, accettati o falsi positivi. Rientrati: già visti, tornati aperti.
      </p>
      {changed.length > 0 && (
        <div className="trend-measure">
          <p><strong>Cambi di misura</strong>: muovono i numeri senza che il codice cambi.</p>
          <ul>
            {changed.map((point) => (
              <li key={point.at}>
                Settimana al {pointDay(point, point === data.points.at(-1))}:{" "}
                {point.measure_changes
                  .map((c) => `${c.repository.name}, ${MEASURE[c.kind]}${c.tools.length > 0 ? ` (${c.tools.join(", ")})` : ""}`)
                  .join("; ")}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function ByRepository({ data }: { data: Trend }) {
  const rows = data.repositories.map((r) => ({ ...r, change: r.end.total - r.start.total }));
  const max = Math.max(...rows.map((r) => Math.abs(r.change)), 1);
  return (
    <div className="trend-panel">
      <h3>Variazione per repository</h3>
      <ul className="trend-rows">
        {rows.map((r) => (
          <li key={r.repository.id} className="trend-row">
            <Link to={`/r/${r.repository.id}/panoramica`} className="trend-name" title={r.repository.name}>
              {r.repository.name}
            </Link>
            <span className="trend-track diverging" aria-hidden="true">
              {r.change !== 0 && (
                <span
                  className={`trend-hbar ${r.change > 0 ? "up" : "down"}`}
                  style={{ width: `${((Math.abs(r.change) / max) * 49).toFixed(1)}%` }}
                />
              )}
            </span>
            <span className="trend-value">{signed(r.change)}</span>
            <span className="visually-hidden">: da {r.start.total} a {r.end.total} aperti</span>
          </li>
        ))}
      </ul>
      {data.repositories_truncated && <p className="muted small">Sono elencati i primi {rows.length}; i grafici li comprendono tutti.</p>}
      <p className="muted small">A destra chi peggiora, a sinistra chi migliora.</p>
    </div>
  );
}

function Age({ data }: { data: Trend }) {
  const total = data.age.reduce((n, a) => n + a.counts.total, 0);
  const max = Math.max(...data.age.map((a) => a.counts.total), 1);
  return (
    <div className="trend-panel">
      <h3>Da quanto sono aperti, oggi</h3>
      <ul className="trend-rows">
        {data.age.map((a) => (
          <li key={a.age} className="trend-row">
            <span className="trend-name">{AGE[a.age]}</span>
            <span className="trend-track" aria-hidden="true">
              <span className="trend-hbar plain" style={{ width: `${((a.counts.total / max) * 100).toFixed(1)}%` }} />
            </span>
            <span className="trend-value">{a.counts.total}</span>
            <span className="visually-hidden">
              : {total > 0 ? Math.round((a.counts.total / total) * 100) : 0}% dei {total} aperti
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function DataTable({ data }: { data: Trend }) {
  const last = data.points.length - 1;
  const rows = data.points.map((p, i) => ({ p, i })).reverse();
  return (
    <details className="trend-table">
      <summary>Vedi i dati in tabella</summary>
      <div className="counts-region">
        <table className="counts">
          <caption className="visually-hidden">Finding aperti a fine settimana, per livello, con nuovi, rientrati e chiusi</caption>
          <thead>
            <tr>
              <th scope="col">Settimana al</th>
              {LEVELS.map((level) => <th key={level} scope="col" className="num">{LEVEL_LABEL[level]}</th>)}
              <th scope="col" className="num">Aperti</th>
              <th scope="col" className="num">Nuovi</th>
              <th scope="col" className="num">Rientrati</th>
              <th scope="col" className="num">Chiusi</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ p, i }) => (
              <tr key={p.at}>
                <th scope="row">{pointDay(p, i === last)}</th>
                {LEVELS.map((level) => <td key={level} className="num">{p.open.by_level[level]}</td>)}
                <td className="num">{p.open.total}</td>
                <td className="num">{p.flows?.new ?? "—"}</td>
                <td className="num">{p.flows?.reentered ?? "—"}</td>
                <td className="num">{p.flows?.closed ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}

function Excluded({ data }: { data: Trend }) {
  if (data.excluded.length === 0) return null;
  return (
    <p className="muted small">
      Fuori dal confronto, senza una scansione all'inizio del periodo:{" "}
      {data.excluded.map((r, i) => (
        <span key={r.id}>
          {i > 0 ? ", " : ""}
          <Link to={`/r/${r.id}/panoramica`}>{r.name}</Link>
        </span>
      ))}
      {data.excluded_truncated ? " e altri" : ""}.
    </p>
  );
}

function Body({ data }: { data: Trend }) {
  if (data.points.length === 0) {
    return (
      <div className="state-text">
        <p>Serve almeno un'altra scansione per l'andamento.</p>
        <p className="muted">
          L'andamento confronta gli stessi repository dall'inizio del periodo: nessuno aveva una scansione{" "}
          {WEEKS_WORD[data.weeks]} settimane fa.
        </p>
        <Excluded data={data} />
      </div>
    );
  }
  const noLevel = data.points.some((p) => p.open.by_level.senza_livello > 0);
  return (
    <>
      <Sentence data={data} />
      <div className="trend-levels">
        {LEVELS.map((level) => <LevelLine key={level} data={data} level={level} />)}
      </div>
      <p className="muted small">
        Ogni livello ha la sua scala, che parte da zero.
        {noLevel && " Gli aperti comprendono anche finding senza livello, che non hanno un grafico."}
      </p>
      <div className="trend-panels">
        <Flows data={data} />
        <ByRepository data={data} />
        <Age data={data} />
      </div>
      <Excluded data={data} />
      <DataTable data={data} />
    </>
  );
}

/** Andamento (doc/ux/fase-2.md §7, punto 3): ha il suo stato, un errore qui non tocca il resto della pagina. */
export function TrendSection() {
  const client = useClient();
  const [weeks, setWeeks] = useState<Weeks>(4);
  const [trend, reload] = useResource((signal) => client.trend(weeks, signal), [weeks]);
  return (
    <section aria-labelledby="trend" className="overview-section trend" aria-busy={trend.status === "loading"}>
      <div className="trend-head">
        <h2 id="trend">Andamento</h2>
        <div role="group" aria-label="Periodo" className="trend-period">
          {([4, 12] as const).map((w) => (
            <button key={w} type="button" className="trend-period-button" aria-pressed={weeks === w} onClick={() => { setWeeks(w); }}>
              {w} settimane
            </button>
          ))}
        </div>
      </div>
      {trend.status === "loading" && <div className="skeleton-block" aria-hidden="true" />}
      {trend.status === "error" && <ErrorBlock error={trend.error} retry={reload} what="Andamento" />}
      {trend.status === "ready" && <Body data={trend.data} />}
    </section>
  );
}
