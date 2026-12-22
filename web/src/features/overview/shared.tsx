import type { ApiError } from "@/api/client";

/** Condivisi dalle pagine della panoramica e dall'andamento, senza importarsi a vicenda. */
export const plural = (n: number, one: string, many: string) => `${String(n)} ${n === 1 ? one : many}`;

export function ErrorBlock({ error, retry, what }: { error: ApiError; retry: () => void; what: string }) {
  return (
    <div role="alert" className="state-text">
      <h2>{what}: richiesta non riuscita</h2>
      <p className="muted">
        Codice: <code>{error.code}</code>
      </p>
      <button type="button" className="button" onClick={retry}>Riprova</button>
    </div>
  );
}
