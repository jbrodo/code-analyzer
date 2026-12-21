import { useEffect } from "react";

import { LevelBadge } from "@/components/LevelBadge";

/** Ingresso (`/` senza sessione, doc/ux/fase-2.md §7): che cosa fa il prodotto, e l'accesso.
 *
 * L'esempio è scritto qui, non viene dal server: nessun codice sorgente, che il server non ha.
 */
export function Welcome({ onSignIn, ended }: { onSignIn: () => void; ended: boolean }) {
  useEffect(() => {
    document.title = "Code Analyzer";
  }, []);
  return (
    <div className="welcome">
      <main id="contenuto" className="welcome-main">
        <p className="welcome-brand">Code Analyzer</p>
        <div className="welcome-copy">
          {ended && (
            <p className="banner" role="status">
              Sessione chiusa.
            </p>
          )}
          <h1>Che cosa correggere, e come</h1>
          <p className="welcome-lead">I problemi dei tuoi repository in una lista sola, ordinata per livello.</p>
          <button type="button" className="button button-primary button-large" onClick={onSignIn}>
            Accedi
          </button>
          <p className="muted">Si apre il login della tua organizzazione.</p>
        </div>
      </main>
      <aside className="welcome-example" aria-label="Esempio di finding">
        <div className="example-card">
          <div className="example-head">
            <LevelBadge level="critico" />
            <span className="muted">Esempio</span>
          </div>
          <p className="example-title">SQL query built from request input</p>
          <section aria-labelledby="example-fix">
            <h2 id="example-fix">Come risolvere</h2>
            <ol>
              <li>Togli il valore dalla stringa SQL.</li>
              <li>Passalo come parametro della query.</li>
              <li>Aggiungi un test con un apice nel valore.</li>
            </ol>
          </section>
          <section aria-labelledby="example-where">
            <h2 id="example-where">Dove</h2>
            <p className="mono">acme/shop · app/db/queries.py:12</p>
          </section>
        </div>
      </aside>
    </div>
  );
}
