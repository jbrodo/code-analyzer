# Prova ridotta delle correzioni (V3-05)

Misura se un modello generativo locale sa correggere un finding SAST su questo hardware, prima di decidere l'onda 4 (`doc/plan/fase-3.md`, D3-06). Non è un componente del prodotto.

## Prima della prova

1. **Casi.** In `casi.json`, dieci finding SAST di Python su repository pubblici del corpus, ciascuno con una correzione nota (`fix_commit`), il comando di test e un'immagine con le dipendenze del progetto già installate, fissata per digest. Il modello non vede la correzione nota. Il formato è il modello `Cases` di `trial.py`.
2. **Criterio.** `criterio.json` contiene una proposta: almeno 8 casi provabili e almeno 5 superati. Si conferma o si cambia **prima** della prova, poi `status` diventa `fissato`; il comando rifiuta un criterio non fissato. Dopo la prova non si cambia sugli stessi casi.
3. **Modelli.** I modelli da scaricare si elencano prima di scaricarli, con dimensione e licenza.

## Eseguire

```
uv run python scripts/correzioni/trial.py --model MODELLO --reports CARTELLA --rescan --tests
```

- Il modello si raggiunge solo su loopback (Ollama, predefinito `http://127.0.0.1:11434`), senza proxy. Che il suo processo non abbia rete lo garantisce chi esegue la prova.
- Evidenza, ricerca dei segreti e oscuramento sono quelli del motore decisionale (`golden-set/eval/run.py`). Un caso con evidenza ridotta o oscurata non è provabile: il modello riscriverebbe righe che non ha visto per intero.
- `--rescan` esegue `code-analyzer scan` sul commit e sulla copia corretta (Docker): il finding deve sparire e nessun finding nuovo comparire.
- `--tests` esegue il comando di test in un container senza rete, senza privilegi, su una copia: il codice del repository non è fidato.

Un caso è superato se la risposta si applica ed è Python valido, il finding è chiuso, non ce ne sono di nuovi e i test sono verdi. Senza `--rescan` e `--tests` nessun caso può essere superato.

## Cosa resta

`~/golden-material/correzioni/<modello>/`: il rapporto (esiti, tempi, conteggi, digest di criterio e casi, nessun codice), le risposte del modello e le patch. Restano fuori dal repository.
