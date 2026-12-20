# Golden set del triage

Giudizi umani su finding SAST di repository pubblici in Python, per addestrare, calibrare e valutare il motore decisionale (Fase 3). Regole e Gate 3: `doc/adr/0034-golden-set-e-gate-3.md`.

**Qui non c'è codice.** Ci sono solo riferimenti (repository, commit, percorso, riga, fingerprint) e risposte. Messaggi dei tool, note, avanzamento e copie del codice stanno in `~/golden-material/`, fuori dal repository.

| File | Contenuto |
| --- | --- |
| `corpus.json` | I 30 repository pubblici con tag e commit |
| `sampling.json` | Tetto, regole escluse, percorsi di terzi |
| `eval/baselines.py` | Le basi di confronto di G3.c, costruite con le sole etichette di addestramento (ADR-0036) |
| `eval/metrics.py`, `eval/gate3.json` | Le misure del Gate 3 e le sue soglie (solo calcoli) |
| `eval/run.py` | Il comando che applica evidenza, motore, instradamento e misure a un insieme (sotto) |
| `<insieme>.sample.json` | Le voci da annotare, nell'ordine in cui si annotano (`schemas/golden-sample.schema.json`) |
| `<insieme>.labels.<annotatore>.g<giro>.json` | Le risposte consegnate (`schemas/golden-labels.schema.json`) |
| `pilota-3.labels.annotatore-1.g3.json` | Decisione finale sulle voci in disaccordo tra i due giri del `pilota-3`; non è un giro di annotazione (V-F3.17) |

## Annotare

Le definizioni delle tre risposte sono quelle di ADR-0034. Si decide da soli: non si chiede a un modello o a un assistente, nemmeno per capire un finding.

```
uv run python scripts/golden/annotate.py --set pilota-4 --fetch
```

Si apre l'indirizzo stampato, che contiene il segreto di accesso. La prima risposta a una voce si può dare solo dopo 20 secondi sulla voce (`--min-seconds`, ADR-0034); le definizioni comprendono i casi 5–8, aggiunti dopo il terzo pilota. `--fetch` scarica da GitHub le copie che mancano, senza storia; il codice scaricato si legge soltanto, non va eseguito. L'avanzamento si salva da sé e si riprende rilanciando il comando. Dopo una risposta la pagina resta sulla voce: si passa oltre con «Successivo» o con le frecce, se i tasti rapidi sono attivi. «Consegna» scrive il file delle risposte in questa cartella, una volta sola.

Il pilota in corso è il quarto (`pilota-4`, ADR-0034, «Quarto pilota per la stabilità»). Si annota due volte: il secondo giro almeno una settimana dopo la consegna del primo, con la stessa versione della pagina e con `--round 2`, che non mostra le risposte del primo. Non vanno aperte in altro modo prima di aver finito. Fino alla consegna del secondo giro definizioni e pagina non cambiano.

## Estrarre un insieme

Servono i report delle scansioni dei repository di `corpus.json`, ai commit indicati:

```
uv run python scripts/golden/sample.py --reports CARTELLA --set calibrazione --size 100 \
    --seed calibrazione-1
```

Il comando legge da sé tutti i campioni già in questa cartella: i loro punti non si ripetono e occupano posto nel tetto. Non sovrascrive un campione esistente.

Il bacino dipende da report, filtri e campioni esistenti; il seme decide solo l'estrazione (ADR-0034, «Bacino senza seme»). **I tre pilota sono stati estratti con la versione precedente del comando**, e quella attuale non li riproduce.

Con quella versione (`scripts/golden/sample.py` al commit `6b39ba2`), `pilota`, `pilota-2` e `pilota-3` sono stati estratti con i semi `pilota-1`, `pilota-2` e `pilota-3`, escludendo ogni volta i precedenti. A parità di report, filtri, seme ed esclusioni il suo risultato è identico.

## Valutare

`golden-set/eval/run.py` legge il campione, i report del corpus e le copie locali scaricate da `annotate.py --fetch`; la ricerca dei segreti sui file del commit usa Docker e il plugin gitleaks, come `code-analyzer scan`, e il risultato si conserva per commit in `~/golden-material/commit-scans/`.

```
uv run python golden-set/eval/run.py evidenza --set pilota-3 --reports CARTELLA
```

conta per quante voci il motore avrebbe evidenza e perché manca nelle altre, senza interrogare motori né leggere risposte.

```
uv run python golden-set/eval/run.py valuta --set calibrazione --reports CARTELLA \
    --labels golden-set/calibrazione.labels.annotatore-1.g1.json \
    --training-labels golden-set/addestramento.labels.annotatore-1.g1.json --engine finto
```

aggiunge motore, instradamento e misure. Oggi c'è solo il motore finto, i cui numeri non misurano nulla: serve a provare il percorso finché V3-06 non sceglie il motore. Senza soglie calibrate tutto va all'umano; `--thresholds` dà soglie di prova, mai al gate.

Il comando scrive in `~/golden-material/` il rapporto e un elenco per voce con il solo esito dell'evidenza: nessuna risposta del motore per voce, che non si mostra a chi annota (D3-01), e nessun codice. Il test si valuta una volta, con `--gate`, un motore vero e le soglie del prodotto; il comando rifiuta gli altri usi. Che la rete sia spenta (G3.d) lo garantisce chi lo esegue.
