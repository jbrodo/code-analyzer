# Golden set del triage

Giudizi umani su finding SAST di repository pubblici in Python, per addestrare, calibrare e valutare il motore decisionale (Fase 3). Regole e Gate 3: `doc/adr/0034-golden-set-e-gate-3.md`.

**Qui non c'è codice.** Ci sono solo riferimenti (repository, commit, percorso, riga, fingerprint) e risposte. Messaggi dei tool, note, avanzamento e copie del codice stanno in `~/golden-material/`, fuori dal repository.

| File | Contenuto |
| --- | --- |
| `corpus.json` | I 30 repository pubblici con tag e commit |
| `sampling.json` | Tetto, regole escluse, percorsi di terzi |
| `eval/baselines.py` | Le basi di confronto di G3.c, costruite con le sole etichette di addestramento (ADR-0036) |
| `eval/metrics.py`, `eval/gate3.json` | Le misure del Gate 3 e le sue soglie. Sono funzioni: il comando che le applica a un motore vero arriva con DE-04 |
| `<insieme>.sample.json` | Le voci da annotare, nell'ordine in cui si annotano (`schemas/golden-sample.schema.json`) |
| `<insieme>.labels.<annotatore>.g<giro>.json` | Le risposte consegnate (`schemas/golden-labels.schema.json`) |

## Annotare

Le definizioni delle tre risposte sono quelle di ADR-0034. Si decide da soli: non si chiede a un modello o a un assistente, nemmeno per capire un finding.

```
uv run python scripts/golden/annotate.py --set pilota-3 --fetch
```

Si apre l'indirizzo stampato, che contiene il segreto di accesso. `--fetch` scarica da GitHub le copie che mancano, senza storia; il codice scaricato si legge soltanto, non va eseguito. L'avanzamento si salva da sé e si riprende rilanciando il comando. Dopo una risposta la pagina resta sulla voce: si passa oltre con «Successivo» o con le frecce, se i tasti rapidi sono attivi. «Consegna» scrive il file delle risposte in questa cartella, una volta sola.

Il pilota in corso è il terzo (`pilota-3`, ADR-0034). La riannotazione di controllo si fa su quello, almeno una settimana dopo, con la stessa versione della pagina e con `--round 2`: non mostra le risposte del primo giro. Non vanno aperte in altro modo prima di aver finito.

## Estrarre un insieme

Servono i report delle scansioni dei repository di `corpus.json`, ai commit indicati:

```
uv run python scripts/golden/sample.py --reports CARTELLA --set calibrazione --size 100 \
    --seed calibrazione-1
```

Il comando legge da sé tutti i campioni già in questa cartella: i loro punti non si ripetono e occupano posto nel tetto. Non sovrascrive un campione esistente.

Il bacino dipende da report, filtri e campioni esistenti; il seme decide solo l'estrazione (ADR-0034, «Bacino senza seme»). **I tre pilota sono stati estratti con la versione precedente del comando**, e quella attuale non li riproduce.

Con quella versione (`scripts/golden/sample.py` al commit `6b39ba2`), `pilota`, `pilota-2` e `pilota-3` sono stati estratti con i semi `pilota-1`, `pilota-2` e `pilota-3`, escludendo ogni volta i precedenti. A parità di report, filtri, seme ed esclusioni il suo risultato è identico.
