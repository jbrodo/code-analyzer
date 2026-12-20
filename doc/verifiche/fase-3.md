# Verifiche della Fase 3

Piano: `doc/plan/fase-3.md`. Misure e letture del 2026-11-27.

## V-F3.1 — Versione, checkpoint e licenze di Laya (task V3-01)

Fonti: indice PyPI, API di Hugging Face, contenuto dei due wheel scaricati in una cartella fuori dal repository. **Nessun codice di Laya è stato eseguito e nessun peso è stato scaricato.** Le licenze sono quelle **dichiarate** nei metadati: non è un parere legale, e i testi di licenza dei pesi e dei modelli di base non sono stati letti.

### Pacchetti

| Pacchetto | Versione | SHA-256 del wheel | Licenza dichiarata |
| --- | --- | --- | --- |
| `laya` | 0.5.5 (2026-11-26) | `0d5682b927b3803ef83e8850ebc6b88ac9bd7f00cf417c627d5f0b6560e1efde` | Permissiva; testo incluso nel wheel |
| `vegaml` (dipendenza obbligatoria di `laya`) | 0.20.1 | `fb194a5cb9e2d82ed0a4f7cc76f787759ca3bc64206a6578e712bd6d0eb33af8` | Permissiva; testo incluso nel wheel |

- Manutenzione: 82 versioni pubblicate di `laya` dal 2026-09-18, sei nell'ultima settimana circa. Il progetto ha poco più di due mesi.
- Dipendenze dichiarate di `laya`, senza extra: `torch`, `transformers`, `safetensors`, `huggingface_hub`, `numpy`, `vegaml`, `cryptography`.
- **Il codice non commerciale non è in `vegaml` 0.20.1.** `vegaml/learn/` è solo un rimando che importa `vegaml_learn`, un pacchetto separato non richiesto da nessuna dipendenza e solo per uso non commerciale. `vegaml-learn` resta escluso.
- In `laya`, per quanto risulta cercando gli `import`, `vegaml` è importato solo da `laya/vega.py` e `laya/learn.py`, e `vega.py` è caricato su richiesta. Installare senza `vegaml` per il percorso classico è da provare in V3-03.

### Pesi e modelli di base

| Repository su Hugging Face | Commit segnato come rivisto in `laya` 0.5.5 | `model.safetensors`: byte e SHA-256 a quel commit | Licenza dichiarata |
| --- | --- | --- | --- |
| `convaiinnovations/laya` (inglese) | `55cf4c4ebb4ebe31b2550e8bdf3bd21b99753851` | 842609210, `891102d372688fc2a094dac56a384bc537b87c63f21f9f3dac0be2b7cbc8d86c` | Permissiva |
| `convaiinnovations/laya-typed-decisions` | `1a793eb568e6718f15941d08f85432581df534e3` | 842609220, `4fa56de72383a9d3efa9cfa78955733c81b9fc8067a587ca4beb82c78107a24e` | Permissiva |
| `convaiinnovations/laya-multilingual` | `e4e9ddf21a7b1903b7acffd8814ad4307bf63a67` | 643835514, `9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204` | Permissiva |
| `answerdotai/ModernBERT-large` (base) | non usato da `laya` | — | Permissiva |
| `jhu-clsp/mmBERT-base` (base) | non usato da `laya` | — | Permissiva |

I commit rivisti non sono gli ultimi pubblicati, ma gli hash dei pesi di inglese e `typed-decisions` coincidono con quelli attuali. Nessun repository è ad accesso controllato.

### Dal codice del pacchetto (lettura mirata, non una revisione)

- I pesi sono in formato `safetensors`. Nessun uso di `trust_remote_code` e nessuna chiamata a `torch.load` o `pickle.load` trovata per nome.
- Il caricatore accetta una cartella locale e verifica gli SHA-256 passati dal chiamante, o in `LAYA_SHA256_DIGESTS`, prima di leggere i file. **Senza quella mappa non verifica nulla**, e **senza `LAYA_REVISION` non fissa il commit**: vanno impostati entrambi.
- Il modello si costruisce dalla configurazione `encoder/` inclusa nel checkpoint: dal codice non risulta un secondo download del modello di base. Da provare senza rete.
- Le chiamate di rete trovate per nome sono i download da Hugging Face e il client e server opzionali (`mcp`, `serve`). Cercando per nome non è emersa telemetria. **Una ricerca testuale non prova l'assenza di connessioni**: lo prova V3-03.
- Dati per l'addestramento (`laya/train.py`): righe con `state` (il testo), `questions` (per identificativo: tipo, istruzioni, criteri) e `gold` oppure `expected`. Le righe non convertibili vengono scartate e contate per motivo.
- Nel README del pacchetto una ricerca per parole chiave non trova misure su codice sorgente o finding di analisi statica.

### Il modello `laya` di Ollama

Il manifest locale indica come origine `laya:421m-english-bf16`: un file GGUF di 844026784 byte (`sha256:f78e1d7cba4fda48446fe66552c421d36119f927ff5e8b177a3bd3fbeb236427`), da cui il checkpoint **inglese**, non `typed-decisions`, con contesto 512. `ollama show --license` non restituisce nulla. Il formato è diverso da quello di Hugging Face, quindi gli hash non si confrontano: **la corrispondenza con i pesi pubblicati non è verificata**. Il piano non lo usa.

## V-F3.2 — Finding disponibili per il golden set (task V3-02)

Ramo `docs/piano-fase-3`, partito da `main` (`7ecfadd`). CLI impacchettata con `deploy/docker/package-cli.sh` (registry locale, chiave di prova), `scan --offline` con i feed in cache (avviso `feeds-stale`: non incide su SAST e IaC). I 10 repository di `scripts/benchmark/corpus.json` ai commit fissati. Tutti i plugin eseguiti hanno esito `ok` o `skipped`; quattro report sono `partial`, con l'avviso `workspace-symlinks`. «Fuori dai test» usa le regole di percorso di ADR-0022.

| Categoria | Tutti | Fuori dai test |
| --- | --- | --- |
| SAST | 1572 | 737 |
| IaC | 39 | 39 |

1611 finding, 1610 fingerprint distinti.

SAST fuori dai test:

| Repository | Finding | Senza B101 |
| --- | --- | --- |
| django | 346 | 303 |
| scrapy | 263 | 54 |
| saleor | 68 | 48 |
| httpx | 29 | 2 |
| flask | 12 | 6 |
| core | 7 | 7 |
| full-stack-fastapi-template | 5 | nessuno |
| express | 4 | 4 |
| excalidraw | 2 | 2 |
| vite | 1 | 1 |
| **Totale** | **737** | **427** |

- **Una regola pesa per il 42%:** B101 di bandit (`assert` fuori dai test) dà 310 finding. È più un'osservazione di qualità che una domanda di triage interessante.
- **Due repository pesano per l'83%:** django e scrapy, 609 finding su 737.
- Strumenti: bandit 634, semgrep 103. Regole distinte: 37. **I repository JavaScript e TypeScript** (core, excalidraw, express, vite) **ne danno 14.**
- Con un tetto per coppia repository e regola restano: 296 finding con tetto 10, 400 con 20, 470 con 30. Senza B101, 245 con 10 e 309 con 20.
- IaC: 39 finding, 11 regole, 3 repository.

**Esito: il corpus non basta.** Il piano chiede circa 630 etichette, con il test separato per repository: anche prendendo tutto, senza B101 si arriva a 427, e un test di 200 sarebbe dominato da django. IaC non ha volume per una valutazione propria. La quota di falsi positivi resta ignota: nessun finding è stato annotato o giudicato.

## V-F3.3 — Laya senza rete (task V3-03)

Download approvati dall'utente il 2026-11-27, dopo l'elenco di dimensioni. Contenitore di sperimentazione costruito fuori dal repository: **nessuna dipendenza nuova nel progetto**. La rete è servita solo a scaricare pacchetti e pesi; il codice è stato eseguito solo con la rete disattivata. Lo script di prova non è nel repository.

- Base: l'immagine Python 3.12 già fissata per digest in `deploy/docker/plugin-base/Dockerfile`.
- `torch` 2.15.0 per sola CPU (209,5 MB), `transformers` 5.24.1, `huggingface_hub` 2.5.0, `safetensors` 0.8.0, `numpy` 2.5.5, `cryptography` 50.0.2, più le loro dipendenze; circa 270 MB scaricati in tutto. Solo wheel. Immagine: 1,31 GB.
- `laya` 0.5.5 dal wheel con l'hash di V-F3.1, installato **senza dipendenze dichiarate**: `vegaml` non è presente.
- Pesi `convaiinnovations/laya-typed-decisions` al commit `1a793eb5…`: 846195716 byte con tokenizer e configurazioni. `model.safetensors` ha l'hash di V-F3.1.

| File | SHA-256 calcolato sul file scaricato |
| --- | --- |
| `model.safetensors` | `4fa56de72383a9d3efa9cfa78955733c81b9fc8067a587ca4beb82c78107a24e` |
| `rl_agent_config.json`, `encoder/config.json`, `tokenizer/tokenizer.json`, `tokenizer/tokenizer_config.json` | Passati tutti a `expected_sha256`; gli hash dei quattro file piccoli non hanno un riferimento pubblicato con cui confrontarli |

Esecuzione: `--network none --read-only --cap-drop ALL --security-opt no-new-privileges`, utente non privilegiato, pesi e dati montati in sola lettura.

| Controllo | Esito |
| --- | --- |
| Interfacce di rete nel contenitore | Solo `lo` |
| Connessione di controllo verso l'esterno | Fallita (`Network is unreachable`) |
| Caricamento da cartella locale e una decisione per tipo (sì/no, scelta, punteggio) | Riusciti, **senza `vegaml`** |
| Hash sbagliato per i pesi | Rifiutato |
| Eventi di rete o di processo visti da `sys.addaudithook` (connessioni, risoluzione di nomi, processi), **anche senza** `HF_HUB_OFFLINE` | Nessuno |
| Moduli di `trust_remote_code` o `vegaml` caricati | Nessuno |

Limiti: l'audit hook vede il codice Python, non le connessioni aperte da librerie native. La garanzia è la rete disattivata, non l'assenza di eventi. È stato percorso solo il caricamento da cartella locale con `predict`; addestramento e calibrazione no.

Il caricamento ha dato un avviso: il checkpoint contiene una temperatura non valida per le scelte con 11 o più opzioni, sostituita con 0,5. Il triage usa risposte sì/no; la calibrazione resta comunque da rifare sui nostri dati (§10.3).

Nomi dei campi delle risposte, da usare in ADR-0036 al posto di quelli di §10.1: `noul` (probabilità del sì), `choice`, `score`, `probabilities`, `confidence`, `answer_confidence`, `action`; in `usage`: `input_tokens`, `state_tokens`, `state_tokens_dropped`, `truncated`, `truncated_questions`.

## V-F3.4 — Tempo e memoria su CPU (task V3-04, solo la parte CPU)

100 finding SAST del corpus di V-F3.2, fuori dai test e senza B101 (estratti con seme 20261127 dai 427). Evidenza: regola, messaggio e ±20 righe. Una domanda sì/no per finding, uno alla volta. Macchina di riferimento con 20 thread. **Le risposte non sono state valutate né conservate**: non ci sono etichette, e chi annoterà non deve vedere risposte di un modello.

| CPU e thread (`--cpus` e `OMP_NUM_THREADS` uguali) | Mediana per finding | 95° percentile | 100 finding | Memoria di picco | Caricamento |
| --- | --- | --- | --- | --- | --- |
| 4 | 0,87 s | 1,12 s | 83,5 s | circa 2,8 GB | 3,4 s |
| 8 | 0,52 s | 0,68 s | 51,3 s | circa 2,8 GB | 3,4 s |

- **Il numero di thread va fissato.** Con `--cpus 4` senza `OMP_NUM_THREADS` la mediana è stata di 4,05 s, circa 4,7 volte più lenta.
- **L'evidenza ci sta.** Il testo da valutare occupa da 166 a 565 token (mediana circa 390), l'intero ingresso al più 601: nessun troncamento con il limite del checkpoint. Con 512 token (checkpoint inglese) i casi più lunghi non ci starebbero.
- **Non misurati:** GPU (serve `torch` per CUDA, alcuni GB, e memoria libera sulla scheda), runner di CI, più decisioni per passaggio.

## V-F3.5 — Corpus proposto per il golden set (D3-07)

L'utente ha scelto il 2026-11-27 di arrivare a circa 30 repository pubblici: i 10 di `scripts/benchmark/corpus.json` più i 20 seguenti. **Elenco approvato dall'utente il 2026-11-27**; scaricati e scansionati lo stesso giorno (V-F3.6).

Criteri: soprattutto applicazioni; 8 con prevalenza di Python e 12 di JavaScript o TypeScript; non archiviati; ultimo rilascio indicato da GitHub (può non essere il ramo più recente); nessuna applicazione volutamente vulnerabile, che falserebbe la quota di veri positivi. `searxng/searxng` è stato scartato perché non ha rilasci né tag. Dati letti dall'API di GitHub il 2026-11-27; la licenza è la classe dichiarata da GitHub, non verificata sul testo. Il golden set conterrà solo riferimenti, non codice (G3-02). La dimensione è quella dichiarata da GitHub con la storia (circa 6,8 GB in tutto): le copie senza storia sono più piccole.

| Repository | Tag | Commit | Linguaggi principali | Licenza | Dimensione |
| --- | --- | --- | --- | --- | --- |
| `netbox-community/netbox` | `v4.7.6` | `4cfaa8f7b45fc2e8bf95309909880c70e80bef64` | Python 96%, HTML 2% | permissiva | 233 MB |
| `paperless-ngx/paperless-ngx` | `v3.5.1` | `35b0439195bbdb87a6d519152e6782abe0720c3b` | Python 63%, TypeScript 28% | copyleft forte | 233 MB |
| `healthchecks/healthchecks` | `v5.0.3` | `51a503531d845fc11d5ef270d576c59c300e3620` | Python 66%, HTML 19% | permissiva | 25 MB |
| `mealie-recipes/mealie` | `v3.31.0` | `c87f20d1293b6e7732afe1b25d07ed79152b75a8` | Python 63%, Vue 21% | copyleft di rete | 447 MB |
| `wagtail/wagtail` | `v8.1` | `99924bbfbfd5075f9d603771981111ffd9e4a1c1` | Python 77%, JavaScript 11% | permissiva | 258 MB |
| `ckan/ckan` | `ckan-2.12.1` | `3e9afe078125182454c36c8adfc96f545d119553` | Python 72%, CSS 11% | non identificata da GitHub | 230 MB |
| `indico/indico` | `v3.3.14` | `a42252ead3509f9b31db0691cc9af899ab18416e` | Python 56%, JavaScript 24% | permissiva | 275 MB |
| `DefectDojo/django-DefectDojo` | `3.5.300` | `cd0a4483a224707f72a0fc3112359089c1446b55` | Python 54%, HTML 37% | permissiva | 1053 MB |
| `TryGhost/Ghost` | `v6.79.0` | `11ae15f26fdd3529175cc9691b6f8c7254f7dfd5` | TypeScript 68%, JavaScript 29% | permissiva | 633 MB |
| `louislam/uptime-kuma` | `2.5.12` | `5aa5dec425f8a955b54e150636979a6927745ec5` | JavaScript 51%, Vue 34% | permissiva | 39 MB |
| `NodeBB/NodeBB` | `v4.16.9` | `9df08d2c0987fdce6047992e4274cb2cbfd1948d` | JavaScript 87%, Go Template 11% | copyleft forte | 113 MB |
| `requarks/wiki` | `3.6.1` | `ef6e6d5eb8913306f1d2916a99f7810ada94f042` | TypeScript 42%, Vue 36% | copyleft di rete | 51 MB |
| `umami-software/umami` | `v3.5.0` | `d3c62a805beda8643cb468924dda38617fb4c286` | TypeScript 98%, JavaScript 0% | permissiva | 34 MB |
| `hoppscotch/hoppscotch` | `2026.11.0` | `6177eae1875ea4cc8fc46604d65bf85478912d85` | TypeScript 67%, Vue 23% | permissiva | 98 MB |
| `immich-app/immich` | `v3.4.2` | `b6b4b80df113656bfa4872cab31c7319e89438a9` | TypeScript 55%, Dart 26% | copyleft di rete | 321 MB |
| `actualbudget/actual` | `v26.11.0` | `1766241e3f4b3c578e424c4fa15f1eb83c0da17d` | TypeScript 95%, JavaScript 3% | permissiva | 753 MB |
| `verdaccio/verdaccio` | `v7.1.2` | `162407d0bfd8333fd45ac7fc9dd1bc313c18a592` | TypeScript 95%, JavaScript 2% | permissiva | 683 MB |
| `parse-community/parse-server` | `8.6.123` | `e7ff814113e52ab5e1127c25670503966481046e` | JavaScript 98%, TypeScript 1% | permissiva | 156 MB |
| `medusajs/medusa` | `v2.23.1` | `c2e715d7ee2aafae72bf7d4866b8795536e968c5` | TypeScript 87%, JavaScript 12% | non identificata da GitHub | 902 MB |
| `payloadcms/payload` | `v3.94.2` | `d6297974e6a86dcfcd9ca11ff625d363b3ae11e9` | TypeScript 95%, CSS 2% | permissiva | 241 MB |

## V-F3.6 — Finding sui 30 repository

I 20 repository di V-F3.5, ai commit indicati, scaricati senza storia e senza file LFS (circa 2,0 GB). Tutti i commit coincidono con quelli approvati. CLI ricostruita da `main` (`af76fa6`), `scan --offline`. I 10 repository iniziali sono quelli di V-F3.2, scansionati con la CLI precedente: tra le due non cambiano i plugin SAST (E-04 tocca l'origine dei feed).

### Plugin falliti sui repository grandi

| Repository | Plugin falliti |
| --- | --- |
| actual | **semgrep** (memoria esaurita), eslint |
| medusa | **semgrep** (memoria esaurita), eslint, gitleaks (memoria esaurita), scancode (oltre 600 s) |
| django-DefectDojo | gitleaks (memoria esaurita), osv-scanner, scancode (oltre 600 s), syft |
| hoppscotch, immich | osv-scanner |
| payload | syft (output oltre il limite) |

Gli altri 14 non hanno plugin falliti (alcuni report sono `partial` per i soli link simbolici). **Per `actual` e `medusa` il conteggio SAST è incompleto**: manca semgrep. Il suo limite è 1 GiB (`plugin.yaml`, misurato in Fase 1 sui tre pilota). Questi fallimenti sono un limite del prodotto su repository grandi, registrato qui e non corretto.

### Conteggi

SAST fuori dai test, su 30 repository: 2208 finding. Senza B101 (795): 1413. Tolti i 7 in percorsi di codice di terzi o minificato (filtro per nome di percorso, solo per questo conteggio): **1406**.

Molti sono la stessa riga segnalata da due regole: B308 con B703 (161 punti), B608 con la regola del prodotto per l'SQL composto (74), B603 con B607 (47), B324 con la regola per gli hash deboli (40). I **punti di codice distinti** sono 1052.

| | Python | JavaScript e TypeScript | Totale |
| --- | --- | --- | --- |
| Finding | 1323 | 83 | 1406 |
| Punti di codice distinti | 973 | 79 | 1052 |
| Regole che producono finding | 41 | 4 | 45 |
| Punti con al più 10 per repository e regola | 570 | 78 | 648 |
| Punti con al più 20 per repository e regola | 772 | 79 | 851 |

Per il tetto, un punto con più regole conta sotto la prima in ordine alfabetico. Con il tetto, i due repository più ricchi fanno circa un terzo del totale (con tutti i finding, django e indico fanno il 39%). Quattro repository non hanno finding in questo conteggio: full-stack-fastapi-template, actual, medusa e verdaccio. Primi per finding: django 303, indico 239, django-DefectDojo 195, netbox 158, mealie 88.

### Esito

- **Python basta per numero:** 772 punti distinti con tetto 20, contro le circa 630 etichette previste, da 15 repository.
- **JavaScript e TypeScript non bastano**, e altri repository non lo risolvono: il prodotto ha 6 regole semgrep per JavaScript, di cui 4 producono finding, e bandit è solo per Python. I due repository senza semgrep potrebbero aggiungerne, in quantità ignota.
- La quota di falsi positivi resta ignota: nessun finding è stato giudicato. Il piano richiede almeno 60 esempi della classe meno frequente nel test, e non si sa se ci saranno.

## V-F3.7 — Bacino del golden set e campione pilota

Calcolato il 2026-11-27 con `scripts/golden/sample.py` sui report di V-F3.6, con i filtri di `golden-set/sampling.json`. I conteggi differiscono da quelli di V-F3.6 perché ora si escludono anche B105–B107 e B401–B415, il filtro dei test è quello di `ca-core` e il punto di codice si sceglie con il seme `pilota-1`.

- Finding candidati: 1238; punti di codice distinti: 888, da 15 repository, 33 regole.

| Tetto per repository e regola | 10 | 15 | 20 | 30 | nessuno |
| --- | --- | --- | --- | --- | --- |
| Punti nel bacino | 538 | 673 | 765 | 861 | 888 |

- Con il tetto 20: django 149, indico 134, django-DefectDojo 107, netbox 86, mealie 60. Insieme sono 536 punti su 765.
- Resta il limite di V-F3.6: semgrep non è riuscito su `actual` e `medusa`.
- Campione pilota: 30 voci da 11 repository, in `golden-set/pilota.sample.json`.
- Interfaccia di annotazione provata in un browser con un campione finto: risposta, annulla, tasti rapidi, ripresa dopo la ricarica, consegna; nessun errore in console. Disposizione controllata misurando gli elementi a 1440×900, 1280×720, 1280×640, 390×844 e 320×640: nessuno scorrimento orizzontale, nessun pulsante tagliato o sovrapposto, contrasto minimo del testo 6,3:1. **L'aspetto non è stato guardato.**
- **Nessun finding è stato giudicato.**

## V-F3.8 — Pilota di 30 etichette (G3-04)

Consegnato il 2026-11-27 dall'annotatore (`golden-set/pilota.labels.annotatore-1.g1.json`; digest del campione coincidente, 30 voci su 30). Qui ci sono solo conteggi: nessuna risposta è stata riesaminata.

| Misura | Valore |
| --- | --- |
| Risposte | 27 vero, 2 falso positivo, 1 non so |
| Falsi positivi sulle 29 voci con risposta | 6,9% (intervallo di Wilson al 95%: 1,9%–22,0%) |
| «Non so» | 3,3% (1 su 30) |
| Tempo registrato per voce | mediana 5,5 s, media 8,0 s, massimo 57 s; 13 voci sotto i 5 s, 24 sotto i 10 s; 4 minuti in tutto |
| Note scritte | nessuna |

Il tempo non comprende le ricerche fatte fuori dalla pagina.

**Cosa ne segue, se la quota è questa:**
- Il test di ADR-0034 richiede 60 voci della classe meno frequente su 200, cioè il 30%: sopra l'estremo alto dell'intervallo. Nei 735 punti rimasti del bacino i falsi positivi attesi sono circa 51 (14–162). Con il valore centrale **il Gate 3 non è valutabile**, nemmeno usando tutto il bacino per il test.
- Rispondere sempre «vero» avrebbe una precisione di circa il 93% sulle voci decise.

**Cosa non si sa:** se le risposte applicano le definizioni di ADR-0034. I tempi sono molto sotto l'ipotesi del piano (1–3 minuti), e 30 voci di una sola persona non distinguono tra un corpus quasi tutto di «veri» e un giudizio dato sulla sola presenza del costrutto. La riannotazione dopo una settimana misura la stabilità, non questo. **L'ipotesi sul tempo per etichetta non è né confermata né smentita.**

**Secondo pilota:** richiesto dall'utente lo stesso giorno. Prima dell'estrazione ADR-0034 fissa che cosa non cambia e come si leggono i risultati. `golden-set/pilota-2.sample.json`: 30 voci nuove dal bacino di 735 punti rimasti, seme `pilota-2`; il codice di tutte si carica. Non ancora annotato.

## V-F3.9 — Secondo pilota

Consegnato il 2026-11-27 (`golden-set/pilota-2.labels.annotatore-1.g1.json`; digest coincidente, 30 voci su 30). Solo conteggi: nessuna risposta è stata riesaminata.

| Misura | Primo pilota | Secondo pilota |
| --- | --- | --- |
| Vero / falso positivo / non so | 27 / 2 / 1 | 15 / 15 / 0 |
| Falsi positivi sulle voci con risposta | 6,9% (1,9%–22,0%) | 50,0% (33,1%–66,9%) |
| Tempo per voce registrato: mediana, media, massimo | 5,5 s, 8,0 s, 57 s | 9 s, 12,1 s, 38 s |
| Tempo totale registrato | 4 minuti | 6 minuti |
| Note scritte | nessuna | nessuna |

**Lettura fissata prima dell'estrazione:** l'estremo alto per la classe meno frequente non resta sotto il 30%, quindi il risultato **non basta** a dire se il gate sia valutabile.

**I due pilota sono incompatibili tra loro.** Sono estrazioni casuali dallo stesso bacino: una differenza così grande nelle quote ha probabilità di circa 0,0004 di venire dal solo caso (test di Fisher a due code, calcolato dopo aver visto i dati). La spiegazione più plausibile è che sia cambiato il modo di rispondere. Quale dei due applichi le definizioni di ADR-0034 **non si sa**.

**Influenze introdotte dall'assistente che ha preparato lo strumento, tra i due pilota.** Il protocollo vieta di mostrare proposte di un modello sulle voci, e non ne sono state mostrate. Ma prima del secondo pilota l'annotatore ha ricevuto in conversazione:
- l'esito per classe del primo e il dubbio che si fosse risposto sulla sola presenza del costrutto;
- indicazioni di metodo che davano esempi solo di casi da «falso positivo», senza esempi da «vero»;
- la soglia di lettura sulla classe meno frequente (con un numero sbagliato: «al massimo 3 risposte», mentre con 30 voci decise sono 4), insieme alla richiesta di non tenerne conto.

Ciascuna può aver spostato le risposte; se e quanto non si può stabilire. **La quota del secondo pilota non è una stima indipendente**, e nessuna delle due va usata per dimensionare il test.

**Il tempo per etichetta** resta molto sotto l'ipotesi di 1–3 minuti in entrambi, salvo ricerche fuori dalla pagina, non registrate.

## V-F3.10 — Selezione dell'evidenza sul bacino del golden set (DE-02)

Misurato il 2026-11-27 sui 765 punti del bacino di V-F3.7, con i report di V-F3.6 e il codice ai commit del corpus. Solo conteggi.

| Esito | Punti |
| --- | --- |
| Con evidenza | 656 (85,8%) |
| Senza: ricerca dei segreti non riuscita (tutti di django-DefectDojo, dove gitleaks ha esaurito la memoria) | 107 (14,0%) |
| Senza: segreto segnalato nel file | 2 (0,3%) |

- Delle 656 evidenze, 61 hanno almeno un segno di oscuramento e 7 sono ridotte. Lunghezza: mediana 1947 caratteri, massimo 3153.
- Sulle righe attorno ai 765 punti interviene quasi sempre il criterio dell'entropia (75 punti), poi quello sulle assegnazioni di credenziali (4). **Quanti siano falsi allarmi non è misurato**, né quanto l'oscuramento peggiori le decisioni.
- **La regola sui percorsi scomparsi qui non si può misurare:** le copie sono senza storia, quindi ogni segreto segnalato sta in un file presente. Con la storia completa il suo effetto è ignoto.
- **Conseguenza per il Gate 3:** le voci senza evidenza restano all'umano e contano nella copertura. Un repository dove gitleaks fallisce ha copertura zero; se finisse nel test, G3.b ne risentirebbe. Va considerato nella divisione per repository (G3-05).
- Corretto in DE-05: una voce senza decisione ora si può rappresentare e conta nella copertura.

## V-F3.11 — Laya sul percorso del prodotto e su casi inventati

Eseguito il 2026-11-27 su CPU, in un contenitore senza rete e in sola lettura, con i pesi di V-F3.1 (digest del modello verificato) e 8 thread. Nessun download. Script nello scratchpad, non nel repository.

### Le evidenze di DE-02 stanno nel contesto

Le 656 evidenze di V-F3.10. **Di ogni risposta si sono tenuti solo token e tempo; il resto è stato scartato nel contenitore:** nessuna risposta sui punti del golden set è stata salvata o vista.

| Misura | Minimo | Mediana | 95° percentile | Massimo |
| --- | --- | --- | --- | --- |
| Token in ingresso | 187 | 648 | 844 | 1012 |
| Token dell'evidenza | 145 | 606 | 802 | 970 |

- Nessuna evidenza troncata. Tempo per voce: mediana 0,81 s, 95° percentile 1,12 s; 527 s in tutto; picco di memoria circa 2,7 GB.
- Il massimo, 1012, è a 12 token da 1.024, il contesto di §10.2 (qui non ricontrollato sul modello). **Il limite di 3200 caratteri non garantisce i token:** l'adattatore di DE-04 deve trattare come errore un troncamento segnalato dal motore.
- La libreria avvisa che il checkpoint ha una temperatura non valida per le scelte con 11 o più opzioni: non riguarda le domande sì/no.

### Senza addestramento non distingue casi ovvi

12 coppie inventate (SQL, comandi, `eval`, deserializzazione, hash, numeri casuali, YAML, URL, HTML): in ogni coppia una versione prende l'input di una richiesta, l'altra usa costanti o un uso innocuo. Una domanda sì/no in inglese.

| Misura | Risultato |
| --- | --- |
| Risposte corrette | 11 su 24 (a caso: 12) |
| Casi rischiosi riconosciuti | 4 su 12 |
| Casi innocui riconosciuti | 7 su 12 |
| Coppie in cui il caso rischioso ha la probabilità più alta | 4 su 12 (a caso: 6) |
| Probabilità di «sì» | tra 0,30 e 0,68; mediana 0,49 per i rischiosi e 0,50 per gli innocui |

**Conclusione:** in questa prova, senza addestramento, le risposte non portano informazione utile, come §10.3 e la documentazione degli autori facevano attendere.

**Limiti:** poche coppie, scritte dall'assistente, non dal golden set; una sola formulazione della domanda; intestazioni dell'evidenza in italiano, il cui effetto non è provato. Non è E3-01 e non dice nulla su Laya **dopo l'addestramento**. Le coppie non si mostrano a chi annota finché la riannotazione non è conclusa.

## V-F3.12 — `gemma3:4b` sulle stesse coppie

**Fissato il 2026-11-27, prima di eseguire:** le 12 coppie di V-F3.11, invariate; modello `gemma3:4b` già presente in Ollama, in locale; una sola formulazione della domanda, in inglese, senza ritocchi dopo aver visto le risposte; temperatura 0; probabilità di «sì» ricavata dalle probabilità del primo token tra «yes» e «no». **Criterio:** almeno 18 risposte corrette su 24 **e** il caso rischioso con probabilità più alta in almeno 10 coppie su 12. Superarlo giustifica solo altre prove: non dimostra che il triage funzioni.

**Risultato (stesso giorno, Ollama 0.40.18 su GPU): criterio non superato.**

| Misura | Risultato | Richiesto |
| --- | --- | --- |
| Risposte corrette | **12 su 24**: ha risposto «yes» a tutti i 24 casi (12 rischiosi giusti, 0 innocui) | almeno 18 |
| Coppie con il caso rischioso più alto | 10 su 12 | almeno 10 (soddisfatto) |

- Le probabilità di «yes» sono tutte tra 0,99998 e 1: la soglia di 0,5 non separa nulla.
- L'ordine dentro le coppie è giusto 10 volte su 12 (una coda, con scelte a caso: circa 0,02), ma poggia su differenze nelle code di probabilità quasi pari a 1. Può indicare un segnale; **una soglia scelta ora su questi stessi esempi non varrebbe come prova**, e ne servirebbero di nuovi.
- Tempo: circa 35 s la prima chiamata, con il caricamento; poi mediana 0,05 s sui casi inventati, più corti delle evidenze vere e con un inizio comune. **Non è il tempo sulle evidenze vere.**
- **Limiti:** una sola formulazione della domanda; le stesse 12 coppie scritte dall'assistente; Ollama non gira in un contenitore senza rete (i dati erano solo inventati), quindi non vale come prova di isolamento. I termini d'uso del modello non sono permissivi in senso stretto e **non sono stati letti**.

## V-F3.13 — Ultima prova di `gemma3:4b`: spiegare prima di rispondere

**Fissato il 2026-11-27, prima di scrivere le coppie e di eseguire.** 12 coppie **nuove**, diverse da quelle di V-F3.11, in ognuna un caso chiaramente rischioso e uno chiaramente innocuo. Temperatura 0, seme 1, al più 400 token, una sola esecuzione, nessun ritocco dopo. La domanda:

> You review a static analysis finding. The question is whether the risk it describes is really present at the line marked with ">". First explain, in at most three sentences, where the data used at that line comes from and how it is used. Then end with exactly one line: "VERDICT: yes" or "VERDICT: no".

Vale l'ultima riga «VERDICT»; se manca, la risposta è sbagliata. **Criterio:** almeno 18 corrette su 24 **e** almeno 8 su 12 in ciascuna classe. È l'ultima prova di questo tipo: se non passa, le prove sul motore si fermano finché non ci sono etichette affidabili.

**Risultato: criterio non superato.**

| Misura | Risultato | Richiesto |
| --- | --- | --- |
| Risposte corrette | 12 su 24 | almeno 18 |
| Casi rischiosi riconosciuti | 12 su 12 | almeno 8 |
| Casi innocui riconosciuti | **0 su 12** | almeno 8 |

- Di nuovo «yes» a tutti i 24 casi; il verdetto c'è in tutte le risposte. Tempo per chiamata: mediana 0,57 s, massimo 3,47 s. Token generati: mediana 75,5, massimo 91. Anche qui i casi sono più corti delle evidenze vere.
- Nelle risposte sbagliate (lette le prime righe di ciascuna) il modello in più casi riporta il valore costante o l'uso innocuo e conclude lo stesso che il rischio c'è, descrivendo la pericolosità generale del costrutto.

**Le prove sul motore si fermano qui, come fissato prima**, finché non ci sono etichette affidabili. V3-05 (generazione di correzioni) non è stata fatta: queste prove riguardano il triage. Il punto di arresto V3-06 resta da decidere. Le coppie, gli script e le risposte sono fuori dal repository (`~/golden-material/prove-motore/`) e non si mostrano a chi annota finché la riannotazione non è conclusa.

## V-F3.14 — Revisione della pagina di annotazione, correzioni e terzo pilota

Il 2026-11-27 una revisione dell'interfaccia con due valutazioni indipendenti (design; rilevatore e browser), con soli dati finti, ha dato 23 su 40 e questi problemi: un solo gesto rispondeva a più voci (doppio clic, Invio tenuto premuto); in finestre strette la pagina scorreva da sola e portava fuori vista titolo, risposte e avvisi; il riquadro dei criteri non aveva i casi 3 e 4 di ADR-0034 e riduceva il caso 1; la riga segnalata poteva uscire dal riquadro; correzioni, errori e annunci fragili.

**Correzione di V-F3.7:** lì si diceva che in finestra stretta nulla era fuori posto. Il controllo guardava solo il bordo inferiore, quindi passava anche con gli elementi usciti sopra lo schermo.

**Nei dati dei primi due pilota** (solo tempi): nessuna voce a 0 s; nel primo una a 1 s e cinque fino a 2 s, nel secondo nessuna fino a 2 s. Non c'è un segno chiaro di risposte date con un solo gesto, e questi tempi non permettono di escluderle.

**Dopo le correzioni**, in un browser con dati finti, tutti i controlli sono riusciti: otto dimensioni da 1440×900 a 320×640 (pagina ferma all'apertura, titolo visibile, nessuno scorrimento orizzontale di pagina o codice, nessuna sovrapposizione; su schermo largo e alto anche risposte e «Successivo» visibili); doppio clic, Invio tenuto premuto e tasto ripetuto cambiano al più la voce corrente; annulla a più passi; salto a un numero; conflitto tra due schede senza annuncio di successo; conferma chiusa con Esc; consegna. Lo script non è nel repository (Playwright non è una dipendenza): nel repository c'è solo il test che confronta i testi in pagina con ADR-0034. **Non guardato:** l'aspetto. **Non provati:** lettore di schermo, zoom del browser, tocco. A 1280×640 il riquadro di regola e criteri è alto circa 200 px: i criteri si leggono scorrendolo.

**Terzo pilota:** `golden-set/pilota-3.sample.json`, 30 voci nuove, seme `pilota-3`; nessun punto in comune con i primi due; il codice di tutte si carica. Non annotato.

**Campionamento:** il bacino dipende dal seme (ADR-0034, «Pagina corretta e terzo pilota»). Da correggere prima di estrarre la calibrazione.

## V-F3.15 — Bacino senza seme

Il 2026-11-28 il campionamento è stato corretto (ADR-0034, «Bacino senza seme»). Sui 30 report del corpus, con tetto 20:

| Misura | Punti |
| --- | --- |
| Bacino senza punti usati | 762 |
| Già usati nei tre pilota | 90 |
| Rimasti | 674 |

- I 674 vengono da 15 repository, 474 dai primi cinque.
- Pilota e rimasti insieme: nessun punto ripetuto e al massimo 20 per repository e regola.
- Invertendo l'ordine dei report i rimasti non cambiano.
- 14 dei 90 punti usati sono fuori dal bacino a ordine fisso, e uno dei rimasti non ne farebbe parte senza i pilota: effetto atteso dei campioni estratti con la versione precedente.

**Test:** indipendenza del bacino dal seme, tetto su estrazioni successive, punto usato fuori dall'ordine fisso, comando che esclude i campioni esistenti senza opzioni, tetto sulla somma dei campioni nel repository.

**Report:** una copia è in `~/golden-material/report-corpus/`, fuori dal repository; prima stavano solo in una cartella temporanea. La misura vale per quei report.

## V-F3.16 — Ricerca dei segreti sui file del commit

Il 2026-11-28, con l'immagine di gitleaks costruita dal ramo, `OciExecutor` e il profilo completo, su repository finti costruiti dai test (`tests/integration/test_gitleaks_commit_files.py`).

**La premessa.** Dopo una rinomina senza modifiche la ricerca sulla storia segnala solo il percorso vecchio; quella sui file del commit solo quello nuovo. Vale anche se col nome vecchio nasce un file innocuo. La selezione dell'evidenza nega il codice del file che contiene il segreto e dà quello di un file pulito.

**Difetto trovato nella prima versione.** Rinominando il file sotto `venv/lib/`, `node_modules/` o `lib/python3.12/`, nessuna delle due ricerche segnalava il percorso nuovo, e il file risultava tra quelli controllati: il motore ne avrebbe avuto il codice. La configurazione predefinita di gitleaks salta quei percorsi. Corretto escludendoli dall'elenco; i tre casi sono nei test.

**Altri casi provati:** modifiche non registrate e file nuovi (nessun codice); attributi `export-ignore`, `export-subst` e filtri (non nascondono il file); `refs/replace` (ignorati, con controllo positivo che git li applica); oggetto salvato sotto l'identificativo di un altro (plugin fallito); collegamenti simbolici (non seguiti, non elencati); `.gitleaksignore` nel commit e cartella senza `.git` (plugin fallito); clone superficiale e repository sha256.

**Tempo,** sulle copie locali dei repository Python del corpus, limiti del manifest invariati (1 CPU, 1 GiB, 300 s), una esecuzione ciascuno; durata del plugin:

| Repository | File controllati | Secondi |
| --- | --- | --- |
| django-DefectDojo | 6658 | 186,1 |
| saleor | 4778 | 50,7 |
| paperless-ngx | 1584 | 44,6 |
| netbox | 2319 | 35,4 |
| indico | 3672 | 33,4 |
| ckan | 2732 | 30,9 |
| immich | 3584 | 28,3 |
| django | 7081 | 25,5 |
| wagtail | 5271 | 18,3 |
| mealie, uptime-kuma, scrapy, healthchecks, flask, httpx | 125–1780 | 8,5 o meno |

Tutti i 15 riescono; l'uscita più grande è di circa 1,3 MiB sui 16 ammessi. La misura è della versione precedente alla correzione dei percorsi saltati, che toglie voci dall'elenco ma non cambia ciò che si analizza. **Il minimo di memoria non è misurato.** Su django-DefectDojo la ricerca sulla storia falliva per memoria (V-F3.10): questa riesce, ma **non risolve quel fallimento**, e l'evidenza lì richiede entrambe.

**Non rimisurato:** quanti dei punti del bacino avrebbero evidenza con le regole nuove (V-F3.10 usava la regola 4).

## V-F3.17 — Riannotazione del terzo pilota

Primo giro consegnato il 2026-11-29, secondo il 2026-12-10 con `--round 2`, che non mostra le risposte del primo (`golden-set/pilota-3.labels.annotatore-1.g1.json` e `.g2.json`; digest del campione coincidente, 30 voci su 30 in entrambi). La soglia di accordo è stata fissata in ADR-0034 («Soglia di accordo della riannotazione») prima di confrontare i due giri. Qui ci sono solo conteggi: nessuna risposta per voce.

| Misura | Primo giro | Secondo giro |
| --- | --- | --- |
| «vero» | 23 | 23 |
| «falso positivo» | 7 | 7 |
| «non so» | 0 | 0 |
| Tempo registrato per voce | mediana 8 s, media 9,2 s, massimo 28 s; 7 sotto i 5 s, 21 sotto i 10 s; 4,6 minuti in tutto | mediana 5 s, media 5,9 s, massimo 28 s; 14 sotto i 5 s, 25 sotto i 10 s; 3,0 minuti in tutto |

| Accordo tra i giri | Valore | Soglia |
| --- | --- | --- |
| Accordo semplice | 66,7% (20 su 30) | ≥ 85% |
| Kappa di Cohen | 0,07 | ≥ 0,60 |

Le 10 voci in disaccordo si dividono a metà: 5 da «falso positivo» a «vero» e 5 da «vero» a «falso positivo».

**Esito: non stabile.** Le quote per classe sono identiche nei due giri, ma non le voci a cui vanno. Con 23 «vero» su 30 due giri indipendenti con le stesse quote concordano per caso al 64% circa: l'accordo osservato è appena sopra. Su 30 voci il kappa ha un margine di circa ±0,2, che non avvicina la soglia.

**Cosa ne segue (ADR-0034):** prima della calibrazione si rivedono definizioni e pagina sulle voci in disaccordo; le risposte del primo giro non si correggono. Il dubbio di V-F3.8 (giudizio dato sulla sola presenza del costrutto) non è dimostrato, ma la stabilità che avrebbe potuto escluderlo manca. **La riannotazione è conclusa**: le coppie di V-F3.11–V-F3.13 non hanno più il vincolo di non essere mostrate per questo motivo.

**Decisione finale (`g3`).** Il 2026-12-10 l'utente ha chiesto di dare «vero» alle 10 voci in disaccordo. È registrata a parte in `golden-set/pilota-3.labels.annotatore-1.g3.json`, con `round` 3: le 20 voci concordi tengono la risposta comune, le 10 in disaccordo hanno «vero». Non è un giro di annotazione: non c'è un tempo per voce (`seconds` vale 0) e non entra nel calcolo dell'accordo. È una regola applicata in blocco, non un riesame voce per voce. I file `g1` e `g2` restano come consegnati. Risultato: 28 «vero» e 2 «falso positivo». Come tutte le voci dei pilota, non entra in calibrazione né in test.

## V-F3.18 — Quarto pilota: campione e prova della pagina

Il 2026-12-20, dopo aver scritto le regole in ADR-0034 («Quarto pilota per la stabilità»).

**Campione:** `golden-set/pilota-4.sample.json`, 30 voci da 9 repository, seme `pilota-4`, estratte da un bacino di 674 punti con i 30 report di V-F3.15 (semgrep non riuscito su `actual` e `medusa`, come in V-F3.6). Nessun punto in comune con i primi tre pilota. Il file di tutte le voci si legge nelle copie locali.

**Primo giro:** consegnato il 2026-12-20 (`golden-set/pilota-4.labels.annotatore-1.g1.json`; digest del campione coincidente, 30 voci su 30), con la pagina di `main` al commit `a4e573f`. Conteggi e tempi si pubblicano solo dopo il secondo giro, che si può fare dal 2026-12-27. Fino ad allora definizioni e pagina non cambiano.

**Pagina in un browser** (Chrome senza finestra, su dati di prova separati, `--min-seconds` 20): clic e tasto rapido prima del tempo non registrano nulla; il conto alla rovescia scende; i pulsanti si sbloccano a circa 20 secondi; una risposta già data si corregge subito; passando a una voce nuova l'attesa riparte; nessun errore JavaScript; gli 8 casi sono nel riquadro. Non provati: la consegna, altri browser e la resa visiva.
