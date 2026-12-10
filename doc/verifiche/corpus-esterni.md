# Corpus esterni per il triage dei finding

Ricognizione bibliografica del 2026-11-29. Le fonti sotto sono candidate da verificare, non dati già acquisiti o approvati per il Gate 3. Non sono stati scaricati dataset, eseguite scansioni o controllate le licenze dei singoli materiali.

## Contesto e stato

L'MVP analizza Python e JavaScript/TypeScript; Java è fuori dall'ambito attuale. Il corpus del progetto contiene 30 repository pubblici a commit fissati (`golden-set/corpus.json`). Nelle scansioni documentate in V-F3.6 sono stati contati 973 punti SAST distinti Python e 79 JavaScript/TypeScript, prima dei filtri del golden set. Due repository grandi hanno avuto una scansione semgrep incompleta. I numeri non sono etichette: non dicono quanti finding siano veri o falsi positivi. Dettagli e limiti: `doc/verifiche/fase-3.md`.

Il golden set e il Gate 3 sono limitati a Python (D3-08). Il terzo pilota di 30 punti è predisposto; nel repository non risulta consegnato il file delle risposte. Prima della calibrazione va corretto il difetto di campionamento descritto in ADR-0034. Il Gate 3 richiede, tra l'altro, un test separato per repository dall'addestramento e almeno 60 risposte della classe meno frequente. I risultati non si estendono automaticamente ad altri linguaggi.

## Candidati

| Fonte | Contenuto e utilità | Limiti per il nostro uso |
| --- | --- | --- |
| [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark) | Benchmark di sicurezza con casi annotati in Python e JavaScript/TypeScript; il corpus Python include anche casi progettati per valutare falsi positivi. È il primo candidato per un confronto con i nostri scanner. | Include applicazioni intenzionalmente vulnerabili e generate; la versione descritta nella documentazione consultata non ha ancora casi espliciti di falso positivo per JavaScript/TypeScript. Fissare una versione e controllare provenienza e revisione delle etichette. |
| [SastBench](https://arxiv.org/abs/2601.02941) | Benchmark multilinguaggio concepito per il triage SAST: usa vulnerabilità note e finding di scanner. Utile per confrontare la metodologia. | I falsi positivi sono approssimati mediante filtri, non tutti accertati da revisione umana; non sono automaticamente equivalenti alle etichette di ADR-0034. Verificare disponibilità e copertura per linguaggio nella versione scelta. |
| [OWASP Benchmark Python](https://github.com/OWASP-Benchmark/BenchmarkPython) | Casi Python con esiti attesi, pensati per misurare strumenti di rilevamento delle vulnerabilità. | I casi sintetici sono utili per prove riproducibili, ma non rappresentano da soli la distribuzione dei finding su progetti ordinari. |
| [CVEfixes](https://arxiv.org/abs/2107.08760) | Raccolta multilinguaggio di vulnerabilità e correzioni da repository pubblici, utile per cercare casi reali e progetti candidati. | La presenza di una correzione non convalida automaticamente ogni finding nella riga o funzione interessata, né fornisce falsi positivi verificati. |
| [Qualitas Corpus](https://www.cs.auckland.ac.nz/~ewan/download/corpus/QualitasCorpusAPSEC2010.pdf) | Collezione curata di progetti Java, utile come riferimento per la costruzione di corpus. | Java è fuori dall'MVP; una collezione di progetti non è di per sé un insieme di finding con giudizi di triage. |

Le descrizioni riflettono le fonti consultate, non una verifica indipendente delle etichette o della qualità dei dataset. Le versioni, le condizioni di riuso del dataset e dei repository sottostanti e la disponibilità dei materiali sono ancora da controllare.

## Approfondimento delle fonti

Consultazione del 2026-11-29; i conteggi sono dichiarati dai rispettivi autori e non sono stati riprodotti localmente.

- [RealVuln, documentazione del repository](https://github.com/kolega-ai/Real-Vuln-Benchmark): indica la versione 3.1.1, con 66 repository Python pubblici, 1.899 vulnerabilità e 283 casi espliciti di falso positivo; 74 repository JavaScript/TypeScript, 2.236 vulnerabilità e nessun caso esplicito di falso positivo. Sono presenti anche voci escluse dal punteggio. Il manifesto dichiara commit e impronte delle annotazioni. Il repository dichiara una licenza permissiva della famiglia Apache, versione 2; restano da verificare condizioni e provenienza dei singoli progetti e dati. La pagina del benchmark riporta anche una versione 4.0: prima di qualsiasi confronto fissare un'unica revisione, senza mescolare i conteggi delle pagine.
- RealVuln abbina percorso, categoria di debolezza e posizione con tolleranza di dieci righe; nel suo punteggio considera falsi positivi anche finding senza corrispondenza nel catalogo. **Un finding senza corrispondenza resta non verificato per il nostro golden set**: l'assenza di una voce non dimostra che sia innocuo. Le applicazioni del corpus pubblico includono casi volutamente vulnerabili; non misurano da sole la distribuzione sui nostri repository. Fonte: [metodologia e criteri del benchmark](https://github.com/kolega-ai/Real-Vuln-Benchmark#matching--scoring).
- [SastBench](https://github.com/RivalSecurity/sastbench) pubblica un dataset JSON con repository, commit, etichetta e posizioni. La versione pubblica 0.1 è descritta in una [integrazione di valutazione](https://github.com/openai/codex-security/blob/main/evals/triage-finding/sastbench/README.md) come 2.737 casi, di cui 299 positivi e 2.438 negativi. Secondo il [paper](https://arxiv.org/abs/2601.02941) i negativi derivano da filtri euristici: non vanno trattati come tutti accertati. Il repository dichiara una licenza permissiva della famiglia Apache, versione 2; per i progetti e dati sottostanti serve una verifica separata. Le quantità effettivamente compatibili per linguaggio e regola del prodotto non sono ancora misurate.
- [OWASP Benchmark Python](https://github.com/OWASP-Benchmark/BenchmarkPython) pubblica un file di risultati attesi e definisce l'edizione come preliminare 0.1. Il repository dichiara una licenza copyleft della famiglia GNU, versione 3: valutare gli obblighi specifici prima di redistribuire materiali. È un controllo sintetico separato, non una misura di prevalenza dei finding reali.
- [CVEfixes](https://github.com/secureIT-project/CVEfixes) dichiara per la versione 1.0.8 dati fino al 23 luglio 2024, con 11.873 vulnerabilità e 12.107 commit di correzione; il dataset è distribuito separatamente dal codice. Sono dati per individuare vulnerabilità e revisioni, non giudizi su ogni allarme prodotto dai nostri scanner.

## Verifica proposta

1. Fissare una versione o un commit del primo candidato, preferibilmente RealVuln, registrando fonte, provenienza dei giudizi e condizioni di riuso sia del dataset sia del codice sorgente.
2. Confrontare definizioni delle etichette e criteri di ADR-0034; distinguere giudizi umani, casi sintetici ed etichette euristiche. Una vulnerabilità nota non rende vero ogni finding vicino e un caso sicuro non è un falso positivo del nostro scanner se non viene segnalato.
3. Eseguire eventualmente gli scanner del progetto sulle revisioni fissate e collegare i risultati alle annotazioni tramite repository, commit, percorso, posizione e categoria, verificando caso per caso le corrispondenze ambigue. Registrare copertura delle regole, risultati parziali e conteggi per linguaggio e classe.
4. Controllare sovrapposizioni di repository e revisioni con il corpus esistente e fra addestramento, calibrazione e test, per evitare contaminazioni. Non assumere che casi sintetici o applicazioni intenzionalmente vulnerabili rappresentino la distribuzione dei finding del prodotto.
5. Presentare i conteggi e i limiti prima di decidere se usare i dati per sviluppo, confronto esterno o valutazione. L'impiego di etichette esterne nel Gate 3 richiede una decisione esplicita e l'eventuale aggiornamento di ADR-0034: il protocollo vigente prevede annotazione da parte dell'utente e test separato per repository.

## Aggiornamento del 2026-12-10

Consultazione del 2026-12-10, sulle fonti pubbliche. Conteggi dichiarati dagli autori, non riprodotti; nessun dataset scaricato.

| Fonte | Etichette | Cosa copre | Uso possibile |
| --- | --- | --- | --- |
| [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark), [paper](https://arxiv.org/abs/2604.13764) | Date da persone, con fonte per voce (CVE, soluzione pubblicata, revisione manuale) | Il repository riporta 66 repository Python (26 app volutamente vulnerabili, 40 generate da agenti con vulnerabilità inserite), circa 1.900 vulnerabilità e circa 280 voci dichiarate sicure; il paper descrive una versione con 26 repository, 676 vulnerabilità e 120 voci sicure. Nel paper semgrep ha precisione 0,205. Licenza Apache-2.0 da v2 | Addestramento, dopo aver eseguito i plugin del prodotto e abbinato i finding |
| [SastBench](https://arxiv.org/abs/2601.02941) | Positivi da CVE; **negativi euristici** (finding semgrep con CWE diversa da quella della CVE) | 2.737 voci, 38 linguaggi, quota Python non riportata nel testo; solo semgrep | Al più addestramento «debole», separato |
| [PyVul](https://arxiv.org/abs/2509.04260) | Vulnerabilità da commit di correzione, ripulite con GPT-4 e verificate a campione da due autori (funzioni 94%) | 1.157 commit, 2.082 funzioni Python. Bandit: 323.023 avvisi, 10 vulnerabilità trovate su 189 campioni | Nessun falso positivo verificato; utile solo come fonte di «veri» |
| CVEfixes, OWASP Benchmark Python, Qualitas Corpus | Vedi sopra | | Qualitas è solo Java e senza giudizi: escluso |

**Nessuna fonte pone la domanda di ADR-0034 sui finding di bandit e semgrep in progetti ordinari.** Tutte descrivono vulnerabilità, non finding: un finding senza corrispondenza non è un falso positivo verificato. Manca soprattutto il caso 2 di ADR-0034, il costrutto presente ma innocuo (hash per una cache, subprocess con argomenti fissi, numeri casuali non usati per segreti), tipico di regole come B324, B311 e B603.

**Conclusione:** le fonti esterne non sostituiscono calibrazione e test, che misurano l'accordo con l'utente sul corpus. Possono sostituire le circa 300 etichette di addestramento iniziale. Proposta in ADR-0034, «Etichette esterne per l'addestramento» (approvata il 2026-12-10), con le basi di confronto di G3.c costruite senza etichette esterne. Non risolvono il requisito di 60 voci della classe meno frequente nel test.

Questa ricognizione non modifica il terzo pilota, il protocollo, le soglie del gate o la decisione di limitare il Gate 3 a Python. Non mostra né anticipa giudizi sulle voci del pilota.
