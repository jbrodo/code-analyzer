# ADR-0029: UI dell'elenco finding, perimetro e dati

- Stato: Accettato il 2026-11-18. Il perimetro proposto è stato confermato dall'utente il 2026-11-17 (D2-15). Le prove sono nel codice: i contratti C-01 e C-08, le viste W-04..W-07 e i test di accessibilità W-08
- Data: 2026-11-13; emendato il 2026-12-20 (panoramica e andamento nell'MVP, in fondo), con contratti da realizzare
- Decisione umana richiesta: sì, D2-15 per il perimetro
- Riferimenti: §1, §4.1, §9.2, §13; ADR-0016, 0017, 0018; `doc/ux/fase-2.md` (U-01); lacune 1 e 2 del piano

## Contesto

§13 chiede "UI elenco finding" senza descrivere pagine. U-01 le ha definite: scelta del repository, lista dei finding con dettaglio e triage, scansioni. §9.2 non basta a servirle: mancano l'elenco dei repository e delle scansioni, il dettaglio di un finding, l'utente corrente, e il contenuto di "stato e riepilogo" di una scansione. §1 promette "i passi per risolverlo", ma `Finding` non ha un campo per questo.

Questo ADR fissa quali endpoint e quali campi servono alle viste di U-01. La forma esatta (nomi dei campi, esempi, codici di errore) è il contratto di C-08, nel flusso di ADR-0017.

## Perimetro

Entrano in Fase 2 le viste di U-01: repository, lista dei finding, dettaglio, triage ed eccezioni, scansioni e stato della scansione.

*(Emendato il 2026-12-20: aggregati, andamento e viste su più repository entrano nell'MVP; vedi in fondo.)*

Restano fuori: aggregati, trend, grafici, viste su più repository, vista del grafo, gestione di utenti e ruoli. Proposta per le due domande di U-01, da confermare con D2-15:

- tier ed esposizione di un repository si registrano solo dall'API (ADR-0028), senza pagina;
- nessun triage su più finding insieme.

## Endpoint

Tutti sotto `/v1`, autenticati (ADR-0019), nel tenant dell'identità (ADR-0018). In grassetto quelli che §9.2 non ha.

| Metodo e percorso | Serve a | Contenuto |
| --- | --- | --- |
| **`GET /me`** | Barra superiore, azioni | Identità, ruoli, tenant |
| **`GET /repositories`** | Scelta del repository | Pagina di repository con nome, provider, branch principale e riepilogo della scansione corrente |
| **`GET /repositories/{id}`** | Barra superiore | Un repository, con tier ed esposizione se registrati |
| **`GET /repositories/{id}/scans`** | Scansioni | Pagina di riepiloghi: tipo, ref, numero della PR, commit, stato, inizio, durata |
| `POST /scans` | CI | Ingestione (ADR-0016) |
| `GET /scans/{id}` | Stato della scansione | Riepilogo più plugin, avvisi, snapshot dei feed e, per una PR, conteggi di nuovi, esistenti e risolti |
| `GET /scans/{id}/sarif` | Esportazione | SARIF aggregato |
| `GET /repositories/{id}/findings` | Lista | Pagina di finding in forma breve; vedi "Lista" |
| **`GET /findings/{id}`** | Dettaglio | Finding completo, occorrenza nella scansione corrente, eccezioni delle due origini, registro delle modifiche |
| `PATCH /findings/{id}` | Triage | Stato, owner, eccezione con motivazione e scadenza |
| `GET /repositories/{id}/sbom`, `/graph` | Solo API | B-11 |

`PATCH /repositories/{id}` per tier ed esposizione è di ADR-0028. I webhook e l'avvio degli agenti restano fuori (ADR-0016).

"Stato e riepilogo" di `GET /scans/{id}` è definito così: i campi del report che non sono finding. Plugin con versione, esito, motivo, durata, firma e isolamento; avvisi con codice e messaggio; stato; configurazione di gate effettiva; snapshot dei feed. Nessun dato nuovo: il server li ha dal report.

## Lista dei finding

`GET /repositories/{id}/findings`

- **Ambito.** Senza altro parametro: i finding della scansione corrente del repository (ADR-0018). Con `scan`: quelli di una scansione data, che è il modo di vedere una PR. Così i finding nuovi di una PR non richiedono un endpoint a parte.
- **Filtri.** `level`, `category`, `status`, `tool`, ciascuno ripetibile; `new` booleano, con il significato di ADR-0025; `q` per la ricerca: sottostringa senza distinzione tra maiuscole e minuscole su titolo, regola, percorso e purl, almeno due caratteri, nessuna espressione regolare.
- **Predefiniti.** Nessun filtro implicito sul server: "aperti e in corso" è il predefinito della UI, che lo mette nella richiesta. Un consumatore dell'API senza filtri riceve tutto.
- **Ordinamento.** Parametro `sort`. Predefinito `impact`: livello attivo dal più grave, poi i nuovi prima degli esistenti, poi prima rilevazione dalla più recente, poi `id`, così l'ordine è totale e stabile. Altri valori: `first_seen`, `path`, `score_a`, `score_b`. Dopo il Gate 2, dentro un livello `impact` userà il punteggio della variante predefinita: è una modifica del significato di un valore esistente e va annunciata come tale (ADR-0017).
- **Paginazione.** A cursore: `limit` (predefinito 50, massimo 200) e `cursor` opaco. La risposta porta `items` e `next_cursor`, nullo all'ultima pagina. Il cursore vale per la stessa combinazione di filtri e ordinamento; altrimenti è un errore di validazione. Nessuna paginazione a numero di pagina: l'elenco cambia a ogni ingestione.
- **Conteggi.** La risposta porta `total`, il numero di finding con i filtri attivi, e `total_new`. Sono conteggi della lista richiesta. Nessun conteggio per livello o per categoria: sarebbero i primi aggregati, e sono della Fase 4. *(Emendato il 2026-12-20: i conteggi stanno in `GET /overview`, non in questa risposta.)*
- **Forma breve.** Un elemento della lista ha i campi della tabella di U-01 più `id` e `fingerprint`: livello e sua origine, titolo, regola, categoria, strumenti, posizione, stato con l'origine dell'eccezione, `new`, prima e ultima rilevazione, owner, punteggio e livello delle due varianti in ombra. Evidenze, fattori e passi di correzione stanno solo nel dettaglio.

B-08 misura i tempi di risposta su un volume pari al pilota più grande. Se `total` risultasse troppo costoso, la regola di ripiego è un conteggio esatto fino a una soglia in configurazione e "almeno N" oltre, dichiarato da un campo booleano.

## Dettaglio e triage

`GET /findings/{id}` restituisce il `Finding` del contratto (stesso schema dei report, ADR-0017) e accanto, non dentro:

- l'occorrenza nella scansione corrente, con fattori ed evidenze delle due varianti;
- le eccezioni, ciascuna con origine (`server` o `repository`), motivazione, scadenza e approvatore, e per quelle del repository l'indicazione che l'approvatore è dichiarato e non verificato (ADR-0018);
- il registro delle modifiche, dal più recente.

`PATCH /findings/{id}`:

- Un corpo cambia una cosa: lo stato, l'owner, oppure crea o revoca un'eccezione. Richieste composte sono un errore di validazione, così ogni riga del registro ha un significato solo.
- `falso_positivo` richiede una motivazione. `accettato` si ottiene solo creando un'eccezione, con motivazione e scadenza futura obbligatorie. `risolto` non è assegnabile (ADR-0018).
- La durata massima di un'eccezione sta nella configurazione del server; predefinito 365 giorni. Oltre: errore di validazione con il limite nel messaggio.
- `approved_by` non è nel corpo: è l'identità autenticata.
- `owner` è un testo libero, al più 200 caratteri. Il server non ha un elenco di utenti da cui scegliere: gli utenti sono dell'IdP. ADR-0019 può restringerlo.
- Ruoli richiesti: quelli della tabella di U-01, imposti dal server. La UI li legge da `GET /me` per disattivare le azioni; la decisione è sempre del server.

## Passi di correzione

`Finding` riceve un campo facoltativo `remediation` (C-01, aggiunta compatibile):

| Campo | Contenuto |
| --- | --- |
| `text` | I passi, testo semplice |
| `references` | Elenco di indirizzi, come stringhe |
| `source` | `tool`, `rule` o `derived` |

Fonti, in ordine di preferenza:

1. **`tool`**: il testo di aiuto della regola nel SARIF del plugin (`help.text`) e il suo `helpUri`. Si usa solo la forma testuale; `help.markdown` si ignora.
2. **`rule`**: per le regole proprie del prodotto (policy di licenze, regole Semgrep incluse, finding `health`), un testo scritto con la regola.
3. **`derived`**: per una dipendenza vulnerabile di cui lo strumento riporta la versione corretta, una frase a schema fisso: aggiornare il pacchetto a quella versione o successiva. La versione viene dal plugin, la frase dal nucleo.

Senza nessuna delle tre il campo è nullo e la UI lo dice (U-01). Nessun testo generato: gli LLM arrivano in Fase 3 e restano distinti dal dato deterministico.

Regole di sicurezza:

- Il testo è sempre reso come testo. Né l'API né la UI lo interpretano come HTML o Markdown, e gli indirizzi in `references` non diventano collegamenti attivi senza essere mostrati per esteso.
- Lunghezza limitata e caratteri di controllo rimossi, come per gli altri testi liberi del report.
- Il testo di aiuto è della regola, non del risultato: è uguale per tutti i finding della stessa regola e non contiene contenuto del repository analizzato. Gli adattatori che oggi riducono le regole al solo `id` (ADR-0007) possono lasciare passare `help.text` e `helpUri`; l'invariante sui segreti di ADR-0012 non cambia, perché riguarda risultati e frammenti di codice.

L'estensione del contratto dei plugin (testo di aiuto nelle regole, versione corretta nelle proprietà) è un emendamento di ADR-0007 in A-16 e tocca `plugin-sarif-properties`.

## Conseguenze

- §9.2 guadagna quattro endpoint di lettura e la definizione di due esistenti; A-17 la aggiorna.
- Il contratto `finding` cresce di un campo facoltativo; i report della Fase 1 restano validi.
- La lista non offre conteggi per livello o categoria: i filtri della UI non mostrano quanti finding nasconde ciascun valore. È il prezzo di non introdurre aggregati prima della Fase 4.
- Finché gli adattatori non lasciano passare il testo di aiuto, "Come risolvere" è vuoto per quasi tutti i finding: i plugin nuovi (P-01..P-05) nascono con il testo, quelli della Fase 1 si aggiornano in un task da aggiungere al piano dopo A-16.
- Se D2-15 allarga il perimetro, ogni vista aggiunta torna qui prima di C-08.

## Emendamento del 2026-12-20: panoramica e andamento nell'MVP

**Decisione dell'utente (2026-12-20).** L'MVP comprende, oltre all'analisi, una pagina di ingresso, una panoramica con i valori raggruppati e l'andamento nel tempo. Cambia D2-15 solo per queste viste: erano rimandate alla Fase 4. La forma è quella del prototipo mostrato all'utente il 2026-12-20; pagine e indirizzi sono in `doc/ux/fase-2.md`, sezione 7.

Restano fuori: un voto o punteggio unico per repository, il grafo, la gestione di utenti e ruoli, le esportazioni, il confronto tra tenant.

Nulla di quanto segue è ancora realizzato. I contratti entrano in `schemas/openapi.json` con il codice (ADR-0017).

*Stato al 2026-12-20:* realizzati la correzione della scansione parziale (ADR-0018, emendamento), `GET /findings` e `GET /overview`, con i filtri `rule` e `path`. Il limite dei repository elencati è `CA_API_OVERVIEW_MAX_REPOSITORIES`, predefinito 500. Il 2026-12-21 sono arrivate le pagine di ingresso e panoramica e la lista `/finding`. Poi il riepilogo di un repository (`GET /repositories/{id}/overview`, limite `CA_API_OVERVIEW_MAX_ITEMS`, predefinito 10). Il 2026-12-22 l'API dell'andamento, `GET /trend`: le scelte sono sotto, in "Andamento: come è realizzato". Lo stesso giorno i grafici dell'andamento nella panoramica.

### Prerequisito: la scansione parziale

Provato il 2026-12-20 sul codice attuale, con le scansioni in sequenza sul branch principale e un finding `b` dello strumento che fallisce:

| Scansione | `b` nella lista | Stato di `b` |
| --- | --- | --- |
| 1, completa, trova `b` | sì | `aperto` |
| 2, parziale, non vede `b` | **no** | `aperto` |
| 3, completa, `b` è corretto | no | **`aperto`** |
| 4, completa | no | **`aperto`** |

Sono due difetti. La lista mostra solo le occorrenze della scansione corrente, quindi dopo una parziale nasconde i finding dello strumento fallito, mentre la UI dice che "non sono aggiornati". E `risolto` si assegna confrontando con la sola scansione precedente, quindi un finding saltato da una parziale non si chiude più. Un conteggio costruito su questa base scenderebbe quando uno strumento si rompe: un falso miglioramento.

Regola proposta, da realizzare prima dei conteggi in una PR che emenda anche ADR-0018:

- i finding **aperti di un repository** sono quelli visti almeno una volta sul branch principale e non `risolto`, anche se mancano da una scansione corrente parziale; posizione e livello vengono dall'ultima occorrenza in una scansione `full` del branch principale;
- una scansione corrente `complete` risolve **ogni** finding aperto che non contiene, non solo quelli della scansione precedente. Così si chiudono anche quelli rimasti sospesi finora;
- una scansione `partial` continua a non risolvere nulla.

### Endpoint

| Metodo e percorso | Serve a | Contenuto |
| --- | --- | --- |
| `GET /overview` | Panoramica | Conteggi dei finding aperti, per repository e per categoria |
| `GET /findings` | "Da correggere per primi"; elenco aperto da un numero della panoramica | La lista di questo ADR su tutti i repository del tenant |
| `GET /repositories/{id}/overview` | Riepilogo di un repository | Gli stessi conteggi per un repository, più i percorsi e le regole con più finding |
| `GET /trend` | Andamento | Serie settimanale; contratto nella sua PR, regole sotto |

Tutti in sola lettura, per i ruoli che leggono la lista (ADR-0019), nel tenant dell'identità (ADR-0018).

**`GET /findings`.** Serve perché un numero che somma più repository deve aprire un elenco, e la lista attuale è di un repository solo. Stessi filtri, ordinamenti, cursore, `total` e `total_new`, più:

- `repository`, ripetibile, per restringere; un identificativo che non è del tenant dà 404, come altrove;
- ogni elemento porta identificativo e nome del repository;
- niente `scan`: vale sempre lo stato corrente di ciascun repository, e `new` si valuta rispetto alla scansione corrente del proprio;
- `rule` e `path`, confronto esatto e ripetibili, aggiunti anche alla lista di un repository: servono ai numeri per regola e per percorso, che `q`, una ricerca per sottostringa, non riprodurrebbe.

**`GET /overview`.** Nessun parametro. La risposta:

| Campo | Contenuto |
| --- | --- |
| `totals` | Conteggi su tutto il tenant |
| `repositories` | Per repository: identificativo, nome, riepilogo della scansione corrente o nullo, `counts` |
| `repositories_truncated` | Vero se i repository superano il limite di configurazione; i totali restano completi |
| `categories` | Per categoria: `counts`. Sempre tutte le categorie, anche a zero |

`counts` ha `total`, `total_new` e `by_level` con `critico`, `alto`, `medio`, `basso` e `senza_livello`. Il livello è facoltativo nel modello: senza l'ultima voce la somma non tornerebbe.

Regole:

1. **Stati contati:** `aperto` e `in_corso`, come stato effettivo, cioè senza gli `accettato` da un'eccezione valida. È il predefinito della lista nella UI.
2. **Ogni conteggio è uguale al `total` della lista** con i filtri corrispondenti, a parità di dati. Un test di contratto lo verifica per ogni cella. Conteggi e lista usano la stessa espressione, non due copie.
3. **Assenza di dato e zero sono diversi.** Un repository senza scansione corrente ha `counts` nullo, e la UI scrive "Nessuna scansione ricevuta".
4. **Una scansione parziale si dichiara** accanto ai conteggi del repository: lo stato è già nel riepilogo della scansione.
5. **Ordine dei repository:** più critici, poi alti, medi, bassi, poi nome; quelli senza scansione in fondo. È un ordine per livello provvisorio, non un punteggio, e non è validato (ADR-0031).
6. **Calcolo alla lettura**, con un raggruppamento nel database. Nessuna tabella derivata finché la misura non lo richiede: si misura come in B-08, con più repository del volume del pilota più grande.

**`GET /repositories/{id}/overview`.** `counts`, `categories`, e due elenchi `paths` e `rules`, i primi per numero di finding aperti, con lo stesso `counts`. La lunghezza massima sta in configurazione. I finding senza percorso, come le dipendenze transitive, non compaiono in `paths`.

### Andamento: regole

I dati esistono già: occorrenze per scansione, `first_seen` e registro degli eventi. Le scansioni `full` si conservano 365 giorni (ADR-0018), più delle 12 settimane richieste. Da dimostrare nella PR che lo realizza: che lo stato di un finding a una data passata si ricostruisce da eventi ed eccezioni.

1. **Periodo:** 4 o 12 settimane. Ogni punto è lo stato a fine settimana, dall'ultima scansione `full` del branch principale arrivata entro quella data.
2. **I conti tornano:** aperti alla fine = aperti all'inizio + nuovi + rientrati − chiusi. "Rientrati" sono i `risolto` ricomparsi e le eccezioni scadute o revocate; "chiusi" sono risolti, accettati e falsi positivi. La UI non somma i rientrati ai nuovi senza dirlo.
3. **Si confrontano solo gli stessi repository.** Chi non ha una scansione all'inizio del periodo resta fuori dal confronto ed è nominato. Se non ne resta nessuno, la UI dice che serve un'altra scansione.
4. **"Migliora" e "peggiora" riguardano il numero di finding aperti**, per livello, mai un giudizio unico: un totale in calo può nascondere più critici. L'eventuale soglia sotto cui si dice "stabile" sta in configurazione.
5. **Un cambio di misura non è un miglioramento.** Uno strumento aggiunto, tolto o fallito, o una configurazione diversa dei livelli, muove i numeri senza che il codice cambi: il punto va segnalato. Oggi gli strumenti di una scansione stanno nel report archiviato e non in una colonna: la PR dell'andamento decide se registrarli all'ingestione.

### Andamento: come è realizzato

*2026-12-22.* La prova chiesta sopra è un test d'integrazione: dopo ogni passo di una sequenza (scansioni complete e parziali, una arrivata fuori ordine, triage, un'eccezione creata, revocata e scaduta, una dichiarata dal repository) si fotografa la lista degli aperti; la ricostruzione a ciascun istante dà la stessa lista, con gli stessi livelli. La ricostruzione:

- la scansione corrente a un istante è l'ultima `full` del branch principale arrivata entro quell'istante e diventata corrente al suo arrivo, come fa l'ingestione;
- i finding non risolti vengono dalle scansioni diventate correnti dall'ultima `complete` fino a quella corrente: una completa risolve ciò che non contiene, quindi prima di lei non resta niente di aperto. Livello dall'ultima di queste occorrenze;
- stato di triage dall'ultimo evento `set-status`, `resolved` o `reopened`; `accettato` da un'eccezione valida a quell'istante, con le regole della lista.

Decisioni prese nella PR:

- **Strumenti registrati all'ingestione.** La colonna `scans.plugins` (revisione `t0002`) tiene nome ed esito di ogni plugin. Le scansioni ricevute prima restano senza: per loro un cambio di strumenti non si segnala. Il cambio della configurazione dei livelli viene da `scoring_config_version`, che c'era già.
- **Punti:** lunedì alle 00:00 UTC per le settimane chiuse, poi adesso. L'ultimo punto è quindi la panoramica corrente dei repository confrontati.
- **Un solo orologio.** Gli istanti confrontati sono del database: per questo `revoked_at` ora viene dal database, come `created_at` e gli eventi. Prima veniva dall'orologio dell'applicazione.
- **"Stabile"** se la variazione non supera `CA_API_TREND_STABLE_PERCENT` (predefinito 5) per cento degli aperti all'inizio; da zero, solo se resta zero.
- **Da quanto sono aperti:** fino a 7 giorni, da 8 a 30, da 31 a 90, oltre 90, in giorni interi dal `first_seen`, come nel prototipo; sugli aperti dell'ultimo punto.
- **Calcolo alla lettura**, senza tabelle derivate. Sul volume di saleor (47.718 finding, una completa e una parziale): 550 ms per 4 settimane, 608 ms per 12.

### Ordine di realizzazione

Una PR ciascuno: correzione della scansione parziale; `GET /findings` e `GET /overview`; ingresso e panoramica; riepilogo del repository; andamento. L'andamento viene per ultimo, così la panoramica arriva prima.

### Conseguenze

- Il divieto di conteggi per livello e categoria vale ancora per la risposta della lista, non più per l'API.
- "Una sola lista per repository" diventa: una sola lista, che si può restringere a un repository.
- La vista di portfolio della Fase 4 (§13) si riduce a ciò che resta fuori qui.
- Il carattere del prototipo non è nel prodotto: usarlo è una dipendenza nuova, con licenza da verificare e file serviti dal prodotto.
