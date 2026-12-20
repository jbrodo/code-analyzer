# ADR-0034: Golden set, protocollo di annotazione e Gate 3

- Stato: Accettato il 2026-11-27 dall'utente, prima della prima etichetta (G3-01)
- Data: 2026-11-27
- Decisione umana richiesta: sì (D3-02: definizioni e gate), presa il 2026-11-27
- Riferimenti: §10.3, §13, §14; ADR-0008, 0033; `doc/plan/fase-3.md`; `golden-set/README.md`

## Contesto

§13 chiede «precisione del triage ≥ 80% sul golden set» senza dire cosa sia vero, chi lo giudichi e su quali dati si misuri. Senza queste risposte il numero non significa nulla: se la grande maggioranza dei finding fosse di una classe, rispondere sempre con quella basterebbe.

## Deciso prima di questo testo

- Il golden set e il Gate 3 riguardano **solo Python** (D3-08). Per JavaScript e TypeScript i punti di codice sono troppo pochi (`doc/verifiche/fase-3.md`, V-F3.6). Un risultato del gate non dice nulla su altri linguaggi.
- **Annota l'utente, da solo** (D3-01). Un modello o un agente di coding non annota e le sue proposte non si mostrano a chi annota.
- Solo finding SAST; corpus di 30 repository pubblici; B101 escluso (D3-07).

## Decisione

### La domanda

«Il rischio che la regola descrive **c'è davvero in questo punto**, al commit mostrato?» La gravità non fa parte della domanda: la tratta il punteggio.

| Risposta | Quando |
| --- | --- |
| **vero** | La situazione esiste e in un uso realistico del programma può fare danno: va corretta o mitigata, anche se poco grave |
| **falso positivo** | Qui il rischio non c'è: il dato non è controllabile da chi non ha già quel potere, è già protetto, l'uso non riguarda la sicurezza, oppure il codice non è ciò che la regola crede |
| **non so** | Dopo circa cinque minuti, letto anche il codice collegato, non si riesce a decidere |

Casi da fissare, perché cambiano molte risposte:

1. **Chi attacca.** Un valore che decide solo chi già controlla la macchina o la configurazione (argomenti da riga di comando, variabili d'ambiente, file di configurazione) non rende «vero» il finding.
2. **Costrutto presente ma innocuo** (per esempio un hash debole per una chiave di cache, numeri casuali non usati per segreti): «falso positivo».
3. **Ipotesi sul futuro** («se un domani il valore arrivasse da fuori»): non contano. Si giudica il codice mostrato.
4. **Script, migrazioni, esempi** dentro il repository: si giudicano come il resto, con la regola 1.

Si può leggere tutto il repository al commit mostrato. Chi annota vede quindi più di quanto vedrà il motore (poche righe attorno al finding): una parte degli errori del motore può dipendere da questo, e la valutazione non li distingue.

### Campione

- **Unità:** un punto di codice, cioè repository, file e riga. Se più regole segnalano la stessa riga ne resta una, scelta dal seme.
- **Filtri**, in `golden-set/sampling.json`: file `.py`, fuori dai test e dal codice di terzi riconosciuto dal percorso. Regole escluse: B101; B105–B107, che sono segreti (D3-03); B401–B415, che segnalano il solo import di un modulo e non pongono una domanda sul punto di codice.
- **Tetto:** 20 punti per repository e regola. Il bacino è di **765 punti** da 15 repository (V-F3.7); con un tetto di 15 sarebbe di 673.
- **Estrazione:** uniforme nel bacino, senza stratificare, con seme registrato nel campione. La quota delle classi è quindi quella del bacino con il tetto, non quella dei finding in natura.
- **Insiemi disgiunti:** un punto estratto non entra in un altro insieme. Le 30 voci del pilota non entrano né nella calibrazione né nel test.

### Formato

In `golden-set/` stanno solo riferimenti a repository pubblici e risposte: `corpus.json`, `sampling.json`, `<insieme>.sample.json` (contratto `golden-sample`) e `<insieme>.labels.<annotatore>.g<giro>.json` (contratto `golden-labels`). Niente codice, messaggi dei tool, note, nomi di persone. Il campione non porta livello né punteggio. Messaggi, note, avanzamento e copie del codice restano in una cartella fuori dal repository.

Le etichette si consegnano una volta sola e portano il digest del campione. Il tempo per voce è quello in cui la pagina era visibile e in uso (si ferma dopo due minuti senza attività): è una stima, non include le ricerche fatte fuori dalla pagina.

### Un solo annotatore

L'accordo tra persone non si può misurare. Almeno una settimana dopo il pilota, **30 voci già annotate si riannotano** senza vedere le prime risposte, e si pubblica la quota di risposte uguali. Misura la stabilità del giudizio di una persona, **non la sua correttezza**: il Gate 3 misurerà quanto il motore è d'accordo con l'utente.

### Gate 3

Sull'insieme di test, chiuso prima di ogni addestramento e separato dall'addestramento **per repository**:

| Condizione | Misura |
| --- | --- |
| **G3.a** Precisione | Sulle decisioni che il motore non rimanda, precisione ≥ 0,80 sia per «vero» sia per «falso positivo» |
| **G3.b** Copertura | Il motore decide almeno il 50% dei finding del test |
| **G3.c** Meglio del banale | Accuratezza bilanciata più alta di quella della classe di maggioranza e della regola per `rule_id` |
| **G3.d** Solo in locale | Valutazione eseguita con la rete disattivata |

- Le voci «non so» restano contate e dichiarate, ma non entrano nel calcolo di G3.a–G3.c.
- Il test ha 200 voci con una risposta, di cui almeno 60 della classe meno frequente. Se non ci si arriva con il bacino, il gate **non è valutabile**: non si abbassa la soglia.
- Si pubblicano matrice di confusione, intervalli di confidenza e conteggi per classe e per repository.
- Soglie e condizioni non cambiano dopo aver visto i risultati. Un test usato non si riusa come test.

## Conseguenze

- Servono circa 630 etichette (30 di pilota, 100 di calibrazione, 200 di test, 300 per cominciare l'addestramento) su un bacino di 765: il margine per le voci «non so» è piccolo. Il pilota ne misura la quota; se è alta si rivedono tetto o corpus prima di proseguire.
- Cinque repository danno 536 dei 765 punti: la divisione per repository (G3-05) ha poca libertà, e il risultato pesa molto su pochi progetti.
- Le definizioni si possono correggere dopo il pilota, **prima** di estrarre gli altri insiemi, annotando qui il cambiamento; le risposte del pilota restano come sono.

## Modifiche dopo il pilota

### 2026-11-27 — Secondo pilota

Dopo il primo pilota (`doc/verifiche/fase-3.md`, V-F3.8) l'utente ha chiesto un **secondo pilota di 30 voci nuove** (insieme `pilota-2`). Il motivo: con tempi per voce molto sotto l'ipotesi del piano, dai soli numeri non si capisce se la quota delle classi descriva il corpus o il modo in cui si è risposto.

Fissato **prima di estrarlo**:
- Definizioni, filtri, tetto, gate e pagina di annotazione **non cambiano**.
- Le voci si estraggono con il seme `pilota-2` dallo stesso bacino, esclusi i punti del primo pilota. Nessuna delle 60 voci dei due pilota entra nella calibrazione o nel test.
- Le risposte del primo pilota restano come sono. **I due pilota non si sommano.** Quota delle classi e tempo per voce si riportano separatamente.
- La differenza tra i due non misura l'affidabilità di chi annota, perché le voci sono diverse.
- Lettura: se anche nel secondo pilota l'estremo alto dell'intervallo di Wilson al 95% per la classe meno frequente resta sotto il 30%, il Gate 3 così com'è scritto si considera non valutabile, e prima di annotare altro si decide come procedere (finding da valutare, obiettivo o ambito della Fase 3). Altrimenti il risultato non basta a dirlo, in un senso o nell'altro.
- La riannotazione di 30 voci prevista per un solo annotatore resta, su voci del secondo pilota.

### 2026-11-27 — Pagina corretta e terzo pilota

Una revisione dell'interfaccia (critique del 2026-11-27) ha trovato due difetti che toccano la validità delle risposte:
- un solo gesto (doppio clic, tasto tenuto premuto) poteva rispondere a più voci non lette, perché la pagina avanzava da sola;
- il riquadro «Come decidere» **non riportava i casi 3 e 4** e riduceva il caso 1. **Entrambi i pilota sono stati annotati con quella pagina.** Quanto abbia pesato non si sa.

Deciso dall'utente:
- La pagina si corregge: niente avanzamento automatico; definizioni e quattro casi con le parole di questo ADR; la pagina non si sposta da sola; il codice va a capo; correzioni ed errori più affidabili. **Il punto «pagina di annotazione non cambia» del secondo pilota vale solo per quello.**
- **Terzo pilota di 30 voci nuove** (`pilota-3`, seme `pilota-3`), esclusi i punti dei primi due. Domanda, definizioni, filtri, tetto e gate non cambiano.
- **La riannotazione di controllo si fa sul `pilota-3`**, almeno una settimana dopo la sua consegna, con la **stessa versione della pagina**. Sostituisce quella prevista sul secondo pilota. La soglia di accordo si fissa **prima** del secondo giro.
- Le risposte dei primi due pilota restano registrate e **non si usano per stimare la quota delle classi** né per dimensionare il test. Nessuna delle loro voci, né di quelle del terzo, entra in calibrazione o test.
- Chi prepara lo strumento non dà indicazioni sul merito delle risposte, non anticipa soglie di lettura sulle quote e non commenta gli esiti precedenti mentre un giro è aperto.

Costo: i tre pilota usano 90 punti. Restano circa 675 dei 765, per le 600 etichette di calibrazione, test e addestramento iniziale.

**Difetto del campionamento, da correggere prima di estrarre la calibrazione.** Il bacino dipende dal seme: quale regola rappresenta una riga cambia, e con essa chi entra nel tetto. Con i semi `pilota-1`, `pilota-2` e `pilota-3` si hanno 765, 759 e 755 punti; primo e terzo differiscono per 168, e i tre insieme ne coprono 871. I punti già usati non contano nel tetto delle estrazioni successive, quindi **più insiemi insieme possono superare 20 per repository e regola**. I tre pilota non ne risentono (al massimo 5). I conteggi del bacino riportati sopra valgono per il seme `pilota-1`.

### 2026-11-28 — Bacino senza seme (approvata dall'utente il 2026-11-28)

Corregge il difetto del campionamento descritto sopra. **Sostituisce**, per le estrazioni successive ai tre pilota, il «scelta dal seme» del punto «Unità» e l'ordine in cui si applica il tetto.

- **Ordine fisso:** quale regola rappresenta una riga e chi entra nel tetto dipendono da un'impronta di repository e fingerprint, senza seme né altre costanti scelte.
- **Punti usati:** occupano posto nel tetto del loro repository e della loro regola. Il tetto di 20 vale quindi per tutti gli insiemi sommati.
- **Seme:** decide solo quali punti si estraggono dal bacino. L'estrazione resta uniforme e senza stratificare.
- **Insiemi esistenti:** il comando legge da sé tutti i `*.sample.json` di `golden-set/`; l'opzione `--exclude` non c'è più, perché dimenticarla estraeva due volte lo stesso punto.
- I tre pilota non si ridisegnano. Sono stati estratti con la versione precedente del comando, che resta nella storia del repository.

Con i report del corpus il bacino senza punti usati è di **762 punti**; contando i tre pilota ne restano **674** da 15 repository, 474 dai primi cinque (V-F3.15). Valgono per quei report: una nuova scansione può cambiare il bacino. Le circa 600 etichette di calibrazione, test e addestramento iniziale lasciano un margine di 74 per le voci «non so».

### 2026-12-10 — Soglia di accordo della riannotazione (approvata dall'utente il 2026-12-10)

Fissa la soglia prevista in «Pagina corretta e terzo pilota». È stata decisa dopo la consegna del secondo giro del `pilota-3` ma **prima di confrontare i due giri**: nessuno ha visto le risposte di uno dei due giri per sceglierla.

- **Accordo semplice ≥ 85%**: sulle 30 voci, al massimo 4 risposte diverse tra primo e secondo giro.
- **Kappa di Cohen ≥ 0,60** sulle tre risposte (vero, falso positivo, non so).
- Un «non so» in uno solo dei due giri conta come disaccordo.
- Il giro è **stabile** se valgono entrambe le soglie; **non stabile** se l'accordo semplice è sotto l'85%.
- Se l'accordo semplice raggiunge l'85% ma il kappa resta sotto 0,60, l'esito è **non concluso per classi sbilanciate**: si riportano accordo, kappa e quante risposte ci sono per classe in ciascun giro.
- Se il giro non è stabile, prima della calibrazione si rivedono definizioni e pagina sulle voci in disaccordo; le risposte del primo giro non si correggono.

Su 30 voci il kappa ha un margine d'errore di circa ±0,2: per questo la soglia non sale oltre 0,60, e da solo non basta quando una classe domina.

### 2026-12-10 — Definizioni precisate e tempo minimo (approvata dall'utente il 2026-12-10)

La riannotazione del `pilota-3` non è stabile (V-F3.17). Le definizioni lasciavano due letture in punti che decidono molte risposte. Si aggiungono tre casi a quelli di «La domanda»; le scelte sono dell'utente, che le ha fatte senza riesaminare le voci in disaccordo.

5. **Librerie.** Nel codice di una libreria, ciò che un'applicazione può passare attraverso l'API pubblica conta come dato esterno, salvo che la documentazione della libreria dica che quel valore dev'essere fidato.
6. **Dati riletti dal database** (per esempio in una migrazione o in un job): contano come esterni se quel campo può essere stato scritto da un utente senza privilegi.
7. **Origine non trovata.** «Vero» o «falso positivo» richiedono di aver visto da dove arriva il dato che raggiunge il punto segnalato. Se non lo si trova nel tempo di «non so», la risposta è «non so».

**Pagina:** la prima risposta a una voce si può dare solo dopo un tempo minimo sulla voce, contato come il tempo per voce (pagina visibile e in uso). Il valore è un'opzione di `annotate.py` (`--min-seconds`, 20 secondi se non indicato) e vale per tutto il giro. Una voce che ha già una risposta si può correggere subito.

**Conseguenze:**
- La quota di «non so» può salire per il caso 7. Il margine per i «non so» è piccolo (circa 74 punti; superato lo stesso giorno da «Etichette esterne per l'addestramento», vedi la nota del 2026-12-20): se il prossimo giro lo mette a rischio si rivedono tetto o corpus.
- Le risposte dei tre pilota sono date con le definizioni precedenti e non si riannotano con queste.
- La stabilità con le nuove definizioni non è ancora misurata. Si misura prima della calibrazione, con la soglia fissata sopra.
- «Già protetto» resta da precisare: se la protezione debba essere visibile nel codice letto. (Precisato il 2026-12-20, caso 8.)

### 2026-12-10 — Etichette esterne per l'addestramento (approvata dall'utente il 2026-12-10)

Non tocca i tre pilota né la loro riannotazione.

Motivo: delle circa 630 etichette previste, 300 servono solo a cominciare l'addestramento. La ricognizione in `doc/verifiche/corpus-esterni.md` (aggiornata il 2026-12-10) non trova corpus esterni che possano sostituire calibrazione o test, ma trova etichette umane riusabili per addestrare.

Deciso:
- **Calibrazione e test non cambiano.** Domanda, definizioni, annotatore (D3-01), campione, dimensioni, separazione per repository e soglie del Gate 3 restano quelle sopra. Nessuna etichetta esterna entra in calibrazione o test, né in un loro conteggio.
- **L'addestramento può usare etichette esterne**, in un insieme a parte (`esterno-<fonte>`), mai mescolato con quelli dell'utente. D3-01 vale per il golden set: le etichette esterne non sono golden set e non si mostrano a chi annota.
- **Fonte ammessa per prima: RealVuln, Python**, fissato a un commit. Le sue etichette sono date da persone. Sul commit fissato si eseguono i plugin SAST del prodotto con gli stessi filtri di `sampling.json`; un finding prende l'etichetta della voce del catalogo che gli corrisponde (percorso, CWE, riga entro la tolleranza della fonte): «vero» per una vulnerabilità, «falso positivo» per una voce dichiarata sicura. **Un finding senza corrispondenza si scarta**: l'assenza dal catalogo non dice che sia innocuo. Le corrispondenze ambigue si scartano.
- **Etichette ricavate da regole o modelli** (per esempio i negativi di SastBench, o etichette ripulite con un LLM) si possono provare solo come insieme separato, dichiarato «debole», e si tengono solo se migliorano la misura sulla calibrazione rispetto allo stesso addestramento senza di esse.
- **Repository disgiunti:** un repository di una fonte esterna che sia anche nel corpus (`corpus.json`) si esclude dall'addestramento esterno.
- **Basi di confronto di G3.c:** si costruiscono con le sole etichette dell'utente fuori dal test (calibrazione e, se ci sono, addestramento proprio), **mai con etichette esterne**. Precisa ADR-0036, che le costruisce con le etichette di addestramento: con addestramento solo esterno la regola per `rule_id` imparerebbe da un'altra distribuzione e G3.c diventerebbe più facile da superare.
- **Etichette proprie di addestramento:** si annotano solo se la curva di apprendimento sulla calibrazione mostra che le esterne non bastano. Il bacino rimasto (674 punti, V-F3.15) resta disponibile.
- **Nel repository** stanno solo riferimenti (fonte, commit, percorso, riga, fingerprint) e etichette, con la licenza della fonte registrata. Niente codice, come per il golden set.

Conseguenze:
- Etichette a mano dopo i pilota: circa 300 (100 di calibrazione, 200 di test) invece di circa 600, con un margine più ampio nel bacino per le voci «non so».
- **Non risolve** il requisito di 60 voci della classe meno frequente nel test: dipende dal corpus del golden set, non dall'addestramento.
- RealVuln contiene app volutamente vulnerabili o generate, con vulnerabilità più evidenti di quelle dei progetti del corpus, e pochi casi di costrutto presente ma innocuo (caso 2). Il motore può imparare scorciatoie che non valgono sul corpus: lo misura la calibrazione, e lo dice il Gate 3.
- Prima di usarla vanno verificati licenza e provenienza della revisione fissata.

### 2026-12-20 — Quarto pilota per la stabilità (approvata dall'utente il 2026-12-20)

Misura la stabilità del giudizio con le definizioni precisate, **prima** di estrarre calibrazione e test. Scritta prima di estrarre il campione.

**Definizioni.** Si aggiunge un caso e si chiarisce il 7:

8. **«Già protetto».** Una protezione conta solo se chi annota l'ha vista nel codice del repository o se è un comportamento documentato della libreria usata. Se la suppone soltanto, non conta.

Il caso 7 vale quando la risposta dipende da un dato che raggiunge il punto segnalato. Non vale quando non ne dipende, come nel caso 2 (un hash debole per una chiave di cache): lì preso alla lettera lo contraddiceva.

**Prova:**
- **30 voci nuove** (`pilota-4`, seme `pilota-4`), esclusi i punti dei primi tre pilota. Filtri, tetto e gate non cambiano.
- **Due giri** della stessa persona, il secondo almeno una settimana dopo la consegna del primo e senza vederne le risposte. Il tempo minimo è di 20 secondi in entrambi.
- **Definizioni e pagina restano ferme** dall'inizio del primo giro alla consegna del secondo. Se cambiano, la prova non vale.
- **Soglie ed esiti** sono quelli di «Soglia di accordo della riannotazione»: accordo semplice ≥ 85%, kappa di Cohen ≥ 0,60, «non concluso» se le classi sono sbilanciate.
- **Calibrazione e test si estraggono solo se l'esito è stabile.** Se non è stabile si rivedono di nuovo definizioni e pagina. Se è «non concluso» decide l'utente, sui numeri pubblicati.
- Tra i due giri non si comunicano conteggi né risposte del primo. Nessuna voce del `pilota-4` entra in calibrazione o test, e le sue quote non dimensionano il test.

**Perché non le prime 30 voci della calibrazione:** le definizioni si possono correggere solo prima di estrarre gli altri insiemi; un esito negativo arriverebbe tardi.

**Costo:** 30 punti. Dei 674 rimasti ne restano 644; con circa 300 etichette a mano (calibrazione e test) il margine è di circa 344 punti, non dei 74 calcolati prima delle etichette esterne. Resta aperto se il bacino dia le 60 voci della classe meno frequente che il test richiede.
