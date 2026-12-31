# Revisione del server RWS: da Poco a httplib + TK4CPP

> **Nota (2026-12-30):** questo documento descrive la versione 2. Da allora Poco è stato rimosso: SQL passa per
> `TK4CPP::DB` (SOCI/SQLite3) e i plugin per `rws::DynLib`; Casbin è opzionale (`RWS_ENABLE_CASBIN`, OFF di default).
> Per lo stato aggiornato vedere `README.md` e `TODO.md` (in inglese).

Questo documento descrive la revisione del progetto caricato (`RWS.zip`, sorgenti di `Sdk/` e `Server/`),
le modifiche fatte nella versione 2, come è stata verificata e cosa resta aperto.

## 1. Sintesi

- Il codice originale **non compila** con GCC 13.3 e Poco 1.11: ci sono errori di include (maiuscole/minuscole
  dei nomi, `sdk.h` al posto di `SDK.h`, `rws.h` al posto di `Rws.h`), una lambda con tipo sbagliato in `Entity.cpp`
  e un riferimento a `Poco::SHA2Engine512` che in Poco 1.11 non esiste.
- Ci sono tre problemi di sicurezza seri: il segreto JWT è scritto nel sorgente (`"HiAll"`), all'avvio viene creato
  l'utente `admin`/`admin` e un utente chiamato `Pippo` viene reso amministratore, le password sono hashate con un
  salt generato da `Poco::Random` (non crittografico) e con PBKDF2 a 4096 iterazioni.
- Il supporto HTTPS non è mai stato compilato: la definizione `CPPHTTPLIB_OPENSSL_SUPPORT` è commentata in `Server.cpp`.
- La versione 2 usa **httplib** per HTTP e HTTPS (scelta a tempo di configurazione), **TK4CPP** per crittografia,
  JWT, JSON e XML, e mantiene **Poco** solo per `Poco::Data` (SQLite/PostgreSQL) e `Poco::SharedLibrary`
  (plugin), cioè dove TK4CPP non offre una alternativa.
- La versione 2 compila, il self-test passa (25 controlli) e il server è stato provato su HTTP e HTTPS.
- Cambiano il formato delle password salvate e la chiave dei token: vedi la sezione 7.

## 2. Stato del codice originale

Verifica eseguita con `g++ -std=c++20 -fsyntax-only` file per file, include di TK4CPP/Poco/casbin/jwt-cpp/httplib:

| File | Errore |
| --- | --- |
| `Sdk/src/AuthBase.cpp` | include `RwsSdk/rws.h` (il file è `Rws.h`) |
| `Sdk/src/AuthDB.cpp`, `Rws.cpp`, `DbHandler.cpp`, `AuthHandler.cpp` | include `sdk.h` / `RwsSdk/sdk.h` (il file è `SDK.h`) |
| `Sdk/src/Entity.cpp` | la lambda di `visit(GroupSet&)` accetta `pair<string, shared_ptr<User>>` da una mappa di `shared_ptr<Group>` |
| `Sdk/src/HashHandler.cpp` | `Poco::SHA2Engine512` non esiste in Poco 1.11 |
| `Sdk/src/SDK.cpp` | `std::filesystem` usato senza `<filesystem>` |
| `Sdk/include/RwsSdk/DbHandler.h` | dichiarazione `class Poco::Data::RecordSet;` non valida |

Il file `Rws.h` usa `httplib::` senza includere `httplib.h` (l'include è commentato): funziona solo grazie
all'include indiretto da `sdk.h`.

## 3. Problemi trovati e stato nella versione 2

Gravità: **Critico** (sicurezza grave), **Alto** (errore funzionale o crash), **Medio**, **Basso**.

| # | Gravità | File originale | Problema | Stato v2 |
| --- | --- | --- | --- | --- |
| 1 | Critico | `JWTHandler.cpp` | Chiave HS256 fissa `"HiAll"`: chiunque legga il sorgente può firmare token di qualsiasi utente e ruolo. | Corretto. La chiave è caricata da file (`JWT/KeyFile`, POSIX, file privato) o da `RWS_JWT_SECRET`. Senza chiave il server non parte. |
| 2 | Critico | `Server.cpp` | `createUser("admin","admin")` a ogni avvio; utente `Pippo` reso `rws_admin`. | Corretto. Nessun account predefinito: l'amministratore si crea solo con `RWS_BOOTSTRAP_ADMIN_USER` e `RWS_BOOTSTRAP_ADMIN_PASSWORD`. |
| 3 | Critico | `HashHandler.cpp` | Salt da `Poco::Random` (generatore non crittografico, seme prevedibile); PBKDF2-SHA512 a 4096 iterazioni troncato a 20 byte; confronto password non a tempo costante (`==`). | Corretto con `TK4CPP::Crypto::hashPassword/verifyPassword`: PBKDF2-SHA256, 600 000 iterazioni, salt casuale da OpenSSL, formato PHC, confronto a tempo costante. |
| 4 | Alto | `Server.cpp` | `argv[1]` letto prima di controllare `argc` (con zero argomenti è UB). | Corretto (controllo `argc < 2`, messaggio d'uso). |
| 5 | Alto | `Server.cpp` | Percorsi Windows hardcoded (`C:\Development\...`) per il modello e le policy Casbin. | Corretto: i percorsi sono relativi alla cartella base (`config/ACL/`). |
| 6 | Alto | `Rws.cpp`, `Server.cpp` | HTTPS mai attivo: `CPPHTTPLIB_OPENSSL_SUPPORT` commentato; lettura di `SSL/CertificateFile` solo sotto `#ifdef`; `m_sslCert` non usato. | Corretto: opzione CMake `RWS_ENABLE_TLS`, `<SSL><Enabled>` in `server.xml`, `httplib::SSLServer` creato solo se abilitato. Se HTTPS è richiesto in una build senza OpenSSL, il server rifiuta di partire con un messaggio chiaro. |
| 7 | Alto | `Server.cpp` | Ramo di pre-routing mai raggiunto: `user` è sempre `"*"`, quindi `user.empty()` non è mai vero, il redirect 302 non viene mai inviato e il codice dopo i `return` è morto. Il controllo anonimo usa `req.target` (con query string), quello autenticato `req.path`. | Corretto: un solo flusso; le policy usano sempre `req.path`. Le risposte sono 401 (anonimo) e 403 (autenticato senza permesso). |
| 8 | Alto | `Entity.cpp` | `Group::getUsers`, `hasUser`, `addUser` non hanno `return`: comportamento indefinito. | Corretto: implementate. |
| 9 | Alto | `AuthDB.cpp` | `getUsers` costruisce SQL non valido (`WHERE` dopo il `JOIN` e prima di `ORDER BY`) e fa `bind` senza segnaposto. | Corretto: query unica con `WHERE` opzionale e parametro legato. |
| 10 | Alto | `AuthDB.cpp` | `setRolePermission` con `REMOVE` usa la colonna `username` (inesistente in `auth_role_permissions`) e parametri in ordine sbagliato. | Corretto. Mappatura dei metodi HTTP completata (PATCH, OPTIONS). |
| 11 | Alto | `AuthDB.cpp` | `update` e `remove` restituiscono `OK` senza fare nulla. | Corretto: `update` cambia la password (PBKDF2), `remove` elimina utente e ruoli dopo la verifica della password, in una transazione. Testato nel self-test. |
| 12 | Alto | `AuthDB.cpp` | `affectedRowCount()` non esiste in `Poco::Data::Statement` 1.11: il codice non compilava. | Corretto: verifica di esistenza con `SELECT COUNT(*)`, poi `DATANOTFOUND`. |
| 13 | Alto | `AuthHandler.cpp` | Metodi che dereferenziano `m_authClass` senza controllo se `auth.xml` manca (crash). `create()` restituisce `OK` anche senza back end. | Corretto: `FAILED` con messaggio se non configurato. |
| 14 | Alto | `Rws.cpp` | `Poco::SharedLibrary` è una variabile locale: la libreria può essere scaricata al termine del ciclo mentre i puntatori alle funzioni restano nelle route. Inoltre `canonical()` lancia eccezione se il file non esiste. | Corretto: le librerie sono tenute in `m_libraries` per tutta la vita del server; il file è controllato con `exists` prima di `canonical`. Da verificare con un plugin reale (vedi sezione 8). |
| 15 | Alto | `FileSystemHandler.cpp` | `canonical(auth.xml)` lancia eccezione se il file è opzionale e manca: il server non parte senza `auth.xml`. | Corretto: `absolute()`. |
| 16 | Alto | `Application.cpp` | Dereferenze nulle: `Application::load` senza `<Library>`, `Service::getFuncName` senza `<Execution>`. Liste DOM di Poco (`NodeList`, `NamedNodeMap`) non rilasciate. | Corretto: controlli di nullità; parsing con TK4CPP::XML, con nodi gestiti tramite `shared_ptr`. |
| 17 | Alto | `AuthDB` / `DbHandler` | Una `Poco::Data::Session` è usata dai thread di httplib senza sincronizzazione. | Parziale: `AuthDB` ha un mutex su ogni operazione. `DbHandler::runQuery` non è protetto (vedi punto 22). |
| 18 | Medio | `AuthorizationHandler.cpp` | Le appartenenze ai gruppi (`addUserToGroup`) sono solo in memoria: al riavvio vanno perse. `loadPolicies` ignora le righe `g`. | Aperto (vedi sezione 8). Con le variabili di bootstrap l'admin è ricreato a ogni avvio. |
| 19 | Medio | `Casbin` | `Enforcer` usato da più thread senza mutex. | Aperto: da proteggere con un mutex o da usare in sola lettura dopo l'avvio. |
| 20 | Medio | `Server.cpp` | Risposta 400 per token non validi; 401 per utente autenticato ma non autorizzato. | Cambiato in 401 (token non valido) e 403 (non autorizzato). È un cambio di comportamento. |
| 21 | Medio | `SDK.cpp` | `headers.emplace("Content-Type", ...)`: non sovrascrive header già presenti. | Corretto con `set_header`. |
| 22 | Medio | `DbHandler.h` | `runQuery`, `runInsertQuery`, `runUpdateQuery` accettano SQL come testo: rischio di SQL injection se usati con dati esterni. | Aperto: l'API va sostituita con statement parametrizzati. |
| 23 | Medio | `Server.cpp` | `Access-Control-Allow-Origin: *` su tutte le risposte, anche autenticate. | Invariato: è una scelta di policy da confermare. |
| 24 | Medio | `JWTHandler.cpp` | Issuer fisso `auth0`, nessun `iat`/`jti`, nessuna revoca. | Invariato (lo gestisce TK4CPP::JWT). |
| 25 | Medio | `Server.cpp` | Nessuna gestione di SIGINT/SIGTERM; log su `std::cout` bufferizzato. | Aperto. |
| 26 | Basso | vari | Errori di battitura nei reason phrase (`"Non - Authoritative Information"`), `Servicies` nel XML, include mancanti (`<iostream>`, `<fstream>`, `<sstream>`, `<type_traits>`, `<memory>`). | Corretto. `Servicies` resta accettato, con `Services` come alternativa. |
| 27 | Basso | `Rws.h` | `getDbSession` e altri ritorni `const` su puntatori: avvisi `-Wignored-qualifiers`. | Invariato (API pubblica mantenuta). |
| 28 | Basso | `FileSystemHandler.cpp` | `get()` ricrea l'istanza a ogni chiamata con base diversa; costruttore di default lascia i campi vuoti senza segnalarlo. | Invariato, da semplificare. |

## 4. Mappatura delle librerie

| Uso nell'originale | Sostituto nella v2 | Note |
| --- | --- | --- |
| HTTP (`httplib`, già presente) | `cpp-httplib` in `3rdParty/cpp-httplib` | Ora con HTTPS opzionale. |
| `Poco::Random`, `Poco::PBKDF2Engine`, `HMACEngine`, `SHA2Engine` | `TK4CPP::Crypto` (`hashPassword`, `verifyPassword`) | Formato PHC, PBKDF2-SHA256. Vedi sezione 7. |
| `Poco::JSON` (risposte, serializzazione entità) | `TK4CPP::JSON` (backend NLOHMANN) | |
| `Poco::XML` (server.xml, db.xml, auth.xml, applicazioni) | `TK4CPP::XML` (backend LIBXML2) con helper `RwsSdk/XmlUtil.h` | |
| `Poco::Base64Decoder` (include non usato) | rimosso | `TK4CPP::Encode` non serve per ora. |
| `jwt-cpp` + `JWTHandler` | `TK4CPP::JWT::JWTHandler` tramite il wrapper `rws::JWTHandler` | jwt-cpp resta in `3rdParty` perché TK4CPP lo usa. |
| `Poco::Data` (SQLite, PostgreSQL) | invariato | TK4CPP::DB richiede SOCI, non presente: vedi sezione 8. |
| `Poco::SharedLibrary` (plugin) | invariato | Nessun equivalente in TK4CPP. |
| `casbin` | invariato, in `3rdParty/casbin-cpp` | |

## 5. Struttura e configurazione

Struttura del progetto:

```
CMakeLists.txt         opzioni RWS_ENABLE_TLS, RWS_ENABLE_POSTGRESQL, RWS_BUILD_TESTS
3rdParty/              cpp-httplib, casbin-cpp, TK4CPP, jwt-cpp, nlohmann-json (vedi 3rdParty/README.md)
Sdk/                   libreria RwsSdk (condivisa)
Server/                eseguibile Rws
tests/SdkSelfTest.cpp self-test (RWS_BUILD_TESTS=ON)
config/                esempi di server.xml, db.xml, auth.xml, ACL/
docs/archive/REVIEW.md questo documento (archiviato)
```

Opzioni CMake:

| Opzione | Default | Significato |
| --- | --- | --- |
| `RWS_ENABLE_TLS` | `ON` | Compila il supporto HTTPS (richiede OpenSSL 3). |
| `RWS_ENABLE_POSTGRESQL` | `OFF` | Compila il connettore PostgreSQL (richiede libpq). |
| `RWS_BUILD_TESTS` | `OFF` | Compila `rws_selftest`. |

Le librerie di TK4CPP sono costruite con i soli moduli usati: `Crypto`, `JSON` (NLOHMANN), `JWT`, `XML` (LIBXML2),
`Thread`, `Utility`.

Variabili d'ambiente:

| Variabile | Uso |
| --- | --- |
| `RWS_JWT_SECRET` | Chiave di firma, se `JWT/KeyFile` non è impostato. Almeno 32 byte. |
| `RWS_BOOTSTRAP_ADMIN_USER`, `RWS_BOOTSTRAP_ADMIN_PASSWORD` | Crea (se manca) l'amministratore, il ruolo `rws_admin` e l'appartenenza al gruppo. |

## 6. Verifiche eseguite

- **Compilazione** della v2 con GCC 13.3, CMake 3.28, Poco 1.11.0, OpenSSL 3.0.13, libxml2, cpp-httplib 0.73.0,
  casbin-cpp, TK4CPP 1.7.0 (moduli elencati sopra), build Debug con TLS: nessun errore e nessun avviso con le opzioni di default.
- **Compilazione senza TLS**: `Rws.cpp` e `Server.cpp` controllati con `-fsyntax-only -Wall -Wextra` senza
  `CPPHTTPLIB_OPENSSL_SUPPORT`: nessun errore. Build completa senza TLS **non eseguita**.
- **Self-test** (`rws_selftest`, 25 controlli): risposte JSON di `UserSet` e della risposta; creazione utente con hash PBKDF2;
  utente duplicato rifiutato; autenticazione giusta/sbagliata/inesistente; token valido, manomesso e malformato;
  `deleteUser` su utente inesistente; chiave JWT corta rifiutata; `db.xml` valido e senza `ConnString`; `auth.xml` opzionale.
  Esito: tutti i controlli passati.
- **HTTP** (porta 18080, configurazione di prova): richiesta anonima → `401` con `WWW-Authenticate: Bearer`;
  `OPTIONS` → `200` con `Access-Control-Allow-Methods`; token non valido → `401`; token di un utente senza ruolo → `403`;
  token di `admin` (ruolo `rws_admin`, creato con il bootstrap) su `/api/test` → passa il controllo di autorizzazione e
  ottiene `404`, perché nel test non c'è nessun plugin con quella route; richiesta anonima con query string → `401`.
- **HTTPS** (porta 18443, certificato autofirmato): richiesta anonima → `401`; HTTP semplice verso la porta TLS → nessuna risposta.
- **Non verificato**:
  - caricamento di un'applicazione reale (plugin con `onLoad` e servizi): non c'è un plugin di esempio nell'archivio;
  - login via `/auth/v1/login`: dipende dal plugin di autenticazione, che non è nell'archivio;
  - build con PostgreSQL (libpq non installato);
  - build su Windows (il codice di `Application`, `Rws` e `JWTHandler` non è stato provato su MSVC).

## 7. Cambiamenti che richiedono attenzione

- **Password**: il formato salvato cambia (`password` contiene una stringa PHC; `salt` resta vuoto). Le password
  esistenti non sono verificabili con il nuovo codice. In realtà il codice originale non compilava con Poco 1.11, quindi
  non è chiaro con quale versione di Poco siano stati generati i dati: non è stata scritta una migrazione. Gli utenti
  devono essere ricreati o reimpostati.
- **Token JWT**: la nuova chiave invalida tutti i token emessi con `"HiAll"`. Quei token erano comunque falsificabili.
- **Codici HTTP**: token non valido 401 (prima 400); utente autenticato senza permesso 403 (prima 401).
- **Schema del database di autenticazione**: il progetto originale non contiene lo schema SQL. La v2 assume le tabelle
  `auth_user(username, password, salt)`, `auth_role(rolename, description)`, `auth_user_roles(username, rolename)` e
  `auth_role_permissions(rolename, permission, resource, action)`. Il self-test crea queste tabelle; vanno verificate
  rispetto allo schema reale.
- **Query con segnaposto**: tutte le query di `AuthDB` usano `?`, che funziona con SQLite. Per PostgreSQL si presume che
  Poco traduca `?` in `$n`: non è stato verificato con un server reale.
- **Piattaforma**: la chiave JWT da file richiede POSIX (`O_NOFOLLOW`, controllo dei permessi). Su Windows va usata
  la variabile `RWS_JWT_SECRET`.

## 8. Aperti e prossimi passi

1. **Appartenenze Casbin persistenti** (punto 18): salvare i gruppi (righe `g`) su file o nel database e caricarli all'avvio,
   oppure derivarli dal database di autenticazione.
2. **Thread-safety di Casbin** (punto 19) e di `DbHandler::runQuery` (punto 17 e 22): sostituire le query testuali con statement
   parametrizzati; proteggere `Enforcer` con un mutex.
3. **TK4CPP::DB** (SOCI): sostituirebbe `Poco::Data` con un backend indipendente, ma richiede SOCI in `3rdParty`. Va deciso se
   vale la pena farlo ora.
4. **Plugin**: scrivere un'applicazione di prova (`onLoad` + un servizio) per verificare il caricamento e la vita delle librerie
   (punto 14). `Poco::SharedLibrary` resta la dipendenza più vecchia.
5. **Politica CORS** (punto 23) e **gestione dei segnali** con arresto pulito (punto 25).
6. **JWT**: decidere issuer configurabile, `iat` e `jti` (punto 24).
7. **Build senza TLS** completa e build su Windows.

## 9. Note sui sorgenti forniti

Nell'archivio mancano: le applicazioni (`apps/`), i file di configurazione reali, lo schema SQL, i file ACL,
l'eventuale plugin di login e la cartella `3rdParty`. Per questo le configurazioni in `config/` sono esempi e le
assunzioni della sezione 7 vanno confermate.
