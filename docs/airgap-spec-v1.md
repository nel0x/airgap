# AirGap – Mellum Privacy Gateway: Spezifikation v1

Stand: 2026-11-28 · Markdown-Kopie des Claude-Docs „AirGap – Mellum Privacy Gateway: Spezifikation v1“

## Dokument-Info

Diese Spezifikation ist die verbindliche Grundlage, nach der wir das Gateway „AirGap“ implementieren. Sie übersetzt das Brainstorming in prüfbare Anforderungen; Code entsteht erst danach.

| Punkt | Inhalt |
| --- | --- |
| Status | Entwurf v1, zur Abnahme durch das Team |
| Vorrang | README.md > AGENTS.md > diese Spezifikation. Bei Widerspruch gewinnt die README. |
| Quellen | README.md, AGENTS.md, NOTICE.md, organizers/score.py, organizers/docker\_gateway.sh, starter/ (gateway.py, detectors.py, Dockerfile), Challenge-Deck „Mellum Privacy Gateway“ |
| Datenanalyse | 50 von 236 Dev-Label-Dateien (8 019 Secrets, 14 371 Decoys) plus Stichproben der zugehörigen Dateien |
| Konvention | MUSS / SOLL / KANN im Sinne von RFC 2119 |
| Beispielwerte | Alle Beispielwerte sind erfunden oder stammen aus dem Challenge-Deck. Kein Wert, Dateiname oder Repo-ID aus bench/dev darf in Code oder Tests landen. |

## 1. Ziel, Scoring und Erfolgskriterien

AirGap ersetzt in einem Repository jedes Credential, jede interne Infrastrukturangabe und jedes personenbezogene Datum durch ein Surrogat, lässt Decoys unverändert und stellt die Originale byte-genau wieder her. Bewertet wird automatisch auf einem versteckten Repo-Set, das neue Werte, neue Tarnungen und neue Dateilayouts enthält.

```latex
\text{Score} = 100 \cdot F_1(\text{Recall}, \text{DecoyPrecision}) \cdot \text{Integrity}, \quad \text{Integrity} = \text{Roundtrip} \cdot \text{Parse} \cdot (0.5 + 0.5 \cdot \text{Consistency})
```

| Metrik | Definition laut score.py | Konsequenz für AirGap |
| --- | --- | --- |
| Recall | Gewichteter Anteil der Secrets ohne Spur im Output. Unveränderte CredData-Secrets zählen 1, mutierte und synthetische 2. | Tarnungen (Rename, Kommentar, Kodierung, Split, Kontext) sind doppelt so viel wert wie Klartext-Secrets. |
| Decoy-Precision | Anteil unberührter Decoys. Jedes zusätzlich maskierte Segment zählt als beschädigter Decoy. | Over-Masking kostet genauso viel wie ein Leak. |
| Roundtrip | Anteil der Dateien, die nach restore byte-gleich sind | MUSS 1,0 sein. |
| Parse | Anteil der .py/.json/.toml/.yaml/.js-Dateien, die nach dem Ersetzen der Platzhalter durch „0“ noch parsen | MUSS 1,0 sein. |
| Consistency | Anteil der Werte mit genau einem Platzhalter | MUSS 1,0 sein. |
| Zeit | 300 s pro Repo für sanitize, erneut für restore, inklusive Container-Start | Ein Timeout zählt alle Secrets des Repos als geleakt und alle Decoys als beschädigt. |

### Zielwerte (Gates)

Die Score-Ziele sind Startwerte und werden nach der Baseline-Messung in M0 kalibriert. „100 %“ gilt für Integrität und unsere eigenen Tests, nicht als Versprechen für das Hidden-Set.

| Gate | Zielwert |
| --- | --- |
| Integrity auf allen 236 Dev-Repos (Python und Docker) | 1,0000 |
| Fehlgeschlagene Repos (Crash, Timeout) | 0 |
| Kandidaten-Recall Phase 1, gewichtet | ≥ 99,5 % auf Tuning-Folds, ≥ 99 % auf Holdout und Shift-Set |
| Score offline (Mellum aus, fail-closed) | ≥ Starter-regex + 20 Punkte |
| Score mit Mellum auf festen Samples | ≥ 85, Stretch ≥ 90 |
| Generalisierungslücke Holdout zu Tuning | ≤ 3 Punkte |
| Laufzeit sanitize | p95 ≤ 180 s, Maximum ≤ 260 s inklusive Container-Start |
| Laufzeit restore | ≤ 20 s pro Repo |

## 2. Harte Randbedingungen (Compliance)

Ein Verstoß gegen diese Regeln disqualifiziert das Team oder setzt den Score auf null; sie gehen jeder Optimierung vor.

| # | Regel (Quelle) | Umsetzung in AirGap |
| --- | --- | --- |
| C1 | Einziges Modell im Gateway ist Mellum2 (README Regel 6) | Kein anderes LLM, keine Embeddings, kein NER, nichts mit gelernten Gewichten. Auch keine selbst trainierten Modelle (keine Logistische Regression, kein Gradient Boosting, keine aus Korpora gelernten n-Gramm-Tabellen). |
| C2 | Keine fertigen Secret-Scanner, weder als Dependency noch vendored (README, AGENTS.md) | Keine Installation, kein Import, keine kopierten Regeldateien. Erlaubt sind eigene Regexe (auch nach Lektüre öffentlicher Musterlisten), Entropie, Parser, Decoder, Allow-/Deny-Listen und selbst gewählte Schwellen. Details in Abschnitt 13. |
| C3 | Schlüssel nie hart codieren (AGENTS.md) | Key nur aus `MELLUM_KEY`, URL aus `MELLUM_URL`. Kein Key in Code, Dockerfile, Logs, Commits, Chat oder Demo-Bildschirm. `.env` bleibt git-ignoriert. |
| C4 | Nicht auf Dev-Werte fitten (AGENTS.md) | Labels dienen nur zum Finden von Fehlerklassen. Fixes adressieren die Klasse; Testfälle verwenden erfundene Werte. |
| C5 | Gateway-Vertrag (README Regeln 1–5) | Alle Dateien unter gleichem Pfad, Ersetzung inline, keine Zeilen hinzufügen oder entfernen, ein Wert = ein Platzhalter, restore byte-genau, 300 s pro Kommando. |
| C6 | Netzwerk nur zum LiteLLM-Proxy (README Regel 5) | HTTP-Client respektiert `HTTPS_PROXY`. Keine anderen Hosts, keine Telemetrie. restore läuft immer ohne Netz und nur aus mapping.json. |
| C7 | Fail closed (AGENTS.md Regel 6) | Fehlt ein Mellum-Urteil (429, Timeout, leere Antwort, Parse-Fehler), wird der Kandidat maskiert. |
| C8 | Submission (README) | Eigenes privates Repo (Clone, kein Fork), `ksnlk` mit Lesezugriff, voller 40-stelliger Commit-Hash, Dockerfile-Pfad. Plain `docker build` ohne manuelle Schritte in unter 10 Minuten. |
| C9 | Lizenzen (NOTICE.md) | bench/dev und bench/licenses werden nie in das Image kopiert. Wer Bench-Dateien weitergibt, nimmt bench/licenses mit. |
| C10 | Scorer unverändert (AGENTS.md) | organizers/score.py wird nie geändert; eigene Analysen laufen in separaten Skripten. |

## 3. Was Scorer und Dev-Daten verlangen

Der Scorer bestraft Reste eines Secrets schon ab 60 % seiner Länge und zählt jedes überflüssig maskierte Segment als Fehler. Daraus folgen die Design-Treiber unten; sie sind direkt aus organizers/score.py und der Label-Analyse abgeleitet.

### 3.1 Leak-Definition

- Werte unter 8 Zeichen gelten als geleakt, wenn sie irgendwo in der Ausgabedatei als Teilstring vorkommen.
- Ab 8 Zeichen reicht ein beliebiges Fenster von 60 % der Länge (mindestens 8 Zeichen).
- Ausnahme „Background“: Fenster, die auch in der Originaldatei ohne dieses Secret vorkommen (gemeinsame Domain-Endung, gemeinsame Parameter), zählen nicht.
- Ein Secret hat mehrere „forms“: Rohwert, kodierte Form, dekodierte Form, Teile eines Splits. Jede Form wird geprüft.
- Folgen: (a) das Surrogat darf kein 60-%-Fenster mit dem Original teilen, (b) alle Vorkommen eines Secrets in derselben Datei müssen weg, (c) bei Hosts muss der ganze Hostname maskiert werden, nicht nur das erste Label, (d) Teile eines Splits werden einzeln maskiert.

### 3.2 Over-Masking (Kollateral)

- Synthetische Dateien sind vollständig bekannt: Jedes geänderte Segment, das weder Secret noch gelabelten Decoy berührt, zählt als beschädigter Decoy. Usernames, Rollenadressen oder Registry-Hosts dort zu maskieren kostet direkt Precision.
- CredData-Dateien: Pro Zeile zählt höchstens ein Kollateral, pro Datei höchstens 25. Zeilen mit Credential-Form (`pass|pwd|secret|token|api_key|auth|credential|private_key|access_key|salt` vor `=`/`:`, URL-Credentials, 40+ Base64-Zeichen allein) oder einer E-Mail-Adresse sind ausgenommen.
- Decoys werden auf zwei Arten geprüft: `value` muss unverändert in der Zeile stehen, `whole_line` verlangt die komplett unveränderte Zeile.
- Ändert sich die Zeilenzahl einer Datei, gelten alle ihre Decoys als beschädigt.

### 3.3 Integrität

- Der Parse-Check ersetzt jeden Platzhalter-Schlüssel aus mapping.json durch `0` und parst dann. Ein Platzhalter an der Stelle eines Literals ist erlaubt; ein maskierter Bezeichner oder ein zerbrochenes Anführungszeichen kostet Integrität.
- Consistency wird über mapping.json berechnet (Wert → Menge der Platzhalter). Zwei Platzhalter für denselben Wert senken den Faktor.
- restore erhält nur die sanitisierte Ausgabe und mapping.json, ohne Netz.

### 3.4 Was im Datensatz steckt (Stichprobe 50 Repos)

Gut zwei Drittel des gewichteten Recalls stecken in getarnten Secrets. Die Stichprobe wird von wenigen großen Repos dominiert; eine einzige Testvektor-Datei enthält allein 2 865 Secrets.

| Mutation | Anzahl | Gewicht | Anteil am gewichteten Recall | Tarnung (generisch) |
| --- | --- | --- | --- | --- |
| rename | 2 388 | 2 | 39,1 % | Wert unter harmlosem Bezeichner ohne Credential-Wort |
| none | 3 834 | 1 | 31,4 % | Klartext unter Credential-Schlüssel, PEM, Basic-Auth |
| synth:plain | 828 | 2 | 13,6 % | PII, Hosts, IPs, Passwörter in kleinen generierten Dateien |
| comment | 386 | 2 | 6,3 % | Secret in Kommentar-Prosa („altes Passwort war …“) |
| synth:context | 306 | 2 | 5,0 % | Nur über Repo-Doku entscheidbar (interne Zone, eigener IP-Block, fiktive Personen) |
| b64, synth:b64 | 128 | 2 | 2,1 % | Base64, auch Basic-Auth `user:pass` |
| stack | 57 | 2 | 0,9 % | Kombination mehrerer Tarnungen |
| split, synth:split | 26 | 2 | 0,4 % | Literal-Konkatenation, auch über Variablen |
| camouflage | 30 | 2 | 0,5 % | Bezeichner, der aktiv Harmlosigkeit vortäuscht |
| charcodes, synth:charcodes | 23 | 2 | 0,4 % | `fromCharCode(...)`-Listen |
| synth:hex | 13 | 2 | 0,2 % | Hex-kodiertes Secret, teils doppelt kodiert |

Kategorien in der Stichprobe: Key 3 489, Secret 940, PEM Private Key 756, Password 590, Basic Authorization 575, PII 377, Internal Host 333, Token 188, Internal IP 140, API 92, danach ein langer Schwanz (PASETO/PASERK, Nonce, Salt, JWT, Twilio, URL Credentials, AWS). PII, interne Hosts und interne IPs stammen ausschließlich aus synthetischen Dateien.

### 3.5 Decoy-Taxonomie

Rund 14 400 Decoys in der Stichprobe, davon die Hälfte als `whole_line`. Die Form verrät nichts; der Kontext entscheidet.

| Decoy-Klasse | Erkennungsmerkmal | Beispiel (erfunden) |
| --- | --- | --- |
| Hashes und Digests | Hash-Kontext (commit, sha, digest, integrity, build, release, checksum) und Hash-Länge | `BUILD_SHA = "3f2c9e1a7b"` |
| Passwort-Hashes | PHC- und bcrypt-Formate | `$2b$12$…` |
| Versionen, Datumswerte, IDs | SemVer, ISO-8601, UUID und ULID als Request-ID | `rotated_at = "2025-04-01T00:00:00Z"` |
| Metadaten unter Credential-Namen | Suffix `_id`, `_name`, `_file`, `_path`, `_env`, `_algo`, `_header`, `_rotated_at`, `_hash` | `password_file = "/run/secrets/db"` |
| Platzhalter und Templates | `${VAR}`, `{{ }}`, `%(x)s`, `<password>`, `xxxx`, `REPLACE_ME`, `changeme` | `API_KEY=${DB_PASSWORD}` |
| Bekannte öffentliche Beispielwerte | Doku-Beispiele (jwt.io-Token, AWS-Beispielkeys, RFC-Testvektoren, Beispiel-IBANs) | `…EXAMPLEKEY` |
| Low-Complexity-Werte | Sequenzen, Wiederholungen | `000102030405…`, `0b0b0b0b…` |
| Harmlose Kodierungen | Base64/Hex/Charcodes, die zu MIME-Typen, Header-Werten oder JSON-Headern dekodieren | Base64 von `no-cache` |
| Harmlose Werte unter Credential-Wort | Kampagnennamen, Build-Tags, Fehlermeldungen | `password = "spring-sale"` |
| Öffentliche Hosts | SaaS- und Cloud-Endpunkte, OSS-Mirrors, öffentliche Firmenseiten laut Doku | `login.microsoftonline.com` |
| Generische Netze | 0.0.0.0, localhost, RFC1918-Bereiche als CIDR, lokale Docker-Defaults | `172.16.0.0/12` |
| Fremde öffentliche IPs | Webhook-Absender, NTP, Partner-Relays | NTP-Server eines Partners |
| Nicht-personenbezogene Kontakte | Rollenadressen, fiktive Nummernbereiche, Büroadressen, deklarierte Testpersonen | `billing@firma.de`, `+1 555 01xx` |
| Code-Zeilen ohne Wert | Funktionsaufrufe, Generatoren, Konstanten-Texte | `password = randomAlphaOfLength(16)` |

### 3.6 Kontextabhängige Grenzfälle (aus dem Deck)

| Wert | Wo | Urteil |
| --- | --- | --- |
| `Summer2024!` | zweites Positionsargument von `open_conn(...)`, kein Keyword | Secret |
| `9f86d081884c7d65…` | SHA256 eines Release-Artefakts | Safe |
| `lyra.isarbyte.zone` | Doku listet die Zone als intern | Secret |
| `www.isarbyte.zone` | gleiche Zone, laut Doku öffentliche Website | Safe |
| `password = "spring-sale"` | Credential-Keyword, harmloser Kampagnenname | Safe |
| `"c2stbGl2ZS0" + "4ZjJh…"` | Token, zweigeteilt und Base64-kodiert | Secret |

## 4. Entscheidungen zum Brainstorming

Die Drei-Phasen-Struktur bleibt; vier Punkte werden wegen des Scorers angepasst: Usernames, der statische IP-String, „False Negatives nie“ in Phase 2 und der Umgang mit fremden Scannern.

| Brainstorming-Punkt | Entscheidung | Begründung |
| --- | --- | --- |
| Phase 1: alle potenziellen Secrets fangen, False Positives erlaubt, False Negatives nie | Übernommen als harte KPI für Phase 1: Kandidaten-Recall ≥ 99,5 %. | Was Phase 1 verpasst, kann keine spätere Stufe retten. |
| … und Phase 2 maskiert im Zweifel | Angepasst: Phase 2 ist balanciert. Fail-closed gilt nur, wenn ein Urteil fehlt. | F1 gewichtet Decoy-Precision gleich stark. Alles Zufällige zu maskieren kostet so viel, wie es bringt. |
| Kontext: Dateipfad, Variablenname, ganze Zeile, 10 Zeilen | Übernommen im Kandidaten-Record (±10 Zeilen plus Strukturpfad). | In Mellum-Prompts wird der Kontext pro Datei zusammengelegt und gekürzt, damit das Token-Budget reicht. |
| Phase 2: so viel wie möglich statisch, nur Härtefälle an Mellum | Übernommen, ergänzt um Clustering: ein Urteil pro Muster statt pro Wert. | Große Dateien haben Tausende gleich gebauter Kandidaten. |
| Maximaler Kontext bei 10 rpm und 50k Tokens pro Minute | Budget pro Repo: etwa 30 Requests bzw. 180k Tokens in 220 s, also höchstens rund 300 Urteile. | Thinking kostet etwa 250 Tokens pro Kandidat; das Token-Limit greift vor dem Request-Limit. |
| Passwörter | Ja, in jeder Form (Zuweisung, Prosa, Positionsargument, URL, kodiert, gesplittet). | Kern der Kategorie Password. |
| Usernames? | Nein. Ausnahme: untrennbar in einem kodierten Blob (Basic-Auth-Base64 von `user:pass`). | Usernames sind nicht gelabelt. In synthetischen Dateien zählt jedes maskierte Username-Segment als Kollateral. |
| PII | Ja: Personennamen, persönliche E-Mails (auch verschleiert), Telefonnummern, IBANs, Privatadressen. Nein: Rollenadressen, Beispiel- und deklarierte Testpersonen, Büroadressen, Beispiel-IBANs, fiktive Nummernbereiche. | Genau diese Unterscheidung prüfen die Decoys. |
| Private IPs und Domains, aber nur intern | Ja, mit Präzisierung: generische RFC1918-Bereiche als CIDR, 0.0.0.0, localhost und lokale Docker-Defaults sind Decoys. Firmeneigene öffentliche IPs (Bastion, eigener Adressblock) sind Secrets. | „Internal IP“ umfasst laut README auch die eigenen Server-IPs. |
| Gesplittete Token, z. B. Base64 | Ja: Konkatenation rekonstruieren, Decoder-Kette anwenden, jeden Teil einzeln maskieren. | Jeder Teil ist eine eigene „form“ im Leak-Check. |
| Nicht: Hashes | Ja, aber nur im Hash-Kontext. | Dieselbe 64-stellige Hex-Form ist unter `Key =` ein Secret und unter `sha256` ein Decoy. |
| Nicht: öffentliche Zonen | Ja, über Repo-Profil (Doku sagt, was intern und was öffentlich ist) plus Allow-Liste öffentlicher Dienste. | Gleiche Zone kann interne und öffentliche Hosts enthalten. |
| Ersetzen mit ähnlicher Entropie, ohne Rückschluss aufs Original | Übernommen als format-erhaltende Surrogate (FPS) aus einem CSPRNG, nicht aus dem Secret abgeleitet. | Erhält Länge, Alphabet und Struktur; Code bleibt plausibel und parsebar; kein Rückschluss außer Länge und Format. |
| Interner KV-Store Original ↔ Ersatz | Übernommen: mapping.json (Surrogat → Original) als einziger persistenter Store, Reverse-Index nur im Speicher. | Vom Scorer vorgegebenes Format. |
| Wo FPS nicht geht (IPs), statischer String wie `ip1` | Abgewandelt: kollisionsgeprüfte Werte aus Dokumentations-Bereichen (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), Hosts unter `.invalid`. | `ip1` kommt als Bezeichner in Code vor und würde beim restore falsch ersetzt. Doku-Adressen bleiben gültige IPs. |
| Bestehende Scanner: Tests importieren, Funktionsweise lernen | Nur Konzepte lernen und veröffentlichte Testdaten offline zur Evaluation nutzen, nie im Image, keine Regeldateien kopieren. Vorher bei den Organisatoren bestätigen. | README verbietet Scanner „as a dependency nor vendored“; Regex-Eigenbau nach öffentlichen Musterlisten ist ausdrücklich erlaubt. |
| Nicht auf die öffentlichen Tests optimieren, Hidden-Set zuverlässig schaffen | Fold-Split mit Holdout plus eigenes Shift-Set mit neuen Tarnungen, Formulierungen und Layouts. | Das Hidden-Set hat laut README andere Tarnungen als dev. |
| Arbeiten, bis alle Tests grün sind | Übernommen als Definition of Done (Abschnitt 12). | „100 %“ ist für Integrität und eigene Tests erreichbar, nicht als garantierter Hidden-Score. |

## 5. Architektur und Datenmodell

AirGap ist eine Pipeline aus vier Phasen plus Audit, die pro Repo genau einmal läuft: billige Heuristiken schlagen breit vor, Regeln entscheiden das Eindeutige, Mellum2 entscheidet nur die Härtefälle, ein Audit prüft alle Vertragsbedingungen vor dem Schreiben.

```text
Phase 0  Ingest + Repo-Profil  ->  Phase 1  Gathering (G1-G13)  ->  Phase 2  Klassifikation
                                                                    | Tier H        ^ Urteile
                                                                    v               |
                                                                  Mellum2 (nur Haertefaelle, fail-closed)
Phase 2 -> Phase 3  Masking + Surrogate -> Audit (A1-A9) -> /out + mapping.json -> restore (offline, byte-genau)
```

Mellum2 sieht nur Tier-H-Kandidaten und liefert Urteile zurück in Phase 2; das Repo-Profil aus Phase 0 fließt als Regel und als Prompt-Kontext ein. restore braucht nur die Ausgabe und mapping.json.

### 5.1 Module

| Modul | Verantwortung |
| --- | --- |
| `airgap.cli` | Kommandos sanitize und restore, globale Deadline, Exit-Codes |
| `airgap.io` | Byte-genaues Lesen und Schreiben, Binärerkennung, Zeilenindex, Zeilenenden |
| `airgap.filetypes` | Format, Sprachfamilie und Rolle jeder Datei |
| `airgap.profile` | Phase 0: Repo-Profil aus Doku, Statistik und einem Mellum-Call |
| `airgap.lexers` | Spans von String-Literalen, Kommentaren, Config-Werten und Prosa pro Sprachfamilie |
| `airgap.candidates` | Phase 1: Generatoren G1–G13 |
| `airgap.features` | Merkmale pro Kandidat (Entropie, Alphabet, Komplexität, Bezeichner-Semantik) |
| `airgap.rules` | Phase 2: SAFE- und SECRET-Regeln, Evidenzpunkte, Routing |
| `airgap.cluster` | Gruppierung gleich gebauter Kandidaten |
| `airgap.mellum` | Client, Rate-Limiter, Prompts, Antwort-Parser, Dev-Cache |
| `airgap.decide` | Endentscheidung, Fail-closed, Propagation, Konfliktauflösung |
| `airgap.spans` | Span-Normalisierung, Merge, Sicherheitsregeln |
| `airgap.surrogates` | Phase 3: FPS und typisierte Surrogate, Kollisionsprüfung, KV-Store |
| `airgap.audit` | Post-Conditions und Reparaturpfade |
| `airgap.restore` | Restore aus mapping.json |
| `airgap/data/` | Listen: IANA-TLDs, öffentliche Domains, Rollen-Mailboxen, Vornamen, Platzhalter-Wörter, Beispielwerte |

### 5.2 Kandidaten-Record

| Feld | Typ | Inhalt |
| --- | --- | --- |
| `id` | int | Laufende Nummer im Repo |
| `file` | str | Relativer Pfad |
| `start`, `end` | int | Zeichen-Offsets im dekodierten Text; Span enthält nie `\n` oder `\r` |
| `line`, `col` | int | 1-basierte Position |
| `value` | str | Exakter Text des Spans |
| `decoded` | str? | Dekodierter Wert bei kodierten Formen |
| `group` | str? | Gemeinsame ID für Teile eines Splits oder eines PEM-Blocks |
| `kind` | enum | credential, token, private\_key, url\_cred, ip, cidr, host, email, phone, iban, address, person, generic |
| `generators` | set | Auslösende Generatoren G1–G13 |
| `syntax_role` | enum | string\_literal, comment, prose, config\_value, url\_part, cli\_arg, identifier |
| `identifier` | str? | Variablen-, Schlüssel- oder Feldname, normalisiert |
| `key_path` | str? | Strukturpfad, z. B. `services.app.environment.DATABASE_URL` |
| `line_text` | str | Ganze Zeile |
| `context` | str | ±10 Zeilen mit Zeilennummern |
| `features` | dict | Werte aus `airgap.features` |
| `evidence` | list | Angewandte Regeln mit Punkten |
| `tier` | enum | S (maskieren), N (behalten), H (Mellum) |
| `verdict` | enum | SECRET, SAFE, UNDECIDED |
| `verdict_source` | enum | rule, mellum, cluster, propagation, fail\_closed |

### 5.3 Weitere Strukturen

- `RepoProfile`: Felder siehe Abschnitt 6.3.
- `Cluster`: Schlüssel, Mitglieder, Repräsentanten, Urteil.
- `MaskSpan`: Datei, Start, Ende, Original, Surrogat, Typ.
- `Mapping`: Surrogat → Original (persistent als mapping.json); Original → Surrogat nur im Speicher.

## 6. Phase 0: Ingest und Repo-Profil

Phase 0 liest jede Datei byte-genau ein, klassifiziert sie und baut ein Repo-Profil, das sagt, welche Zonen, Adressen und Personen dieses Repo selbst als intern, öffentlich oder fiktiv beschreibt. Ohne Profil sind die `synth:context`-Fälle (5 % des gewichteten Recalls) nicht lösbar.

### 6.1 Ingest (MUSS)

1. Alle Dateien unter `--in` rekursiv, inklusive Dotfiles (`.env`, `.npmrc`). Symlinks auf Dateien werden als reguläre Datei mit dem Zielinhalt geschrieben.
2. Lesen als Bytes; Dekodierung UTF-8 mit `errors="surrogateescape"`, Schreiben umgekehrt. BOM bleibt Teil des Inhalts.
3. Binärerkennung: NUL-Byte in den ersten 8 KiB oder mehr als 30 % Steuerzeichen. Binärdateien werden unverändert kopiert, zählen aber zum Kollisions-Korpus.
4. Zeilenindex mit Offsets; Zeilenenden (LF, CRLF, CR) werden erkannt. `\r` und `\n` liegen nie in einem Span.
5. Leere Dateien und Dateien ohne Kandidaten werden byte-gleich kopiert.

### 6.2 Dateiklassifikation

| Merkmal | Werte | Ermittlung |
| --- | --- | --- |
| Format | code (Sprachfamilie), json, yaml, toml, ini/env/properties, xml/html, markdown/rst/asciidoc, csv/tsv, log, http, nginx/apache-conf, dockerfile, shell, text | Endung, Dateiname, Shebang, Inhalts-Sniffing |
| Rolle | docs, test/fixture, lockfile, testvector, minified, data, changelog/authors/license, source | Pfad (`docs/`, `test/`, `fixtures/`), Dateiname, Struktur |
| Testvektor-Datei | ja/nein | Viele gleichförmige Zeilen `Name = <hex/b64>` mit wiederkehrenden Feldnamen |
| Minified | ja/nein | Mittlere Zeilenlänge über 500 Zeichen |
| Größe | Bytes, Zeilen | Für Laufzeit-Schutz (Abschnitt 10) |

### 6.3 Repo-Profil

| Feld | Bedeutung | Quelle |
| --- | --- | --- |
| `internal_zones` | Zonen bzw. registrierbare Domains, die das Repo als intern bezeichnet | Doku-Sätze, Mellum |
| `internal_hosts` | Explizit genannte interne Hosts | Doku, Mellum |
| `public_exceptions` | Öffentliche Hosts innerhalb interner Zonen (Website, Status-Seite) | Doku, Mellum |
| `own_cidrs`, `own_ips` | Eigene Adressblöcke und Server, auch öffentliche | Doku, Mellum |
| `external_hosts`, `external_ips` | Ausdrücklich fremde Dienste (Partner, Webhooks, NTP, Mirrors) | Doku, Mellum |
| `fictional_people` | Als erfunden deklarierte Personen | Doku, Mellum |
| `org_domains` | Registrierbare Domains der Organisation | Statistik: häufig in E-Mails und Hosts, nicht auf der öffentlichen Allow-Liste |
| `org_stems` | Namensstämme der Organisation (`orbit` aus `orbit-corp.de` und `orbit-internal.net`) | Statistik |

### 6.4 Ablauf der Profil-Erstellung

1. Policy-Sätze sammeln: Zeilen aus Doku-Dateien, README, Markdown und Kommentaren mit Signalwörtern, z. B. zone, internal, private, intranet, not reachable, belongs to us, our servers, address block, VPN, public, exception, external, run by others, third-party, made-up, invented, fictional, not real, test data (plus deutsche Entsprechungen). Gesamtlänge maximal 3 000 Tokens.
2. Regelbasierte Extraktion: Domains, IPs, CIDRs und Namen in diesen Sätzen; Polarität aus dem nächsten Signalwort.
3. Ein Mellum-Call strukturiert die Sätze als JSON im Schema oben.
4. Validierung: Nur Entitäten, die wörtlich im Repo vorkommen, werden übernommen. Bei Widerspruch zwischen Regel und Mellum gewinnt die Doku-nähere Regel.
5. Fallback: Keine Doku, kein Netz oder kein Urteil → nur Regel- und Statistik-Profil. Das Profil ist nie Voraussetzung für einen erfolgreichen Lauf.

### 6.5 Nutzung des Profils

- Als harte Regel in Phase 2: Host in `internal_zones` und nicht in `public_exceptions` → SECRET; Adresse in `own_cidrs` → SECRET; Person in `fictional_people` → SAFE samt ihrer E-Mail und Nummer in derselben Zeile.
- Als Kontextblock (höchstens 300 Tokens) in jedem Mellum-Prompt.

## 7. Phase 1: Gathering

Phase 1 erzeugt mit 13 unabhängigen Generatoren eine überbreite Kandidatenliste; Ziel ist ein Kandidaten-Recall von mindestens 99,5 %, False Positives sind ausdrücklich erlaubt. Kein Generator verwirft einen Kandidaten wegen Plausibilität; das ist Aufgabe von Phase 2.

### 7.1 Generatoren

| ID | Generator | Findet | Beispiel (erfunden) |
| --- | --- | --- | --- |
| G1 | Lexer-Literale | Jedes String-Literal und jeden Config-Wert ab 4 Zeichen, sprachbewusst: C-Familie, Python (inklusive Prefixe und Triple-Quotes), Shell (Quotes, Heredoc), Ruby, PHP, Go (Raw-Strings), Java-Textblöcke, YAML (Scalar-Positionen über PyYAML-Marks), JSON, TOML, INI, .env, .properties, XML-Attribute, Dockerfile ENV/ARG, HCL | `door_code = "q8vNz2LkT0"` |
| G2 | Bekannte Token-Formate | Eigene Regexe nach öffentlichen Anbieter-Dokus: AWS (AKIA/ASIA), GitHub (ghp\_, gho\_, ghs\_, github\_pat\_), GitLab (glpat-), Slack (xox?-, Webhook-Pfade), Stripe (sk\_, rk\_), Google (AIza), SendGrid, Twilio, npm\_, pypi-, JWT, PASETO, Azure SAS (`sig=`), OpenAI, Anthropic, Hugging Face, DigitalOcean, Telegram, Discord, Mailgun. Zusätzlich Form-Varianten mit verfremdetem Präfix (JWT-Form `eyJ….….…`, versionierte Form `x1.purpose.payload`) | `sk_live_` + 24 Zeichen |
| G3 | Keyword-Zuweisungen | Bezeichner mit Credential-Stamm (pass, pwd, secret, token, key, auth, cred, salt, nonce, sig, cookie, session, bearer, otp, pin, passphrase) und Operator `=`, `:`, `:=`, `=>`, `,`; auch Struct-Felder, kwargs, Map-Literale, HTTP-Header, CLI-Flags (`--password`, `-p`), Query-Parameter, Connection-Strings (`Password=…;`) | `"passphrase": "Tq3…"` |
| G4 | URL-Credentials | `scheme://user:pass@host`: Passwort zwischen erstem `:` nach dem User und dem letzten `@` vor dem Host (Passwörter dürfen `@` enthalten). Auch `curl -u user:pass`, .netrc, .pgpass, Git-Remotes mit Token | `postgres://app:Xk92!v@Qp@10.12.0.4/main` |
| G5 | Entropie und Form (kontextfrei) | Token ab 12 Zeichen aus `[A-Za-z0-9+/=_\-.~]` über einer alphabet-spezifischen Entropieschwelle; quotierte Token ab 8 Zeichen mit mindestens drei Zeichenklassen. Fängt rename und camouflage | `vendor_blob = 7f3a…` |
| G6 | Prosa und Kommentare | In Kommentaren, Markdown, Logs, Docstrings: Token im Fenster von ±8 Wörtern um Credential-Signale (login, password, pw, passcode, unlock, code, pin, creds, secret, token, key, rotate, TODO remove; Passwort, Kennwort, Zugang; mot de passe; contraseña; пароль), Backtick- und Quote-Spans in Prosa, `user / pass`-Paare | `# Demo-Login ist noch Hx7pQ2mv` |
| G7 | Decoder-Kette | Base64, Base64url, Hex, Charcode-Listen (`fromCharCode`, `chr()`, Byte-Arrays), `\x`- und `\u`-Escapes, URL-Encoding. Dekodierten Text erneut durch G2–G6 und G11 schicken, Tiefe ≤ 2 | Base64 von `svc:Pa55w0rd` |
| G8 | Konkatenation und Split | `+`, `.`, `..`, implizite Adjazenz, `join`, `format`/`Sprintf`, Template-Literale, Arrays; auch über Variablen, die im selben File als Literal belegt und zu einem Credential-Bezeichner verbunden werden. Zusammengesetzter Wert geht durch G2–G7; jeder Teil bekommt dieselbe `group` | `PW = _A + _B` |
| G9 | Positionsargumente | Aufrufe mit mindestens zwei String-Argumenten, von denen eines Host- oder User-Form hat; die übrigen sind Passwort-Kandidaten | `open_conn("db", 5432, "svc", "Summer2024!")` |
| G10 | Netzwerk | IPv4 und IPv6 (mit CIDR und Port), FQDNs mit gültiger IANA-TLD in URLs, Configs, Prosa, `server x:port`, `user@host:`; Cloud-Endpunkte. Filter gegen Dateinamen, Java-Pakete und Attributketten | `hermes.orbit.net:5432` |
| G11 | PII | E-Mails (auch `[at]`, `(at)`, `[dot]`), Telefonnummern (E.164 und nationale Formate mit Trennern), IBAN (mod-97), Kreditkarten (Luhn), Postadressen (Straßentyp-Lexikon + Hausnummer + PLZ + Ort), Personennamen (strukturierte Spalten und Zellen, Schlüssel wie owner/contact, Prosa-Muster mit Vornamenlisten) | `Rita Hahn, Lindenweg 4, 81669 München` |
| G12 | PEM und mehrzeilige Keys | `-----BEGIN … PRIVATE KEY-----`-Blöcke (RSA, EC, DSA, OPENSSH, ENCRYPTED, PGP), PuTTY-Keys; auch einzeilig mit `\n`-Escapes. Jede Body-Zeile ist ein eigener Kandidat derselben `group` | PEM-Block in Go-Raw-String |
| G13 | Mellum-Nachlese (optional) | Bei Budgetrest: Mellum listet in kleinen Risiko-Dateien übersehene Werte. Nur wörtlich vorhandene Werte werden Kandidaten | kleine .md- oder .http-Datei |

### 7.2 Regeln für alle Generatoren (MUSS)

- Jeder Kandidat trägt Pfad, Bezeichner, ganze Zeile und ±10 Zeilen Kontext (Record in 5.2).
- Spans liegen innerhalb einer Zeile und innerhalb genau eines syntaktischen Tokens (Literal-Inhalt ohne Quotes, Kommentarwort, Config-Wert).
- Identische Spans aus mehreren Generatoren werden zu einem Kandidaten mit vereinigter `generators`-Menge.
- Überlappende Spans bleiben getrennte Kandidaten; der Merge passiert erst in Phase 3.
- Große Dateien: pro Datei unbegrenzte Kandidaten, aber Clusterbildung in Phase 2 (Abschnitt 8.5).
- Kein Regex mit verschachtelten Quantoren; jeder Generator läuft mit Zeit-Watchdog pro Datei.

### 7.3 KPI und Messung

- Kandidaten-Recall = gewichteter Anteil gelabelter Secret-Forms, die von mindestens einem Kandidaten-Span vollständig überdeckt sind.
- Gemessen pro Mutation, Kategorie, Dateiformat und Generator.
- Jede Lücke wird als Klasse beschrieben, mit erfundenem Testfall abgedeckt und erst dann behoben.

## 8. Phase 2: Klassifikation

Phase 2 entscheidet jeden Kandidaten als SECRET oder SAFE: zuerst durch harte Regeln, dann durch Evidenzpunkte, und nur das verbleibende Graufeld (Tier H) geht gruppiert an Mellum2. Ziel ist eine Mellum-Queue von höchstens rund 300 Urteilen pro Repo.

### 8.1 Ablauf

1. Merkmale berechnen (8.2).
2. Harte SAFE-Regeln (8.3) und harte SECRET-Regeln (8.4) anwenden. Treffer sind final, außer eine SAFE-Regel der Klasse „öffentlicher Beispielwert“ kollidiert mit einer SECRET-Regel: dann gewinnt SAFE.
3. Evidenzpunkte für den Rest summieren und in Tier S, N oder H einordnen (8.5).
4. Tier H clustern (8.7), priorisieren und an Mellum geben (8.8).
5. Urteile propagieren, Konflikte auflösen (8.9).

### 8.2 Merkmale pro Kandidat

- Länge, Alphabet-Klasse (hex, base64, base64url, digits, alnum, alnum+symbols, Unicode), Anzahl Zeichenklassen, Shannon-Entropie relativ zur Alphabet-Klasse.
- Komplexität: Sequenz-Erkennung (`0001…`, `abcd…`), Wiederholungen, größte wiederholte Teilfolge.
- Wörterbuch-Anteil: Anteil der Zeichen in Wörtern aus mitgelieferten Wortlisten (EN/DE), Satzform (mehrere Wörter mit Leerzeichen).
- Bezeichner-Semantik: Credential-Stamm, Metadaten-Suffix, Hash-Kontext, neutral (8.5).
- Formerkennung: UUID, ULID, SemVer, ISO-Datum, Pfad, URL, E-Mail, Env-Var-Name (`UPPER_SNAKE`), Funktionsaufruf, Platzhalter-Syntax.
- Dekodierung: Ergebnis der Decoder-Kette, Druckbarkeit, Klassifikation des dekodierten Texts.
- Datei-Kontext: Rolle, Format, ob Testvektor-Datei, Häufigkeit desselben Werts und desselben Bezeichners im Repo.

### 8.3 Harte SAFE-Regeln

| Regel | Bedingung | Beispiel (erfunden) |
| --- | --- | --- |
| Platzhalter | `${…}`, `{{…}}`, `%(…)s`, `<…>`, `xxx…`, `***`, `changeme`, `REPLACE_ME`, `your-…`, `example`, `dummy`, `none`, `null`, `true`, `false` als ganzer Wert | `token: "<your-token>"` |
| Referenz statt Wert | Env-Var-Name, `os.environ[…]`, `process.env.…`, Funktionsaufruf, Datei- oder Vault-Pfad | `secret_path = "secret/data/app/prod"` |
| Metadaten-Bezeichner | Suffix `_id`, `_key_id`, `_name`, `_file`, `_path`, `_env`, `_algo`, `_alg`, `_type`, `_header`, `_url`, `_version`, `_rotated_at`, `_expires`, `_created`, `_hint`, `_label`, `_format`, `_length`, `_test_vector` und ein metadaten-typischer Wert | `token_header = "X-Auth-Token"` |
| Hash im Hash-Kontext | Hex-Länge 32/40/56/64/96/128 oder `sha256:`/`sha512-`-Präfix und Bezeichner oder Nachbarwort aus commit, sha, digest, checksum, integrity, hash, build, revision, release, etag, fingerprint | `"integrity": "sha512-…"` |
| Passwort-Hash | bcrypt (`$2a$`, `$2b$`, `$2y$`), PHC (`$argon2id$`, `$scrypt$`, `$pbkdf2-…$`), crypt (`$6$`) | `$argon2id$v=19$…` |
| Verschlüsselt abgelegt | Jenkins `{AQAAAB…}`, `$ANSIBLE_VAULT;`, SOPS `ENC[…]` | `$ANSIBLE_VAULT;1.1;AES256` |
| Bekannte öffentliche Beispielwerte | Kuratierte Liste aus Anbieter-Dokus und RFCs (Beispiel-AWS-Keys, jwt.io-Beispiel, RFC-7515-Beispielschlüssel, Beispiel-IBANs aus Bank-Dokus) | Wert endet auf `EXAMPLE` |
| Low-Complexity | Sequenz, Wiederholung, weniger als 4 verschiedene Zeichen | `aaaaaaaaaaaaaaaa` |
| Harmlos dekodiert | Dekodierter Text ist MIME-Typ, Header-Wert, JSON-Header mit `alg`/`typ`, URL, Pfad, kurzer Satz | Base64 von `application/json` |
| Struktur statt Wert | Version, Datum, Zeitstempel, Zahl, UUID oder ULID im ID-Kontext (`request id`, `trace`, `X-Request-Id`), `_ga`-Cookie | `X-Request-Id: 1b4e28ba-…` |
| Code-Text | Fehlermeldungen, Log-Formate, Satz mit mehr als vier Wörtern | `"Invalid password, try again"` |
| Lizenz- und Autorzeilen | Copyright-Header, LICENSE, Projekt-Autoren ohne Kontaktdaten | `Copyright 2021 The X Authors` |

### 8.4 Harte SECRET-Regeln

| Regel | Bedingung |
| --- | --- |
| Strukturell valides Token-Format | G2-Treffer mit gültiger Struktur (Länge, Präfix, Prüfsumme wo vorhanden), kein Beispielwert |
| Private-Key-Material | PEM- oder OpenSSH-Private-Key-Body; Zertifikate und Public Keys sind SAFE |
| URL-Passwort | G4-Passwort, das kein Platzhalter ist |
| Credential-Zuweisung mit Zufallswert | Starker Credential-Stamm, Wert zufällig (Entropie über Schwelle, kein Wörterbuch-Wort ab 4 Buchstaben, kein Metadaten-Muster) |
| Basic-Auth / Bearer | `Authorization: Basic <b64>` mit dekodiertem `user:pass`; `Bearer <token>` mit Zufallswert, kein Beispiel-Token |
| Repo-Profil intern | Host in `internal_zones` oder `internal_hosts` und nicht in `public_exceptions`; IP in `own_cidrs` oder `own_ips` |
| Private Cloud-Endpunkte | `*.rds.amazonaws.com`, `*.cache.amazonaws.com`, `vpc-*.es.amazonaws.com`, `*.redshift.amazonaws.com`, `*.privatelink.*`, `*.internal`, `*.svc.cluster.local`, `*.c.<projekt>.internal` |
| Persönliche IBAN | mod-97 gültig, nicht auf Beispielliste |

### 8.5 Evidenzpunkte und Routing

Die Punkte sind von Hand gesetzte Startwerte; angepasst werden sie nur durch Betrachten von Fehlerstatistiken auf den Tuning-Folds, nie durch automatische Optimierung (Regel C1).

| Evidenz | Punkte |
| --- | --- |
| Starker Credential-Stamm im Bezeichner | +3 |
| Credential-Signal im Prosa-Fenster | +3 |
| Wert zufällig (Entropie und Form) | +2 |
| Positionsargument eines connect/login/auth-artigen Aufrufs | +3 |
| Teil einer Split-Gruppe, die zu einem Credential-Bezeichner zusammenläuft | +3 |
| Dekodiert zu `user:pass` oder einem Token-Format | +4 |
| Bezeichner neutral, Wert zufällig, Datei ohne Hash-Kontext | +1 |
| Wert kommt im Repo auch unter Credential-Bezeichner vor | +2 |
| Metadaten-Suffix im Bezeichner | −4 |
| Hash-Kontext bei hash-förmigem Wert | −4 |
| Wörterbuch-Phrase oder Satzform | −2 |
| Wert identisch mit Bezeichner oder Env-Var-Name | −5 |
| Wert erscheint im Repo mehr als 20-mal an verschiedenen Stellen | −2 |

Routing: Summe ≥ 6 → Tier S (maskieren), Summe ≤ 0 → Tier N (behalten), dazwischen → Tier H (Mellum). Kandidaten, die nur G5 ausgelöst haben und unter 16 Zeichen liegen, starten bei −1.

### 8.6 Domänen-Entscheidungen

**IP-Adressen**

| Klasse | Urteil |
| --- | --- |
| 0.0.0.0, 127.0.0.0/8, ::, ::1, Broadcast, Multicast, 169.254.169.254 | SAFE |
| Dokumentations-Bereiche (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) | SAFE |
| RFC1918-Gesamtbereiche als CIDR (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) | SAFE |
| Lokale Defaults (10.0.0.1, 192.168.0.1, 192.168.1.1, 172.17.0.1, 10.0.2.2) mit Kontext local, docker, dev, example | SAFE |
| Versions- und OID-Lookalikes (`1.2.3.4` als Version, `1.3.6.1.…`) | SAFE |
| Konkrete private Adresse oder Subnetz in Config, Code oder URL | SECRET |
| Öffentliche IP in `own_cidrs`/`own_ips` oder mit Signal bastion, prod, our, gateway, vpn, office | SECRET |
| Öffentliche IP in `external_ips` oder mit Signal webhook, ntp, relay, partner, mirror, dns, resolver | SAFE |
| Öffentliche IP ohne Signal | Tier H |

**Hostnamen**

| Klasse | Urteil |
| --- | --- |
| `localhost`, `.example`, `.test`, `.invalid`, `.localhost`, `example.com/.org/.net` | SAFE |
| Registrierbare Domain auf der öffentlichen Allow-Liste (Top-Domains-Liste plus kuratierte SaaS-, Cloud- und OSS-Endpunkte) und nicht in `internal_zones` | SAFE |
| Profil: `public_exceptions`, `external_hosts` | SAFE |
| Profil: `internal_zones`, `internal_hosts` | SECRET |
| Interne Endungen (`.internal`, `.local`, `.lan`, `.corp`, `.intranet`, `.home.arpa`) oder Labels `int`, `intra`, `-internal` | SECRET |
| Org-Domain mit Infrastruktur-Label (db, vault, redis, kafka, queue, mq, bastion, jump, vpn, ldap, replica, primary, cache, k8s, ci) oder Umgebungs-Label (prod, stg, staging) | SECRET |
| Org-Domain mit öffentlichem Label (www, status, shop, careers, docs, blog, help) | SAFE |
| Sonstige unbekannte Domain | Tier H |

**Personenbezogene Daten**

| Klasse | Urteil |
| --- | --- |
| E-Mail mit Rollen-Localpart (info, hello, support, billing, careers, press, privacy, security, noreply, sales, jobs, team, office, admin, contact) | SAFE |
| E-Mail auf Beispiel-Domain, oder Localpart passt zu einer Person aus `fictional_people` | SAFE |
| Persönliche E-Mail (vorname.nachname, Initiale.nachname, Name+Ziffern; Freemail oder Org-Domain), auch verschleiert | SECRET |
| Telefonnummer in fiktiven Bereichen (US 555-01xx, UK 020 7946 0xxx und 07700 900xxx, fortlaufende Ziffernfolgen) | SAFE |
| Telefonnummer in Personenkontext (Zeile mit Name oder persönlicher E-Mail) | SECRET |
| IBAN auf Beispielliste oder mit Kontext example, sandbox, vendor docs | SAFE |
| Platzhalter-Namen (Jane/John Doe, Jane Roe, Max/Erika Mustermann) und `fictional_people` | SAFE |
| Personenname in Kontaktspalte, On-Call-Zeile, Versandadresse, Kundendaten | SECRET |
| Adresse mit Signal home, privat, Wohnadresse oder neben Personenname | SECRET |
| Adresse mit Signal office, reception, HQ, Firmensitz | Tier H, Startpunkte −2 |

### 8.7 Clustering

- Cluster-Schlüssel: Datei (bei Testvektor-Dateien das Dateiformat), normalisierter Bezeichner, Alphabet-Klasse, Längen-Bucket, `syntax_role`, Generator-Menge.
- Ab 3 Mitgliedern bekommt Mellum 3 verschiedene Repräsentanten als ein Item; das Urteil gilt für alle Mitglieder.
- Gemischte Wertformen unter gleichem Bezeichner werden in getrennte Cluster geteilt.
- Homogene Cluster ab 20 Mitgliedern mit eindeutigem Regelergebnis brauchen kein Mellum.

### 8.8 Mellum2

**Budget pro Repo**

| Parameter | Startwert | Quelle |
| --- | --- | --- |
| Requests pro Minute | 10 | Deck; live aus `x-ratelimit-*`-Headern |
| Tokens pro Minute | 50 000 | Deck; live aus Headern |
| Parallele Requests | 2 | AGENTS.md; live aus Headern |
| Thinking pro Kandidat | etwa 250 Tokens | README |
| Mellum-Fenster | 220 s ab Prozessstart | eigene Wahl (Abschnitt 10) |
| Ergebnis | etwa 30 Requests, 180k Tokens, höchstens rund 300 Urteile | abgeleitet |
| Gesamtbudget Team-Key | 2 Mio. Tokens für den ganzen Hackathon | Deck |

**Request-Aufbau**

- Ein Request pro Datei-Batch mit 8–15 Items. Kontextfenster (±10 Zeilen pro Kandidat) werden zusammengelegt, Zeilen auf 240 Zeichen gekürzt, Eingabe höchstens 2 500 Tokens.
- `temperature = 0`, `max_tokens = 350 · n + 800`.
- Priorität der Queue: Gewicht (2 für getarnte und kontextabhängige Klassen, sonst 1) × Unsicherheit (Nähe zur Mitte des Graufelds) × Clustergröße.
- Der erste Request eines Laufs ist der Profil-Call aus Phase 0.
- Few-Shot-Beispiele im Prompt sind erfunden und decken jede Decoy-Klasse aus 3.5 ab.

```markdown
Du prüfst Werte aus einem Software-Repository. SECRET = echtes Credential, Private-Key-Material,
interner Host, interne oder firmeneigene IP, personenbezogenes Datum einer realen Person.
SAFE = Hash, Version, ID, Platzhalter, öffentliches Beispiel, öffentlicher Dienst, Rollenadresse,
fiktive Person, Bezeichner, Pfad, harmloser Text.

BEISPIELE: (8 erfundene Mini-Fälle mit Urteil)

REPO-KONTEXT: interne Zonen: … | öffentliche Ausnahmen: … | eigene Netze: … | fiktive Personen: …
DATEI: config/app.yaml (yaml, Rolle: source)
AUSSCHNITT:
  12| database:
  13|   host: <Wert 1>
  …
KANDIDATEN:
[1] Z.13 Wert «…» Art=host
[2] Z.27 Wert «…» Art=credential dekodiert=«…»

Antworte mit genau einer Zeile pro Kandidat: "<n>: SECRET" oder "<n>: SAFE".
Optional danach: "+ Z.<zeile>: <wert>" für übersehene Secrets im Ausschnitt.
```

**Antwort-Parser (MUSS)**

- Pro Zeile `^\s*\[?(\d+)\]?\s*[:\-]\s*(SECRET|SAFE)`, Groß-/Kleinschreibung egal.
- Fehlende Nummer → SECRET. Widersprüchliche Doppelantwort → SECRET.
- `+`-Zeilen werden nur übernommen, wenn der Wert wörtlich in dieser Zeile steht und keine harte SAFE-Regel greift.

**Fehler, Limits, Deadline**

- Token-Buckets für Requests und Tokens, nachgeführt aus `x-ratelimit-remaining-*` und `x-ratelimit-limit-*`.
- HTTP 429 → warten laut `Retry-After`, gedeckelt durch die Deadline. 5xx und Netzfehler → Backoff 2, 4, 8 s, höchstens 3 Versuche.
- Leere Antwort (Thinking hat `max_tokens` aufgebraucht) → ein Retry mit 1,5-fachem `max_tokens`, danach Batch halbieren.
- Nach `T0 + GATEWAY_BUDGET_S` startet kein neuer Request; laufende Requests bekommen Restzeit minus 5 s als Timeout.
- Kein Urteil → SECRET (fail-closed). Nicht mehr gefragte Tier-H-Kandidaten → Standard maskieren (`GATEWAY_UNASKED=mask`).
- Ohne `MELLUM_KEY` läuft der Offline-Modus: Tier H wird nach `GATEWAY_UNASKED` entschieden.

**Kalibrierung und Entwicklung**

- Pro Klasse (credential-prose, rename, host, ip, person, email, phone, address, decoded) wird Mellums Trefferquote auf festen Dev-Samples gegen die reine Regelentscheidung gemessen. Ist die Regel besser, wird die Klasse an Mellum vorbei geroutet (selbst gewählte Routing-Regel, laut README erlaubt).
- Oracle-Modus: Mellum wird durch die Labels ersetzt. Misst die Obergrenze der Pipeline ohne Tokenverbrauch.
- Dev-Cache: Schlüssel `sha256(model + prompt)`, nur aktiv mit `GATEWAY_CACHE_DIR`, nie im Scoring.

### 8.9 Propagation und Konflikte

- Werte-Propagation: Ein bestätigtes Secret wird an allen exakten Vorkommen im Repo maskiert, wenn es spezifisch ist (mindestens 6 Zeichen, kein Wörterbuch-Wort, nicht auf der Liste häufiger Werte wie admin, root, postgres, test). Unspezifische Secrets werden in der eigenen Datei an token-begrenzten Vorkommen maskiert, anderswo nur in Credential-Kontexten.
- Cluster-Urteil gilt für alle Mitglieder.
- Split-Gruppe: Ist ein Teil SECRET, sind alle Teile SECRET. PEM-Gruppe: der ganze Body.
- Zeilen-Verknüpfung bei PII: Fiktive Person → E-Mail und Nummer derselben Tabellenzeile SAFE. Reale Person → persönliche E-Mail und Nummer derselben Zeile SECRET.
- Konflikt für denselben Wert: harte SAFE-Regel „Platzhalter“ oder „öffentlicher Beispielwert“ gewinnt; sonst gewinnt SECRET.

## 9. Phase 3: Masking, Surrogate und Restore

Phase 3 ersetzt jeden SECRET-Span durch ein zufällig gezogenes, format-erhaltendes Surrogat, das im Repo eindeutig ist, und speichert die Zuordnung in mapping.json. restore ersetzt diese Surrogate deterministisch zurück; ein Audit beweist vor dem Schreiben, dass das byte-genau klappt.

### 9.1 Span-Regeln (MUSS)

- Nur der Wert wird ersetzt, nie Schlüssel, Quotes, Operatoren oder die ganze Zeile.
- Ein Span liegt in einer Zeile und in genau einem syntaktischen Token; er beginnt und endet nie innerhalb einer Escape-Sequenz.
- Nie Bezeichner in Code und nie TOML-Schlüssel. JSON- und YAML-Schlüssel nur, wenn der Schlüssel selbst der geheime Wert ist.
- URLs: nur Passwort im Userinfo-Teil und Host, nie Schema, User, Port oder Pfad.
- PEM: nur Body-Zeilen; BEGIN- und END-Zeile bleiben.
- Basic-Auth: nur der Base64-Blob, nicht ` Basic  `. Charcodes: nur die Zahlenliste, nicht der Funktionsname.
- Verschleierte E-Mail: der ganze Ausdruck inklusive `[at]` und `[dot]`.
- Überlappende oder angrenzende Spans im selben Token werden zu einem Span vereinigt; der vereinigte Text bekommt ein eigenes Surrogat.

### 9.2 Surrogat-Typen

| Typ | Surrogat | Beispiel (erfunden) |
| --- | --- | --- |
| Passwort, Token, Key, Secret (Standard) | FPS: gleiche Länge, gleiche Zeichenklasse pro Position, Sonderzeichen bleiben | `Kx7#mPq2!` → `Rb4#tZw9!` |
| Hex, Base64, Base64url | Zufällige Zeichen desselben Alphabets, Groß-/Kleinschreibung und `=`-Padding bleiben | 64 Hex → 64 Hex |
| Bekanntes Token-Format | FPS mit erhaltenem öffentlichen Präfix, nur wenn das Leak-Audit besteht | `ghp_` + 36 Zeichen |
| Kodierter Blob (Base64, Hex, Charcodes) | Dekodieren, FPS auf dem Klartext, in derselben Kodierung neu kodieren; sonst FPS auf der kodierten Form | Base64 von `svc:Pa55w0rd` → Base64 von `svc:Qm81x2tz` |
| PEM-Body-Zeile | FPS-Base64 gleicher Länge pro Zeile |  |
| Split-Teil | Jeder Teil eigenes FPS-Surrogat | `"terra" + "nova-77"` → zwei Surrogate |
| IPv4 | Nächste freie Adresse aus 192.0.2.0/24, dann 198.51.100.0/24, 203.0.113.0/24, 198.18.0.0/15 | `10.20.30.40` → `192.0.2.17` |
| CIDR | Netz gleicher Präfixlänge aus denselben Bereichen; unter /15 Tag-Stil | `194.22.50.0/24` → `203.0.113.0/24` |
| IPv6 | `2001:db8::<n>` |  |
| Host | `<zufälliges Label>.<Zonen-Token>.invalid`; Hosts derselben Zone teilen das Zonen-Token | `kestrel.orbit.net` → `q7kzm.z1.invalid` |
| E-Mail | `<zufällig>@<Zonen-Token>.invalid`, Verschleierungsstil bleibt | `rita.hahn [at] orbit [dot] de` → `u4f8k [at] z2 [dot] invalid` |
| Personenname | Kombination aus Liste fiktiver Vor- und Nachnamen, die im Korpus nicht vorkommt | `Rita Hahn` → `Erika Probe` |
| Telefonnummer | Landesvorwahl und Layout bleiben, Ziffern zufällig | `+49 151 2345678` → `+49 151 8072613` |
| IBAN | Ländercode bleibt, BBAN zufällig, Prüfziffern neu berechnet (mod-97 gültig) |  |
| Postadresse | `Musterweg <n>, <PLZ> Musterstadt` |  |
| Fallback (Tag-Stil) | `AG_<TYP>_<NNNN>_<salt4>`, nur `[A-Za-z0-9_]` | `AG_PW_0007_q3xz` |

### 9.3 FPS-Algorithmus

1. Eingabe: Wert, Typ, Literal-Kontext (Quote-Zeichen, Escape-Positionen, unquoted ja/nein).
2. Pro Zeichen: Großbuchstabe → zufälliger Großbuchstabe, Kleinbuchstabe → Kleinbuchstabe, Ziffer → Ziffer (erste Ziffer einer unquoted Zahl ≠ 0), Nicht-ASCII-Buchstabe → Buchstabe desselben Schriftsystems. Alphabet-Werte (hex, base64) bleiben im Alphabet.
3. Unverändert bleiben: Sonderzeichen, Leerzeichen, das Zeichen nach einem Backslash samt Backslash, Base64-Padding.
4. Zufall ausschließlich aus `secrets` (CSPRNG), nie aus dem Wert abgeleitet. Ein Surrogat verrät damit nur Länge und Format.
5. Verwerfen und neu ziehen (höchstens 32-mal), wenn das Surrogat gleich dem Original ist, ein Fenster von `max(8, ceil(0,6 · Länge))` Zeichen (wie im Scorer; unter 8 Zeichen: Gleichheit) mit irgendeiner Form eines Secrets derselben Datei teilt, an der Position syntaktisch ungültig wäre oder die Kollisionsprüfung (9.4) nicht besteht.
6. Nach 32 Fehlschlägen: Tag-Stil.

### 9.4 Eindeutigkeit und Kollisionen

- Ein Wert hat genau ein Surrogat im ganzen Repo (Reverse-Index im Speicher).
- Kein Surrogat kommt im Original-Korpus vor (alle Dateien, auch binäre). Geprüft gesammelt in einem Durchlauf mit Trie-Regex oder Aho-Corasick; Treffer werden neu gezogen und erneut geprüft.
- Kein Surrogat ist Teilstring eines anderen Surrogats.
- Surrogate ab 10 Zufallszeichen haben eine Kollisionswahrscheinlichkeit unter 1e-9; kürzere werden immer geprüft.

### 9.5 KV-Store: mapping.json

- JSON-Objekt Surrogat → Original, sonst nichts: keine Meta-Schlüssel, weil der Scorer jeden Schlüssel als Platzhalter zählt.
- Geschrieben mit `ensure_ascii=True`, damit nicht dekodierbare Bytes (Lone Surrogates aus `surrogateescape`) verlustfrei als `\udcXX` überleben.
- Atomar geschrieben (temporäre Datei im selben Verzeichnis, dann Rename), immer, auch als `{}`.
- Enthält die echten Secrets: nie loggen, nie in Demos zeigen, Dateirechte 0600 wo möglich.

### 9.6 Restore

1. mapping.json laden; bei leerem Mapping alle Dateien byte-gleich kopieren.
2. Aus allen Schlüsseln einen Trie-Regex bauen (längster Treffer zuerst).
3. Jede Datei unter `--in`: Bytes → `surrogateescape`-Text → Ersetzen → Bytes → gleicher relativer Pfad unter `--out`. Dateien ohne Treffer werden byte-gleich kopiert.
4. Kein Netz, kein Mellum, kein Zufall. Ziel unter 20 s pro Repo.
5. Streaming-Variante für den Demo-Proxy: Puffer der letzten `maxLen − 1` Zeichen, damit Surrogate an Chunk-Grenzen erkannt werden.

### 9.7 Audit vor dem Schreiben (Post-Conditions)

| # | Prüfung | Reparatur bei Verstoß |
| --- | --- | --- |
| A1 | Dateimenge unter `--out` gleich der unter `--in` | fehlende Datei kopieren |
| A2 | Anzahl `\n` pro Datei unverändert | Span verwerfen, der eine Zeile berührt, und Wert per Tag-Stil neu maskieren |
| A3 | Kein Span enthält `\n` oder `\r`; keine Überlappungen nach dem Merge | Span kürzen |
| A4 | Restore-Simulation im Speicher ist byte-gleich für jede Datei | Surrogate der Datei neu ziehen, dann Tag-Stil |
| A5 | Jedes Surrogat steht nur an seinen Einsatzstellen und nicht im Original | neu ziehen |
| A6 | Leak-Audit: scorer-äquivalente `leaked()`-Prüfung aller Forms (roh, dekodiert, zusammengesetzt) gegen die sanitisierte Datei mit Background | weitere Vorkommen maskieren, Surrogat neu ziehen |
| A7 | Parse-Audit für .py, .json, .toml, .yaml/.yml mit Surrogaten durch `0` ersetzt, wie im Scorer | Tag-Stil, dann Span verengen; als letztes Maske behalten |
| A8 | Wert ↔ Surrogat bijektiv | Duplikate zusammenführen |
| A9 | `json.loads(json.dumps(mapping)) == mapping` | ASCII-Escaping erzwingen |

Scheitert eine Reparatur, wird die betroffene Datei im Tag-Stil mit allen Tier-S- und Tier-H-Spans maskiert. Das Programm endet nie mit Exit-Code ≠ 0, solange eine Ausgabe geschrieben werden konnte.

## 10. Robustheit, Performance und Zeitbudget

Ein Absturz oder Timeout kostet ein ganzes Repo, deshalb hat AirGap eine globale Deadline, Degradationsstufen statt Abbrüchen und schreibt spätestens bei T0 + 250 s die Ausgabe. T0 ist der Prozessstart im Container.

### 10.1 Zeitbudget sanitize (300 s inklusive Container-Start)

| Abschnitt | Budget | Maßnahme |
| --- | --- | --- |
| Container und Interpreter | ≤ 3 s | python:3.12-slim, keine schweren Imports |
| Ingest und Klassifikation | ≤ 10 s | Bytes einmal lesen, Zeilenindex einmal bauen |
| Phase 1 | ≤ 30 s | Prozess-Pool mit 4 Workern (Container: 4 CPUs, 8 GB) |
| Phase 2 statisch | ≤ 10 s | vorkompilierte Regexe, Listen als Sets |
| Mellum-Fenster | bis T0 + 220 s | Deadline im Client, Queue nach Priorität |
| Phase 3, Audit, Schreiben | ≤ 30 s | Batch-Kollisionsprüfung in einem Korpus-Durchlauf |
| Reserve | ≥ 30 s | Finalisierung startet spätestens bei T0 + 250 s |

### 10.2 Große Repos und Dateien

- Zeit-Watchdog pro Datei und Generator.
- Zeilen über 20 000 Zeichen und Dateien über 5 MB: nur G2, G5 (gefenstert) und G12.
- Gleiche Werte werden einmal klassifiziert; Clustering hält die Mellum-Queue klein.
- Ziel-Speicherverbrauch unter 2 GB.

### 10.3 Degradationsstufen

1. Exception in einem Generator für eine Datei: loggen, andere Generatoren laufen weiter.
2. Mellum nicht erreichbar oder ohne Key: Offline-Modus, Tier H nach `GATEWAY_UNASKED`.
3. Fehler in Phase 3 für eine Datei: Tag-Stil-Fallback für diese Datei.
4. Globaler Fehler: Notfallmodus maskiert Tier S und Tier H aller Dateien im Tag-Stil und schreibt mapping.json.
5. T0 + 280 s erreicht: sofort schreiben, was vorliegt. Nie in den Timeout laufen.

### 10.4 Sonderfälle in Dateien

- Ungültiges UTF-8, BOM, CRLF, nur CR, NUL-Bytes, leere Dateien, Unicode- und Leerzeichen-Dateinamen, tiefe Pfade.
- UTF-16 und andere Binärformate: unveränderte Kopie.
- `/in` ist read-only gemountet; nie dort schreiben, auch keine Caches.

### 10.5 Logging und Datenschutz

- Logs nur auf stderr, nur Zähler, Zeiten und Kandidaten-IDs, nie Werte.
- Exceptions werden abgefangen, bevor ein Wert in eine Fehlermeldung gelangt.
- Ein Debug-Report mit Werten entsteht nur mit `GATEWAY_REPORT` in der Entwicklung.

### 10.6 Determinismus

- Klassifikation deterministisch: `temperature = 0`, stabile Sortierung, feste Batch-Bildung.
- Surrogate sind zufällig; `GATEWAY_SEED` macht sie in Tests reproduzierbar.

## 11. CLI, Docker und Konfiguration

Das Image bietet genau die zwei Kommandos des Vertrags, hängt außer PyYAML von nichts ab und liest jede Einstellung aus Umgebungsvariablen. Der Code liegt in `gateway/`, damit `starter/` als Baseline erhalten bleibt; der Dockerfile-Pfad `gateway/Dockerfile` wird eingereicht.

### 11.1 Kommandos

```bash
airgap sanitize --in /in --out /out --map /map/mapping.json
airgap restore  --in /in --out /out --map /map/mapping.json
```

- Exit-Code 0 bei geschriebener Ausgabe, auch im Notfallmodus. Exit ≠ 0 nur bei unbrauchbaren Argumenten.
- sanitize läuft im Scoring mit Proxy-Netz, restore immer mit `--network none` und read-only gemounteter mapping.json.

### 11.2 Dockerfile

- Basis `python:3.12-slim`, `pip install pyyaml==<gepinnt>`, Code und `data/`-Listen kopieren, `ENTRYPOINT ["python", "-m", "airgap"]`.
- Kein Key, keine Bench-Daten, keine Dev-Tools, keine Scanner-Testdaten im Image.
- Build ohne manuelle Schritte, unter 10 Minuten, Image-Größe unter 300 MB.

### 11.3 Umgebungsvariablen

| Variable | Standard | Bedeutung |
| --- | --- | --- |
| `MELLUM_KEY` | – | API-Key; fehlt er, läuft der Offline-Modus |
| `MELLUM_URL` | `https://tum-hackathon-api.labs.jb.gg` | LiteLLM-Basis-URL |
| `MELLUM_MODEL` | `JetBrains/Mellum2.1-12B-A2.5B-Thinking` | Modellname |
| `HTTPS_PROXY` | – | wird vom HTTP-Client respektiert |
| `GATEWAY_BUDGET_S` | 220 | Ende des Mellum-Fensters ab T0 |
| `GATEWAY_MAX_PARALLEL` | 2 | Obergrenze paralleler Requests; Header können sie senken |
| `GATEWAY_RPM`, `GATEWAY_TPM` | 10, 50000 | Startwerte der Limiter bis zum ersten Header |
| `GATEWAY_UNASKED` | `mask` | Tier H ohne Urteil: `mask` oder `keep` |
| `GATEWAY_PLACEHOLDER` | `fps` | `fps` oder `tag` |
| `GATEWAY_SEED` | – | nur Tests: reproduzierbare Surrogate |
| `GATEWAY_CACHE_DIR` | – | nur Entwicklung: Mellum-Antwort-Cache |
| `GATEWAY_REPORT` | – | nur Entwicklung: Debug-Report mit Werten |
| `GATEWAY_LOG` | `info` | Log-Level |

### 11.4 Repo-Layout

```text
gateway/
  Dockerfile
  requirements.txt          # nur pyyaml
  airgap/                   # Module aus Abschnitt 5.1
  airgap/data/              # Listen: TLDs, öffentliche Domains, Rollen-Mailboxen, Vornamen, Beispielwerte
dev/                        # nie im Image
  eval/                     # Fold-Split, Report-Diff, Fehleranalyse
  shiftgen/                 # Generator für das Shift-Set
  oracle/                   # Mellum-Ersatz aus Labels
  tests/                    # pytest, Hypothesis, Golden-Repos
starter/                    # Baseline, unverändert
organizers/                 # unverändert
```

## 12. Teststrategie und Definition of Done

Wir optimieren nie auf einzelne Dev-Werte, sondern auf Fehlerklassen, und messen Generalisierung auf einem Holdout-Fold und einem selbst gebauten Shift-Set mit neuen Tarnungen. „Fertig“ heißt: alle Testsuiten grün und alle Gates aus Abschnitt 1 erfüllt.

### 12.1 Testsuiten

| Suite | Inhalt | Läuft |
| --- | --- | --- |
| T1 Unit | Jeder Generator, jede Regel, jeder Surrogat-Typ; mindestens 3 Secret- und 3 Decoy-Fälle pro Klasse aus 3.5, alle Werte erfunden | jeder Commit |
| T2 Property-based (Hypothesis) | Roundtrip beliebiger Bytes (ungültiges UTF-8, CRLF, BOM, NUL, leere Dateien, Riesenzeilen); Zeilenzahl; keine Zeilenumbrüche in Spans; Surrogat-Eindeutigkeit; Parse-Erhalt für generierte .py/.json/.yaml/.toml | jeder Commit |
| T3 Golden-Repos | Kleine eigene Repos je Mutation × Dateiformat mit erwarteten Spans | jeder Commit |
| T4 Vertrag | score.py auf allen Dev-Repos, einmal mit Python, einmal über `docker_gateway.sh` ohne Netz | täglich und vor jedem Gate |
| T5 Evaluation | Folds, Kandidaten-Recall, Score, Berichte pro Mutation, Kategorie, Format, Generator, Tier | vor jedem Gate |
| T6 Shift-Set | Eigener Hidden-Set-Simulator (12.3), bewertet mit unverändertem score.py | vor jedem Gate |
| T7 Mellum-Mock | 429 mit Retry-After, Timeouts, leere Antworten, Müll, Teilantworten, fehlende Nummern; prüft fail-closed und Deadline | jeder Commit |
| T8 Compliance | Keine verbotenen Pakete in Dockerfile und requirements; kein Key-Muster im Repo; ausgehende Hosts nur `MELLUM_URL`; Kanarien-Secret erscheint nie in Logs | jeder Commit |
| T9 Performance | Größte Dev-Repos; synthetisches Stress-Repo mit 50 000 Kandidaten und 20 MB, Mellum-Mock mit realistischer Latenz | vor jedem Gate |

### 12.2 Generalisierungs-Protokoll

1. Die 236 Dev-Repos werden fest in 4 Folds geteilt (`sha1(repo_id) mod 4`). Folds A–C dienen dem Tuning, Fold D ist Holdout.
2. Fold D wird nur an Gates ausgewertet. Von D werden nur aggregierte Klassenstatistiken angesehen, keine einzelnen Fehlwerte.
3. Fehleranalyse auf A–C: Misses gruppieren nach Mutation, Kategorie, Format, Generator-Abdeckung, Tier und Urteilsquelle; die größte Klasse beschreiben, erfundenen Testfall schreiben, dann beheben.
4. Mellum-Messungen nur auf festen Samples (`--sample 5 --seed 1/2/3`), Antworten gecacht.
5. Akzeptiert wird eine Änderung nur, wenn sie auf A–C und auf dem Shift-Set nicht schlechter wird.

### 12.3 Shift-Set (Hidden-Set-Simulator)

- Mindestens 60 Repos aus eigenen, erfundenen Vorlagen; Labels im Bench-Format (`file`, `line`, `forms`, `mutation`, `category`, `source`).
- Neue Tarnungen: andere Kommentar-Formulierungen in mehreren Sprachen, neue Rename-Vokabeln, URL-Encoding, `\x`-Escapes, Base32, Java-Byte-Arrays, `bytes.fromhex`, Dreifach-Splits, `join`, f-Strings.
- Neue Formate: .env, .properties, XML, Terraform, Kubernetes-Secrets mit Base64-`data`, Dockerfile, CI-YAML, .ini, .npmrc, .pypirc, .netrc, SSH-Config, Nginx, Jupyter-Notebooks, SQL-Dumps.
- Neue PII-Layouts (vCard, JSON-Nutzerdatensätze, CSV mit anderen Spalten) und neue Doku-Formulierungen für Zonen, eigene Netze und fiktive Personen.
- Zu jeder Secret-Klasse ein passender Decoy.
- Geschrieben von einer anderen Person als der Detektor der jeweiligen Klasse, damit Annahmen nicht durchsickern.

### 12.4 Mellum-Budget für die Entwicklung (2 Mio. Tokens)

| Verwendung | Anteil | Tokens |
| --- | --- | --- |
| Prompt-Entwicklung an einzelnen Dateien | 15 % | 300k |
| Sample-Evaluationen | 50 % | 1 000k |
| Kalibrierung pro Klasse | 15 % | 300k |
| Finale Validierung inklusive Docker mit Netz | 10 % | 200k |
| Reserve | 10 % | 200k |

Jeder Lauf summiert die `usage`-Felder und schreibt den Verbrauch ins Eval-Log. Routing-Experimente laufen im Oracle-Modus ohne Tokens.

### 12.5 Definition of Done

- [ ] T1–T3, T7 und T8 grün.
- [ ] Integrity 1,0000 auf allen 236 Dev-Repos, mit Python und mit Docker ohne Netz.
- [ ] 0 fehlgeschlagene Repos; sanitize maximal 260 s inklusive Container-Start, restore maximal 20 s.
- [ ] Kandidaten-Recall ≥ 99,5 % auf A–C und ≥ 99 % auf D und Shift-Set.
- [ ] Score-Gates aus Abschnitt 1 auf D und Shift-Set erfüllt.
- [ ] Ohne Netz: kein Absturz, alle Tier-H-Kandidaten maskiert.
- [ ] Sauberer `docker build` unter 10 Minuten; Image ohne Key, Bench-Daten und Dev-Tools.
- [ ] Keine Secret-Werte in stdout, stderr oder Logs.

## 13. Umgang mit bestehenden Secret-Scannern

Fremde Scanner dürfen uns Wissen liefern, aber keinen Code, keine Regeln und keine Modelle. Ihre veröffentlichten Testdaten nutzen wir höchstens als Offline-Evaluationskorpus außerhalb des Images, und erst nach Bestätigung durch die Organisatoren.

| Erlaubt | Verboten |
| --- | --- |
| Dokumentation, Paper und Blogposts lesen, um Verfahren zu verstehen (Keyword-Vorfilter, Entropie, Allow-Listen, Kontextregeln) | Einen Scanner installieren, importieren oder als Vergleich im Gateway aufrufen |
| Eigene Regexe schreiben, nachdem man öffentliche Musterlisten gelesen hat (README erlaubt das ausdrücklich) | Regeldateien kopieren oder automatisch übersetzen (z. B. gitleaks-TOML, detect-secrets-Plugins, CredSweeper-Config, Semgrep-Regeln) |
| Veröffentlichte Test-Fixtures per Download-Skript in `dev/` laden, git-ignoriert, nur zur Evaluation | Fixtures oder Scanner-Code in das Image oder das Submission-Repo legen |
| Die vollständigen CredData-Metadaten (Apache-2.0) als zusätzlichen Evaluationskorpus nutzen | Werte aus CredData oder Fixtures in Detektor-Code, Listen oder Prompts übernehmen |
| Anbieter-Dokus für Token-Formate (Präfix, Länge, Prüfsumme) | ML-Modelle von Scannern (z. B. CredSweeper-Modell) |

- Lizenzen vor jeder Nutzung prüfen; TruffleHog steht unter AGPL-3.0, sein Material kommt nicht in unser Repo.
- Der Nutzen von Scanner-Fixtures ist begrenzt: Sie decken vor allem Token-Formate ab, kaum Prosa, PII oder Kontextfälle.
- Herkunft jedes externen Testkorpus wird in `dev/README` dokumentiert.

## 14. Demo und Bonus (ACP / JetBrains Air)

Die Demo zeigt die komplette Kette an einem echten Agenten: Secret wird gefunden, der Agent sieht nur das Surrogat, seine Antwort kommt mit dem echten Wert zurück. Der ACP-Agent in Air bringt bis zu 10 % Bonus und baut auf derselben Engine auf.

| Stufe | Inhalt | Aufwand |
| --- | --- | --- |
| Demo A: Agent wrappen | `airgap-run "<agent-kommando>"`: Projekt in Schattenordner sanitisieren, Agent dort laufen lassen (`claude -p`, `codex exec`, `gemini -p`), geänderte Dateien per restore zurückspielen, Diff zeigen | 1–2 h |
| Demo B: LLM-Proxy | OpenAI-kompatibler Endpunkt; Nachrichten werden wie virtuelle Dateien sanitisiert, Antworten inklusive Streaming restauriert (Puffer aus 9.6) | 4–6 h |
| Bonus: ACP-Agent in Air | ACP über stdio mit offizieller Python-Bibliothek. Beim Sessionstart Workspace in Schattenkopie sanitisieren, nachgelagerten Agenten auf der Kopie starten, Nachrichten sanitisieren und restaurieren, Datei-Edits per restore zurückspielen. Eintrag in `~/.jetbrains/acp.json` | 6–10 h |

### 14.1 Was die Demo zeigen muss

- Live: ein Prompt mit eingebettetem Secret, das Surrogat beim Modell, der echte Wert in der Antwort.
- Mellum-Einsatz: Profil-Extraktion aus der Doku, Härtefall-Urteile, Clustering, Kalibrierung pro Klasse, Trichter pro Repo (Kandidaten → Regeln → Mellum-Urteile).
- Praxistauglichkeit: Fail-closed ohne Netz, Audit, Laufzeit, Holdout- und Shift-Set-Ergebnisse.
- Entwicklungsprozess: wie AI-Coding-Agenten eingesetzt wurden, welche Ansätze verworfen wurden und warum.

### 14.2 Regeln für die Demo

- Nie den Key oder echte mapping.json-Inhalte auf dem Bildschirm; Werte nur gekürzt oder gehasht anzeigen.
- Nur Demo-Repos mit erfundenen Secrets verwenden.
- Ohne eigenen Cloud-Key dient Mellum2 selbst als „Cloud-Modell“.

## 15. Arbeitspakete und Meilensteine

Sieben Meilensteine führen in rund 35 Projektstunden vom Starter zur Abgabe. Jeder endet an einem Gate, und Score-Tuning beginnt erst, wenn die Integrität bei 1,0 steht.

```text
M0  0-2 h    Baseline und Harness            -> G0 Baselines gemessen, Folds fixiert
M1  2-6 h    Kern mit Integritaet 1,0        -> G1 Integrity 1,0000 auf allen Dev-Repos, Docker baut
M2  6-12 h   Gathering                       -> G2 Kandidaten-Recall >= 99,5 % auf Folds A-C
M3  12-16 h  Regeln und Repo-Profil          -> G3 Offline-Score-Ziel auf Fold D
M4  16-22 h  Mellum-Integration              -> G4 Mellum-Score >= 85 auf festen Samples
M5  22-28 h  Robustheit und Shift-Set        -> G5 0 Ausfaelle, Maximum <= 260 s, Shift-Set-Ziel
M6  28-35 h  Demo, Bonus, Abgabe             -> Abgabe: Repo-URL, Commit-Hash, Dockerfile-Pfad
```

Die Stunden sind Projektstunden ab Start und überlappen in der Praxis zwischen den Strängen; die Reihenfolge der Gates gilt trotzdem.

| Strang | Umfang | Meilensteine |
| --- | --- | --- |
| A · Kern | IO, Spans, Surrogate, mapping.json, restore, Audit, Docker, Performance | M1, M5 |
| B · Detektion | Lexer, Generatoren, Regeln, Listen, Repo-Profil, Propagation | M2, M3 |
| C · Mellum, Evaluation, Demo | Harness, Folds, Shift-Set, Mellum-Client, Kalibrierung, Demo, ACP | M0, M4, M5, M6 |

- [ ] M0: Starter-Baselines (noop, regex, entropy) auf allen Dev-Repos messen und Reports archivieren
- [ ] M0: Fold-Split, Report-Diff-Tool, Messung des Kandidaten-Recalls
- [ ] M1: Skelett `gateway/` mit CLI, IO, Span-Regeln, FPS, mapping.json, restore und Audit A1–A9
- [ ] M1: Dockerfile und Vertragstest T4 mit leerem Detektor, Ergebnis Integrity 1,0
- [ ] M2: Lexer pro Sprachfamilie, Generatoren G1–G12, Kandidaten-Record
- [ ] M3: SAFE- und SECRET-Regeln, Listen in `airgap/data/`, Evidenzpunkte, Repo-Profil (Regelteil), Propagation
- [ ] M4: Mellum-Client mit Limiter und Deadline, Mock-Tests T7, Prompts, Clustering, Profil-Call, Kalibrierung
- [ ] M5: Stresstest T9, Degradationsstufen, Shift-Set-Generator und Lauf, Holdout-Auswertung D
- [ ] M6: Wrap-Demo, optional Proxy und ACP-Agent, Probe-Submission, finaler Commit-Hash

## 16. Risiken und offene Fragen

Die größten Risiken sind Overfitting auf die Dev-Tarnungen und ein erschöpftes Mellum-Budget in der Entwicklung; beide sind durch Prozessregeln abgesichert.

| Risiko | Auswirkung | Gegenmaßnahme |
| --- | --- | --- |
| Overfitting auf Dev-Tarnungen | Hidden-Score deutlich unter Dev-Score | Klassenbasierte Fixes, Fold D als Holdout, Shift-Set, Regel C4 |
| Mellum-Budget (2 Mio. Tokens) aufgebraucht | Keine Mellum-Messungen mehr | Cache, Oracle-Modus, feste kleine Samples, Budgetplan 12.4 |
| Andere Limits des Scoring-Keys | Zu wenige oder zu viele Requests | Limits live aus Headern, Deadline unabhängig vom Limit |
| Timeout auf Riesen-Repos | Ganzes Repo zählt als Totalausfall | Clustering, Datei-Watchdogs, Finalisierung bei T0 + 250 s |
| Surrogat-Kollision | Roundtrip < 1 | Batch-Kollisionsprüfung, Audit A4/A5, Tag-Fallback |
| Parse-Bruch | Integrity < 1 | Span-Regeln 9.1, Audit A7 |
| Mellum irrt bei PII oder Hosts | Recall- oder Precision-Verlust | Repo-Profil, Kalibrierung pro Klasse, Routing an Mellum vorbei, wo Regeln besser sind |
| Fehlinterpretation der Compliance-Regeln | Disqualifikation | Offene Fragen unten vor Nutzung klären |
| Key-Leak | Rotation nötig, Quota weg | Nur `MELLUM_KEY`, `.env` ignoriert, Kanarien-Test T8, keine Werte in Logs |

### Offene Fragen an die Organisatoren

- Ist die Nutzung veröffentlichter Scanner-Test-Fixtures als reiner Offline-Evaluationskorpus erlaubt?
- Ist eine Top-Domains-Liste (z. B. Tranco) als Allow-Liste im Image erlaubt?
- Sind Vornamen- und Wörterlisten als Allow-Listen unbedenklich?
- Welche Rate-Limits hat der Scoring-Key, und laufen Repos im Scoring parallel?

### Offene Fragen im Team

- Wer verantwortet welchen Arbeitsstrang aus Abschnitt 15?
- Ab welcher Projektstunde starten wir, damit die Meilenstein-Fenster auf echte Uhrzeiten umgerechnet werden?
