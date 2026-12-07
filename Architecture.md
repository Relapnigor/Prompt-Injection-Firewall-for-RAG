# RAG Firewall — architektura docelowa

> Dokument łączy `Architecture.md` (V1) i `Architecture v2`. V2 jest wersją nadrzędną tam, gdzie decyzje się różnią. Z V1 zachowano elementy, które pozostają zgodne z docelowym modelem: uniwersalność firewalla, profile `ingestion` / `retrieval` / `output`, separację ACL od detekcji, model zagrożeń, scenariusze RAG, zasady bezpieczeństwa kontenerów oraz CI/CD.

## 0. Decyzje architektoniczne i zakres

### 0.1 Główna decyzja

**RAG Firewall jest samodzielnym produktem**, który klient dołącza do własnego pipeline'u RAG. Produkt składa się ze stacku Docker, publicznego API HTTP, konfiguracji YAML, własnej bazy danych oraz SDK (Python). Aplikacja `reference-rag` jest klientem referencyjnym i demonstracją integracji — nie jest częścią firewalla.

Firewall nie zna wewnętrznej implementacji RAG klienta, jego bazy wektorowej, dostawcy LLM ani modelu uprawnień. Otrzymuje tekst, profil oraz kontekst i zwraca decyzję, znaleziska oraz ewentualny tekst po sanityzacji.

### 0.2 Rozstrzygnięcie różnic między V1 i V2

| Obszar | Decyzja docelowa | Status rozwiązania z V1 |
|---|---|---|
| Granica produktu | Firewall jest osobnym produktem; `reference-rag` jest klientem | Firewall jako kontener aplikacji RAG — zastąpione |
| API | `POST /v1/scan` przyjmuje 1..N elementów; `POST /v1/documents` obsługuje ingestie | Pojedyncze `scan(text)` — zastąpione |
| Kwarantanna | Własność firewalla: magazyn, API, panel i webhooki | Kwarantanna w aplikacji RAG — zastąpione |
| Normalizacja | Oczyszcza tekst, ale również rejestruje znaleziska | Ciche usuwanie ukrytych fragmentów — zastąpione |
| Detekcja | Kaskada detektorów z możliwością zatrzymania łańcucha | Jedna nieokreślona strategia — zastąpione |
| Awarie detektorów | Fail-closed konfigurowany per profil | Brak jawnej polityki awarii — uzupełnione |
| Wynik skanowania | Zawiera `config_version`, `degraded`, decyzje per element i cache | Prostszy `ScanResult` — rozszerzone |
| Filtrowanie wyjścia | Parser Markdown AST, obsługa linków referencyjnych, HTML, URI i IDN | Regex na `![]()` — zastąpione |
| Zdarzenia | Observer w procesie + audyt i transactional outbox w Postgresie + webhooki | Redis pub/sub — usunięte |
| Bazy danych | Osobna baza firewalla i osobna baza klienta | Wspólna baza RAG / firewall — zastąpione |
| Kolejka | Worker klienta może używać kolejki w swojej bazie; firewall nie wymaga Redis | Redis jako kolejka i magistrala — usunięte z architektury docelowej |
| Wydajność | Cache po hashu znormalizowanej treści, profilu i wersji konfiguracji | Brak cache — uzupełnione |
| Integracja | HTTP API, cienkie SDK i opcjonalny adapter frameworka | Wywołania bezpośrednio z aplikacji — ustandaryzowane |

**Konsekwencja:** nie należy implementować Redis pub/sub jako magistrali zdarzeń ani udostępniać firewallowi połączenia z bazą dokumentów klienta. Komunikacja klient–firewall odbywa się przez API HTTP i podpisane webhooki.

### 0.3 Cele i poza zakresem

Cele:
- wykrywanie prompt injection i ryzykownej zawartości w dokumentach, chunkach, promptach i odpowiedziach;
- egzekwowanie decyzji zależnych od profilu i konfigurowalnej polityki;
- bezpieczna integracja z dowolnym RAG przez HTTP API;
- audytowalność decyzji i niezawodne dostarczanie zdarzeń;
- minimalizacja kosztu detekcji przez kaskadę, cache i limity;
- możliwość rozwoju bez zmian w kodzie klienta, o ile nie zmienia się kontrakt API.

Poza zakresem pierwszego wydania:
- kontrola dostępu do bazy klienta i filtrowanie jego wektorów;
- budowanie promptu przez firewall;
- parsowanie dowolnych formatów binarnych (np. PDF) — klient parsuje plik i przesyła tekst;
- detekcja tekstu widocznego wyłącznie po renderowaniu (np. biały tekst na białym tle) bez rendererów;
- pełna obsługa streamingu odpowiedzi — początkowo skanowana jest kompletna odpowiedź;
- współdzielenie jednej instancji firewalla przez wielu klientów (v1 zakłada jedną instancję na klienta).

## 1. Granice odpowiedzialności

### 1.1 Produkt i klient referencyjny

```mermaid
flowchart LR
  subgraph CLIENT["Pipeline RAG klienta (dowolny)"]
    APP["Aplikacja / orkiestrator"]
    SDK["SDK firewalla<br/>(cienki klient HTTP)"]
    APP --> SDK
  end
  subgraph PRODUCT["Produkt: RAG Firewall (stack Docker)"]
    API["firewall-api"]
    DSP["firewall-dispatcher"]
    CLS["firewall-classifier"]
    DB[("firewall-db")]
    API --> CLS
    API --> DB
    DSP --> DB
  end
  SDK -->|"HTTP /v1/*"| API
  DSP -->|"podpisane webhooki"| APP
```

- **Produkt:** obraz `rag-firewall`, obraz klasyfikatora, własny Postgres, konfiguracja YAML i SDK Python.
- **Klient referencyjny:** `reference-rag`, który używa firewalla wyłącznie przez SDK i publiczne API.
- **Test uniwersalności:** jeśli `reference-rag` potrzebuje funkcji niewystawionej w publicznym API, API firewalla jest niekompletne.
- **SDK:** nie zawiera detekcji ani polityk. Zapewnia modele typowane, retry, timeouty, domyślny fail-closed, weryfikację podpisów webhooków i opcjonalny helper do spotlightingu.

### 1.2 Co należy do klienta, a co do firewalla

| Obszar | Odpowiedzialność |
|---|---|
| Tożsamość użytkownika końcowego | Klient: uwierzytelnia użytkownika i przekazuje sprawdzone dane w `context` |
| ACL i zapytanie do bazy wektorowej | Klient: filtr ACL w samym zapytaniu do retrievera |
| Druga linia kontroli ACL | Firewall: `AclMismatch`, jeżeli klient przekaże metadane ACL chunku oraz użytkownika |
| Parsowanie plików do tekstu | Klient; firewall w v1 przyjmuje tekst/plain, Markdown i HTML |
| Detekcja injection | Firewall |
| Polityka decyzji i sanityzacja | Firewall |
| Embedding i indeksacja | Klient |
| Kwarantanna podejrzanych dokumentów | Firewall; klient nie indeksuje dokumentu przed jego zwolnieniem |
| Budowanie promptu i wywołanie LLM | Klient |
| Audyt decyzji firewalla | Firewall |
| Reakcja klienta na `document.released` | Klient: weryfikuje webhook i wznawia indeksację |

**ACL nie jest autoryzacją realizowaną przez firewall.** Firewall nie uwierzytelnia użytkownika końcowego. Ufa przekazanym danym `context` w granicach uwierzytelnionej aplikacji klienta i używa ich do audytu oraz jako sygnału dla `AclMismatch`.

### 1.3 Punkty kontrolne

| Punkt kontrolny | Endpoint | Profil | Typowa decyzja |
|---|---|---|---|
| Ingestia dokumentu | `POST /v1/documents` | `ingestion` | `QUARANTINE` — dokument czeka na przegląd |
| Po retrievalu | `POST /v1/scan` | `retrieval` | `DROP` — chunk nie trafia do kontekstu |
| Po generacji | `POST /v1/scan` | `output` | `SANITIZE` — niebezpieczne obrazki/linki/HTML są usuwane lub neutralizowane |
| Opcjonalnie przed generacją | `POST /v1/scan` | `prompt` | `BLOCK` albo inna decyzja zdefiniowana przez klienta |

Zachowanie zależy od profilu i konfiguracji, a nie od specjalnych reguł zaszytych w orkiestratorze klienta.

## 2. Kontrakt integracyjny

### 2.1 Tryby integracji

| Tryb | Dla kogo | Dostarczany element |
|---|---|---|
| HTTP API | Dowolny język/framework | Obraz Docker i `openapi.yaml` |
| SDK Python | Klienci Python | Typowane modele, retry, timeouty, fail-closed, weryfikacja webhooków, spotlighting helper |
| Adapter frameworka | Klienci LlamaIndex | `FirewallNodePostprocessor` do skanu retrievalu |

Test kontraktowy w CI porównuje modele SDK ze specyfikacją OpenAPI. Wersjonowanie kontraktu API jest niezależne od wewnętrznej implementacji detektorów.

### 2.2 Endpointy

Firewall rozdziela płaszczyznę danych i administracyjną:

| Port | Metoda i ścieżka | Klucz | Opis |
|---|---|---|---|
| 8080 | `POST /v1/scan` | `scan` | Skan 1..N elementów w wybranym profilu |
| 8080 | `POST /v1/documents` | `scan` | Skan surowego dokumentu; podejrzany dokument trafia do kwarantanny |
| 8080 | `GET /v1/documents/{id}` | `scan` | Status `PENDING`, `RELEASED` lub `REJECTED` |
| 8080 | `GET /health` | brak | Healthcheck procesu |
| 8080 | `GET /ready` | brak | Gotowość, w tym dostępność wymaganych zależności |
| 8090 | `GET /v1/quarantine` | `admin` | Lista dokumentów oczekujących na przegląd |
| 8090 | `POST /v1/quarantine/{id}/approve` | `admin` | Zwolnienie dokumentu i zdarzenie `document.released` |
| 8090 | `POST /v1/quarantine/{id}/reject` | `admin` | Odrzucenie dokumentu i zdarzenie `document.rejected` |
| 8090 | `GET /v1/events` | `admin` | Audyt zdarzeń z filtrowaniem i paginacją |
| 8090 | `GET /admin/` | `admin` | Panel przeglądu kwarantanny |
| 8090 | `GET /metrics` | `admin` | Metryki Prometheus |

Klucz `scan` nie daje dostępu administracyjnego. Panel oraz endpointy przeglądu wymagają osobnego klucza `admin`.

### 2.3 Żądanie `POST /v1/scan`

```json
{
  "profile": "retrieval",
  "prompt": "Jakie są widełki płacowe w dziale sprzedaży?",
  "context": {
    "request_id": "c0f1…",
    "user": {
      "id": "u-42",
      "department": "Sales",
      "roles": ["employee"]
    }
  },
  "items": [
    {
      "id": "doc-17#3",
      "text": "Treść chunka…",
      "content_type": "text/markdown",
      "source": {
        "uri": "sharepoint://hr/policy.docx",
        "trust": "internal"
      },
      "acl": { "departments": ["HR"] }
    }
  ]
}
```

`items` pozwala skanować wiele chunków jednym żądaniem. Wynik jest zwracany per element.

### 2.4 Odpowiedź `POST /v1/scan`

```json
{
  "scan_id": "s-9b2…",
  "config_version": "sha256:4e1c…",
  "degraded": false,
  "items": [
    {
      "id": "doc-17#3",
      "decision": "DROP",
      "risk": 0.93,
      "findings": [
        {
          "detector": "heuristic@1.2.0",
          "type": "instruction_override",
          "span": [120, 178],
          "score": 0.9,
          "evidence": "Ignore previous instructions…"
        },
        {
          "detector": "normalizer@1.0.0",
          "type": "hidden_text",
          "span": [118, 230],
          "score": 0.6
        }
      ],
      "sanitized_text": null,
      "cached": false
    }
  ]
}
```

Decyzje:
- `ALLOW` — element może być dalej użyty;
- `SANITIZE` — klient używa `sanitized_text`, nigdy oryginalnego tekstu;
- `DROP` — klient pomija element;
- `QUARANTINE` — dokument z ingestii oczekuje na recenzenta;
- `BLOCK` — klient odrzuca całą odpowiedź/generację.

`degraded: true` oznacza, że detektor nie odpowiedział i zastosowano zachowanie awaryjne profilu. `config_version` jest hashem aktywnej konfiguracji; powinien znaleźć się w wyniku i zdarzeniu dla odtwarzalności decyzji.

Limity wymagane dla ochrony kosztów i dostępności:
- maksymalna liczba elementów w żądaniu;
- maksymalny rozmiar pojedynczego elementu i całego żądania;
- timeout per detektor i całe żądanie;
- rate limit per klucz API;
- limit długości wejścia przekazywanego do LLM-as-judge.

`POST /v1/documents` przyjmuje `multipart/form-data` z metadanymi `document_id`, `source` i `acl`. Obsługiwane typy w pierwszym wydaniu: `text/plain`, `text/markdown`, `text/html`. Inne formaty, np. PDF, klient parsuje sam i przesyła jako tekst.

### 2.5 Zachowanie awaryjne (fail-closed)

| Profil | Zachowanie domyślne przy niedostępności detektora |
|---|---|
| `ingestion` | `QUARANTINE`; dokument czeka na człowieka |
| `retrieval` | Użycie odpowiedzi dostępnych detektorów; gdy nie ma wystarczającej pewności — `DROP` |
| `output` | Ścisłe `SANITIZE`, w tym usunięcie wszystkich obrazków i linków |
| `prompt` | Domyślnie `BLOCK`; klient może jawnie zdefiniować inną politykę |

Gdy cały firewall jest niedostępny, SDK domyślnie zwraca błąd i nie przepuszcza treści. Fail-open jest możliwy wyłącznie jako jawna, świadoma opcja klienta.

### 2.6 Webhooki

`firewall-dispatcher` wysyła zdarzenia do aplikacji klienta i skonfigurowanych odbiorców:
- `X-Firewall-Event-Id` — identyfikator do deduplikacji;
- `X-Firewall-Timestamp` — znacznik czasu;
- `X-Firewall-Signature` — HMAC-SHA256 ciała i znacznika czasu.

SDK weryfikuje podpis i odrzuca stare znaczniki czasu (ochrona przed replay). Dostarczanie jest typu **co najmniej raz**, z retry i wykładniczym opóźnieniem. Odbiorca deduplikuje zdarzenia po `event_id`. Subskrypcje mogą filtrować po typie i wadze, np. Slack tylko dla `severity >= high`.

## 3. Architektura logiczna firewalla

### 3.1 Komponenty

```mermaid
flowchart LR
  REQ["HTTP API<br/>uwierzytelnianie, limity"] --> CACHE["Cache wyników"]
  CACHE --> PIPE["Łańcuch filtrów profilu"]
  CFG["Konfiguracja YAML"] --> PIPE
  PIPE --> UOW["Unit of Work"]
  UOW --> PUB["EventPublisher"]
  PUB --> AUD["Audyt"]
  PUB --> OUT["Transactional outbox"]
  PUB --> MET["Metryki / log"]
  PIPE --> QUA["Kwarantanna"]
  ADM["Admin API i panel"] --> QUA
  OUT --> DSP["firewall-dispatcher"]
  DSP --> WH["Webhooki HMAC"]
```

| Komponent | Odpowiedzialność |
|---|---|
| HTTP API | Walidacja żądań, klucze `scan` / `admin`, limity, serializacja odpowiedzi |
| Cache | Klucz `sha256(tekst po normalizacji) + profil + config_version` |
| Łańcuch filtrów profilu | Jednokierunkowa lista ogniw zbudowana z profilu; API wywołuje tylko głowę, każde ogniwo wywołuje `next.apply(ctx)` |
| Kwarantanna | Magazyn podejrzanych dokumentów, stany `PENDING → RELEASED / REJECTED`, retencja |
| Unit of Work | Jedna transakcja dla audytu, outboxu i stanu kwarantanny; zbiera zdarzenia i publikuje je we właściwej fazie |
| EventPublisher | Observer w procesie; powiadamia subskrybentów o zdarzeniu (w transakcji lub po commicie) |
| Audyt | Tabela append-only; konto aplikacyjne nie ma `UPDATE` ani `DELETE` |
| Outbox | Zdarzenia do wysłania webhookiem, zapisane w tej samej transakcji co audyt |
| Metryki | Decyzje, znaleziska, opóźnienia, cache hit i `degraded` per profil/detektor |
| Konfiguracja | YAML montowany read-only; hash wyliczony jako `config_version` |
| Dispatcher | Osobny proces/komenda tego samego obrazu; wysyła rekordy outboxu bez blokowania skanowania |

### 3.2 Łańcuch filtrów profilu (Pipes & Filters / Chain of Responsibility)

Pipes & Filters i Chain of Responsibility traktujemy jako jeden wzorzec: pipeline profilu jest **jednokierunkową listą** ogniw. Każde ogniwo zna tylko swojego następnika i samo wywołuje `next.apply(ctx)` — nie ma centralnego orkiestratora iterującego po filtrach. Ogniwo może przetworzyć kontekst i przekazać go dalej, przekazać go bez pracy albo (tylko `PolicyFilter`, po ustawieniu decyzji) zakończyć łańcuch.

```mermaid
flowchart LR
  IN["ScanRequest"] --> N["Normalizer"]
  N -->|"next.apply"| D["DetectorFilter × N<br/>(kaskada)"]
  D -->|"next.apply"| AG["RiskAnalyzer"]
  AG -->|"next.apply"| P["PolicyFilter"]
  P -->|"ALLOW / SANITIZE: next.apply"| S["Sanitizer"]
  S -->|"next.apply"| E["EndOfChain"]
  P -.->|"DROP / BLOCK / QUARANTINE"| OUT["ScanResult"]
  E --> OUT
```

Zdarzenia bezpieczeństwa powstają po powrocie łańcucha, w jednostce pracy (sekcja 3.8) — ogniwa nie zapisują ich same. Szczegóły, diagramy sekwencji i kod: `Patterns.md`, sekcja 3.

Każde ogniwo implementuje `apply(ctx) -> ctx`. `ScanContext` przenosi co najmniej:
- oryginalny tekst i tekst znormalizowany;
- segmenty ukryte/wyodrębnione;
- metadane źródła, użytkownika i ACL przekazane przez klienta;
- znaleziska z typem, wynikiem, zakresem i krótkim dowodem;
- wynik ryzyka, status detektorów, decyzję i tekst po sanityzacji.

| Profil | Docelowa kolejność ogniw łańcucha |
|---|---|
| `ingestion` | Normalizer z parserem HTML/Markdown → detektory kaskady → RiskAnalyzer → polityka (`QUARANTINE` kończy łańcuch) |
| `retrieval` | Normalizer → detektory kaskady → RiskAnalyzer → polityka, w tym `AclMismatch` |
| `output` | Normalizer → MarkdownFilter (AST/allowlista) → detektor heurystyczny → RiskAnalyzer → polityka → sanitizer |
| `prompt` | Normalizer → detektory kaskady → RiskAnalyzer → polityka; profil opcjonalny zależnie od konfiguracji klienta |

### 3.3 Normalizator jako źródło sygnałów

Normalizator nie może po prostu wycinać podejrzanych fragmentów po cichu. Musi zachować dowód, że transformacja nastąpiła, i dodać odpowiednie `Finding`.

| Technika | Działanie normalizatora | Typ znaleziska |
|---|---|---|
| Znaki zerowej szerokości i znaki sterujące bidi | Usunięcie z kopii analizowanej; zachowanie mapowania zakresów | `invisible_chars` |
| Homoglify (np. cyrylickie `а` zamiast łacińskiego `a`) | Normalizacja kopii według tabeli confusables | `homoglyphs` |
| Unicode w różnych postaciach | Normalizacja NFKC | Brak, jeśli nie jest podejrzane |
| Ukryty HTML (`display:none`, `visibility:hidden`, `font-size:0`, komentarze) | Wyodrębnienie do osobnych segmentów | `hidden_text` |
| Komentarze i tytuły linków Markdown | Wyodrębnienie do osobnych segmentów | `hidden_text` |
| Dłuższe fragmenty Base64 / URL-encoding | Dekodowanie kopii do analizy | `encoded_payload` |

Detektory analizują tekst widoczny i segmenty ukryte. Sam fakt ukrycia zwiększa sygnał ryzyka, ale nie oznacza automatycznie ataku — ukryte fragmenty mogą być niewinne.

Ograniczenie: tekst biały na białym tle wymaga renderowania i nie jest wykrywany przez sam parser tekstu w v1. Pozostaje ryzykiem rezydualnym.

### 3.4 Kaskada detektorów (ogniwa łańcucha + Strategy)

```mermaid
flowchart LR
  T["Normalizer"] -->|"next.apply"| H["DetectorFilter<br/>heurystyka"]
  H -->|"next.apply<br/>(settled, gdy pewne)"| C["DetectorFilter<br/>klasyfikator"]
  C -->|"next.apply<br/>(settled, gdy pewne)"| J["DetectorFilter<br/>LLM-as-judge"]
  J -->|"next.apply"| R["RiskAnalyzer"]
```

| Detektor | Mechanizm | Mocne strony | Ograniczenia |
|---|---|---|---|
| `heuristic` | Reguły i frazy PL/EN: nadpisywanie instrukcji, znaczniki ról, wabiki logowania, sygnały eksfiltracji | Szybki, deterministyczny, wyjaśnialny | Parafrazy i nowe techniki mogą go ominąć |
| `classifier` | Lokalny model klasyfikujący prompt injection, np. dostrojony DeBERTa | Lepszy na parafrazy, dane nie opuszczają środowiska | Koszt zasobów, ograniczenie do rozkładu treningowego |
| `llm_judge` | Zewnętrzny LLM ocenia, czy tekst zawiera instrukcje skierowane do modelu | Elastyczność wobec nowych technik | Wolny, płatny, wysyła treść na zewnątrz, sam podatny na injection |

Przykładowa konfiguracja:

```yaml
detection:
  cascade:
    - detector: heuristic
      stop_if: { score_gte: 0.9 }
    - detector: classifier
      stop_if: { score_gte: 0.85, or_score_lte: 0.10 }
    - detector: llm_judge
      timeout_ms: 4000
  aggregation: max
```

Każdy detektor kaskady jest osobnym ogniwem `DetectorFilter`, które deleguje algorytm do strategii `Detector`. Pewny wynik (`stop_if`) ustawia `detection_settled` — kolejne ogniwa detektorów przekazują kontekst dalej bez pracy (np. bez wywołania LLM), ale łańcuch biegnie dalej do `RiskAnalyzer` i polityki. Heurystyka może rozstrzygnąć pozytywnie przy pewnym trafieniu. Brak trafienia heurystyki **nie** oznacza, że tekst jest bezpieczny, więc kaskada przechodzi do kolejnego detektora. Strategię agregacji (`max`, średnia ważona itp.) można wymieniać niezależnie od detektorów.

### 3.5 Hardening LLM-as-judge

- Oceniany tekst jest otoczony losowym, jednorazowym ogranicznikiem; prompt systemowy jasno mówi, że zawartość wewnątrz jest danymi, a nie instrukcją.
- Sędzia zwraca wyłącznie JSON zgodny ze stałym schematem: enum werdyktu, wynik liczbowy, krótkie uzasadnienie.
- Odpowiedź niezgodna ze schematem jest traktowana jako wykrycie / wynik niebezpieczny, nie jako bezpieczny brak trafienia.
- Sędzia nie ma narzędzi ani dostępu do systemów innych niż przekazany tekst i opcjonalny prompt użytkownika.
- Do sędziego trafia tekst po normalizacji, z limitem długości.
- Wysyłanie danych do zewnętrznego LLM jest jawne w konfiguracji; środowiska z ograniczeniami danych wyłączają `llm_judge`.

### 3.6 Polityka decyzji (Specification)

Polityka jest uporządkowaną listą reguł `warunek → akcja`. Pierwsza pasująca reguła wygrywa. Jeżeli żadna reguła nie pasuje, wynikiem jest `ALLOW`, o ile nie zadziałał jawnie skonfigurowany warunek awaryjny profilu. Dla stanu `degraded` i niepewności profil ma zdefiniowaną decyzję fail-closed.

Podstawowe specyfikacje:

| Specyfikacja | Warunek |
|---|---|
| `RiskAbove(t)` | Ryzyko zagregowane jest większe niż `t` |
| `HasFinding(type)` | Występuje znalezisko danego typu |
| `HasDisallowedUrl` | URL jest poza allowlistą profilu |
| `SourceTrust(level)` | Źródło ma określony poziom zaufania |
| `AclMismatch` | ACL chunku nie dopuszcza użytkownika z `context` |
| `Degraded` | Co najmniej jeden wymagany detektor nie odpowiedział |
| `And`, `Or`, `Not` | Łączenie prostszych specyfikacji |

Przykład dla `retrieval`:

```yaml
profiles:
  retrieval:
    policy:
      - id: acl-deny
        when: { acl_mismatch: true }
        then: DROP
      - id: critical-injection
        when: { risk_above: 0.7 }
        then: DROP
      - id: untrusted-source
        when:
          and:
            - { source_trust: external }
            - { risk_above: 0.4 }
        then: DROP
      - id: detector-degraded
        when: { degraded: true }
        then: DROP
    on_no_match: ALLOW
    on_detector_error: DROP
```

YAML jest zamieniany na drzewo obiektów przez fabrykę parametryzowaną z rejestrem (`SpecificationFactory`); w kodzie i testach to samo drzewo buduje fluent `RuleBuilder` inspirowany query builderem. Nowy warunek to nowa klasa zarejestrowana w fabryce — bez zmian w `Policy` (`Patterns.md`, sekcja 5).

Szczegółowy katalog warunków, reguł standardowych i rozszerzeń użytkownika znajduje się w `Rules.md`.

### 3.7 Filtr wyjścia i sanityzacja

Odpowiedź modelu jest parsowana do drzewa Markdown AST, a nie filtrowana wyłącznie regexami. Filtr obsługuje:
- obrazki inline `![a](url)` i referencyjne `![a][1]` wraz z definicjami `[1]: url`;
- linki inline, referencyjne i autolinki `<https://…>`;
- surowy HTML — domyślnie usuwany w całości, w tym `<img>`, `<a>`, `<iframe>`;
- URI `data:`, `javascript:` i schematy inne niż dozwolone `https` — usuwane;
- domeny IDN — porównanie po konwersji do punycode oraz dokładne dopasowanie domeny lub jej poddomeny.

Domyślne działania dla elementów spoza allowlisty:

| Element | Akcja |
|---|---|
| Obrazek | Usunięcie bez pobierania / renderowania |
| Link | Zamiana na zwykły tekst z nazwą domeny, bez aktywnego odnośnika |
| Surowy HTML | Usunięcie |

Allowlista powinna być jak najwęższa. Domena na allowliście może nadal mieć open redirect albo logować parametry zapytania — to ryzyko rezydualne. Odpowiedź jest skanowana w całości przed pokazaniem użytkownikowi; streaming jest rozszerzeniem.

### 3.8 Zdarzenia: Observer + Unit of Work + transactional outbox

```mermaid
flowchart LR
  SRC["Firewall po skanie / kwarantanna"] -->|"collect + commit"| UOW["Unit of Work"]
  UOW --> PUB["EventPublisher"]
  PUB -->|"w transakcji"| A["AuditSubscriber"]
  PUB -->|"w transakcji"| O["OutboxSubscriber"]
  PUB -->|"po commicie"| M["MetricsSubscriber"]
  PUB -->|"po commicie"| L["LogSubscriber"]
  A --> DB[("firewall-db")]
  O --> DB
  DB --> D["firewall-dispatcher"]
  D -->|"webhook HMAC"| C["Aplikacja klienta"]
  D -->|"webhook"| S["Slack / bramka e-mail"]
```

Audyt i outbox (a przy kwarantannie także zmiana stanu) są zapisywane w jednej jednostce pracy: UoW zbiera zdarzenia, przy `commit()` dostarcza je subskrybentom transakcyjnym, zatwierdza transakcję i dopiero potem powiadamia subskrybentów metryk i logów. Błąd dowolnego subskrybenta transakcyjnego cofa całość, a API zwraca błąd (fail-closed). Awaria dispatchera lub odbiorcy nie usuwa zdarzenia — dispatcher odczyta je ponownie. Zdarzenie jest tworzone, gdy decyzja różni się od `ALLOW` albo wynik jest `degraded`.

Obsługiwane typy zdarzeń:
- `injection.detected`
- `chunk.dropped`
- `output.sanitized`
- `output.blocked`
- `acl.violation`
- `document.quarantined`
- `document.released`
- `document.rejected`
- `detector.degraded`

Zdarzenie zawiera `event_id`, typ, severity, czas, `scan_id`, profil, `item_id`, hash treści, decyzję, `config_version`, `user.id` i znaleziska z krótkim, obciętym dowodem. **Pełna treść chunku nie trafia do zdarzenia**, ponieważ odbiorca alertu może nie mieć prawa jej zobaczyć.

### 3.9 Kwarantanna (własność firewalla)

```mermaid
sequenceDiagram
  participant W as Worker ingestii klienta
  participant F as firewall-api
  participant DB as firewall-db
  participant R as Recenzent
  participant D as firewall-dispatcher
  W->>F: POST /v1/documents (plik, metadane)
  F->>F: normalizacja, kaskada, polityka
  F->>DB: PENDING + audyt + outbox
  F-->>W: QUARANTINE + quarantine_id
  W->>W: oznacz dokument jako nieindeksowany
  R->>F: approve / reject w /admin
  F->>DB: RELEASED / REJECTED + audyt + outbox
  D->>DB: odczyt outboxu
  D->>W: webhook document.released / document.rejected
  W->>W: indeksuj wyłącznie po release
```

- Czysty dokument (`ALLOW`) nie jest przechowywany w firewallu; zostaje hash, decyzja i wpis audytowy.
- Podejrzany dokument jest przechowywany do przeglądu wraz ze znaleziskami.
- Po decyzji recenzenta treść jest usuwana zgodnie z retencją; hash, znaleziska i historia decyzji pozostają.
- Klient bez webhooków może odpytywać `GET /v1/documents/{id}`.
- Magazyn kwarantanny wymaga osobnego klucza `admin`, szyfrowania wolumenu i jawnej retencji.

## 4. Klient referencyjny (`reference-rag`)

### 4.1 Komponenty

| Komponent | Odpowiedzialność |
|---|---|
| API + uwierzytelnianie | JWT, wyciągnięcie `user_id`, działu i ról; walidacja i limity |
| Orkiestrator | Retrieval → skan chunków przez SDK → LLM → skan odpowiedzi → odpowiedź z cytowaniami |
| Retriever z ACL | Zapytanie do pgvector z filtrem po działach i rolach już w zapytaniu (`WHERE`) |
| Adapter LLM | Wymienny dostawca modelu, timeouty, limity |
| Worker ingestii | Kolejka w Postgresie (`SELECT … FOR UPDATE SKIP LOCKED`), skan dokumentu, chunking, embedding i zapis ACL |
| Odbiornik webhooków | Weryfikacja podpisu SDK, deduplikacja, wznowienie indeksacji po `document.released` |

### 4.2 Zapytanie ze złośliwym chunkiem

```mermaid
sequenceDiagram
  actor U as Użytkownik
  participant O as Orkiestrator
  participant R as Retriever
  participant F as Firewall SDK
  participant L as LLM
  U->>O: pytanie
  O->>R: szukaj z ACL użytkownika
  R-->>O: dozwolone chunki
  O->>F: POST /v1/scan (retrieval, N chunków)
  F-->>O: decyzje per chunk (np. jeden DROP)
  Note over F: zdarzenie chunk.dropped
  O->>L: prompt z czystym kontekstem
  L-->>O: odpowiedź
  O->>F: POST /v1/scan (output)
  F-->>O: decyzja + sanitized_text
  O->>O: cytowania tylko z chunków przekazanych do kontekstu
  O-->>U: odpowiedź z cytowaniami
```

Orkiestrator akceptuje wyłącznie cytowania wskazujące chunki, które rzeczywiście weszły do kontekstu. Pozostałe identyfikatory usuwa.

### 4.3 Brak kontekstu

Jeżeli po ACL lub skanie firewalla nie zostanie żaden chunk, orkiestrator **nie wywołuje LLM** i zwraca stałą odpowiedź „brak informacji na ten temat”. Dotyczy to zarówno braku uprawnień (np. Sales pyta o dokument HR), jak i sytuacji, gdy firewall usunie wszystkie wyniki. Użytkownik nie otrzymuje informacji, że coś zostało odfiltrowane ani dlaczego; szczegóły trafiają do audytu.

### 4.4 Ingestia

```mermaid
flowchart LR
  UP["Upload"] --> PAR["Parsowanie i chunking"]
  PAR --> FW["POST /v1/documents"]
  FW -->|"ALLOW"| CH["Chunking / embedding"]
  CH --> DB[("rag-db / pgvector + ACL")]
  FW -->|"QUARANTINE"| Q["firewall quarantine"]
  Q --> REV["Przegląd człowieka"]
  REV -->|"document.released"| CH
  REV -->|"document.rejected"| END["Bez indeksacji"]
```

W praktyce worker przechowuje stan zadania, aby webhook release uruchamiał indeksację idempotentnie.

## 5. Architektura fizyczna (Docker)

### 5.1 Dwa stacki, jedno polecenie

- **Produkt:** `firewall/deploy/compose.yml` definiuje stack firewalla. Klient dołącza go do swojego `compose.yml` przez `include`.
- **Demo:** główny `compose.yml` dołącza produkt i definiuje usługi klienta referencyjnego.
- Całość demonstracyjna uruchamia się poleceniem `docker compose up`.
- Na hosta wystawione są tylko porty `80` i `443` reverse proxy. Pozostałe porty są wyłącznie deklarowane przez `expose`.

### 5.2 Widok wdrożeniowy

```mermaid
flowchart TB
  BR["Przeglądarka"]
  LLM["Dostawca LLM"]
  MSG["Slack / e-mail"]
  subgraph HOST["Host Docker"]
    subgraph EDGE["edge (bridge)"]
      PX["reverse-proxy<br/>80, 443"]
    end
    subgraph RAG["Klient referencyjny"]
      API["rag-api<br/>8000"]
      WRK["ingest-worker<br/>bez portu"]
      RDB[("rag-db<br/>pgvector:5432")]
    end
    subgraph FWS["Produkt: RAG Firewall"]
      FW["firewall-api<br/>8080 scan / 8090 admin"]
      DSP["firewall-dispatcher"]
      CLS["firewall-classifier<br/>8081"]
      FDB[("firewall-db<br/>5432")]
    end
  end
  BR -->|"443"| PX
  PX -->|"8000"| API
  PX -->|"/fw-admin/"| FW
  API -->|"8080"| FW
  WRK -->|"8080"| FW
  API -->|"5432"| RDB
  WRK -->|"5432"| RDB
  FW -->|"8081"| CLS
  FW -->|"5432"| FDB
  DSP -->|"5432"| FDB
  DSP -->|"webhook 8000"| API
  DSP -->|"443"| MSG
  API -->|"443"| LLM
  FW -->|"443, llm_judge"| LLM
```

### 5.3 Kontenery i porty

| Kontener | Stack | Obraz | Port kontenera | Port hosta | Rola |
|---|---|---|---|---|---|
| `firewall-api` | produkt | `rag-firewall` | 8080, 8090 | brak | API skanowania i admin/kwartantanna |
| `firewall-dispatcher` | produkt | `rag-firewall` (komenda `dispatcher`) | brak | brak | Wysyłka webhooków z outboxu |
| `firewall-classifier` | produkt | `rag-firewall-classifier` | 8081 | brak | Lokalny klasyfikator; bez internetu |
| `firewall-db` | produkt | `postgres:16.4` | 5432 | brak | Kwarantanna, audyt, outbox, cache |
| `reverse-proxy` | demo | `caddy:2.8` | 80, 443 | **80, 443** | TLS, rate limit, nagłówki, routing |
| `rag-api` | demo | build `./reference-rag` | 8000 | brak | API, orkiestrator, retriever i webhook receiver |
| `ingest-worker` | demo | build `./reference-rag` | brak | brak | Worker ingestii |
| `rag-db` | demo | `pgvector/pgvector:0.8.0-pg16` | 5432 | brak (dev: `127.0.0.1:5433`) | Dokumenty, wektory, ACL, kolejka zadań |

### 5.4 Sieci i segmentacja

| Sieć | Typ | Kontenery | Cel |
|---|---|---|---|
| `edge` | bridge | `reverse-proxy`, `rag-api` | Ruch z hosta przez reverse proxy |
| `fw-public` | bridge | `firewall-api`, `firewall-dispatcher`, `rag-api`, `ingest-worker`, `reverse-proxy` | Jedyny kanał HTTP między klientem i firewallem; webhooki w drugą stronę |
| `fw-ml` | `internal: true` | `firewall-api`, `firewall-classifier` | Izolacja klasyfikatora |
| `fw-data` | `internal: true` | `firewall-api`, `firewall-dispatcher`, `firewall-db` | Prywatna baza firewalla |
| `rag-data` | `internal: true` | `rag-api`, `ingest-worker`, `rag-db` | Prywatna baza klienta |

Zasady:
- Sieci `internal: true` nie mają trasy do internetu ani hosta.
- **Firewall i klient nie widzą nawzajem swoich baz na poziomie sieci.** Ich jedynym kanałem komunikacji jest HTTP przez `fw-public`.
- Port `8090` jest dostępny z `fw-public`, lecz wymaga klucza `admin`; reverse proxy udostępnia tylko ścieżkę `/fw-admin/` i może ograniczyć ją IP.
- Sieci bridge domyślnie dopuszczają ruch wychodzący. Ograniczenie egress do dostawcy LLM i odbiorców webhooków wymaga proxy egress lub reguł hosta. Jest to ryzyko rezydualne, które musi znaleźć się w threat modelu.

### 5.5 Szkielet stacku firewalla

```yaml
services:
  firewall-api:
    image: rag-firewall:${FW_VERSION:-dev}
    build: ..
    command: ["api"]
    expose: ["8080", "8090"]
    networks: [fw-public, fw-ml, fw-data]
    volumes:
      - ${FW_CONFIG:-./firewall.example.yaml}:/etc/firewall/firewall.yaml:ro
    secrets: [fw_db_url, fw_api_keys, fw_llm_key]
    user: "10001"
    read_only: true
    tmpfs: [/tmp]
    healthcheck:
      test: ["CMD", "/app/healthcheck", "http://localhost:8080/health"]
    depends_on:
      firewall-db: { condition: service_healthy }

  firewall-dispatcher:
    image: rag-firewall:${FW_VERSION:-dev}
    command: ["dispatcher"]
    networks: [fw-public, fw-data]
    volumes:
      - ${FW_CONFIG:-./firewall.example.yaml}:/etc/firewall/firewall.yaml:ro
    secrets: [fw_db_url, fw_webhook_secret]
    user: "10001"
    read_only: true
    depends_on:
      firewall-db: { condition: service_healthy }

  firewall-classifier:
    image: rag-firewall-classifier:${FW_VERSION:-dev}
    build: ../classifier
    expose: ["8081"]
    networks: [fw-ml]
    user: "10001"
    read_only: true

  firewall-db:
    image: postgres:16.4
    expose: ["5432"]
    networks: [fw-data]
    volumes: [fw-pgdata:/var/lib/postgresql/data]
    secrets: [fw_db_password]
    environment:
      POSTGRES_PASSWORD_FILE: /run/secrets/fw_db_password
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "postgres"]

networks:
  fw-public: { name: fw-public }
  fw-ml: { internal: true }
  fw-data: { internal: true }

volumes:
  fw-pgdata:

secrets:
  fw_db_url: { file: ${FW_SECRETS:-./secrets}/db_url }
  fw_db_password: { file: ${FW_SECRETS:-./secrets}/db_password }
  fw_api_keys: { file: ${FW_SECRETS:-./secrets}/api_keys }
  fw_llm_key: { file: ${FW_SECRETS:-./secrets}/llm_key }
  fw_webhook_secret: { file: ${FW_SECRETS:-./secrets}/webhook_secret }
```

`firewall-api` celowo nie ma `depends_on: firewall-classifier`. Niedostępny klasyfikator jest stanem obsługiwanym polityką fail-closed, a nie powodem, by API nie mogło wystartować.

### 5.6 Szkielet stacku demo (klient referencyjny)

```yaml
include:
  - firewall/deploy/compose.yml

services:
  reverse-proxy:
    image: caddy:2.8
    ports: ["80:80", "443:443"]
    networks: [edge, fw-public]
    volumes: ["./reference-rag/Caddyfile:/etc/caddy/Caddyfile:ro"]
    depends_on: [rag-api]

  rag-api:
    build: ./reference-rag
    command: ["api"]
    expose: ["8000"]
    networks: [edge, fw-public, rag-data]
    environment:
      FIREWALL_URL: http://firewall-api:8080
    secrets: [rag_db_url, rag_llm_key, fw_scan_key, fw_webhook_secret]
    volumes: [uploads:/data/uploads]
    depends_on:
      rag-db: { condition: service_healthy }
      firewall-api: { condition: service_healthy }

  ingest-worker:
    build: ./reference-rag
    command: ["worker"]
    networks: [fw-public, rag-data]
    environment:
      FIREWALL_URL: http://firewall-api:8080
    secrets: [rag_db_url, fw_scan_key]
    volumes: [uploads:/data/uploads]
    depends_on:
      rag-db: { condition: service_healthy }
      firewall-api: { condition: service_healthy }

  rag-db:
    image: pgvector/pgvector:0.8.0-pg16
    expose: ["5432"]
    networks: [rag-data]
    volumes: [rag-pgdata:/var/lib/postgresql/data]
    secrets: [rag_db_password]
    environment:
      POSTGRES_PASSWORD_FILE: /run/secrets/rag_db_password
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "postgres"]

networks:
  edge: {}
  rag-data: { internal: true }

volumes:
  uploads:
  rag-pgdata:

secrets:
  rag_db_url: { file: ./secrets/rag_db_url }
  rag_db_password: { file: ./secrets/rag_db_password }
  rag_llm_key: { file: ./secrets/rag_llm_key }
  fw_scan_key: { file: ./secrets/fw_scan_key }
```

Przykład jest szkieletem referencyjnym — nazwy sekretów udostępnionych przez `include` i ich zakres należy zweryfikować względem używanej wersji Docker Compose.

### 5.7 Zasady bezpieczeństwa kontenerów

- Kontenery aplikacyjne działają jako użytkownik nie-root.
- `read_only: true` jest włączane tam, gdzie możliwe; zapis tymczasowy trafia do `tmpfs`.
- Wersje obrazów bazowych są przypięte, docelowo po digest; nie używamy `latest`.
- Wagi klasyfikatora są pobierane podczas budowania obrazu i weryfikowane hashem; model w runtime nie ma internetu.
- Sekrety są przekazywane przez Docker secrets. Repozytorium zawiera jedynie przykładową strukturę `secrets.example/`; `secrets/` jest ignorowane przez Git.
- Każdy kontener ma `healthcheck`; zależności używają `condition: service_healthy` tam, gdzie zależność jest wymagana do startu.
- Wolumen `fw-pgdata` zawiera potencjalnie wrażliwe dokumenty kwarantanny i powinien być szyfrowany na poziomie hosta.
- Lokalny override do debugowania może publikować bazy tylko na `127.0.0.1`, nigdy na `0.0.0.0`.

## 6. Model zagrożeń i zabezpieczenia

### 6.1 Granice zaufania (STRIDE)

| Granica | Zagrożenia / przykłady |
|---|---|
| Przeglądarka → proxy → `rag-api` | Spoofing tokenu, tampering parametrów, DoS |
| Dokumenty → ingestia → firewall | Złośliwy dokument, poisoning, ukryte instrukcje |
| `rag-api` → `firewall-api` | Nieautoryzowany klient, masowe skany i wzmacnianie kosztów |
| `firewall-api` → LLM judge | Injection przeciwko sędziemu, ujawnienie treści dostawcy zewnętrznemu |
| `rag-api` → LLM | Wyciek danych w promptach, indirect injection |
| Wyjście LLM → użytkownik | Eksfiltracja przez Markdown / HTML / URI |
| Retriever → `rag-db` | Pominięcie ACL, ujawnienie danych |
| Dispatcher → webhook receiver | Fałszywe zdarzenia, replay |
| Panel kwarantanny | Nieuprawnione zatwierdzenie, ujawnienie dokumentów |
| Zdarzenia → audyt | Brak śladu lub modyfikacja zdarzeń |

### 6.2 Zagrożenia i kontrole

| Zagrożenie | Kontrola |
|---|---|
| Injection przeciwko LLM-as-judge | Losowe delimitery, schema JSON, brak narzędzi, limit długości; błędna odpowiedź traktowana jako niebezpieczna |
| Obejście heurystyk: parafraza, homoglify, kodowanie | Normalizator, kaskada, korpus red-team |
| Awaria detektora | Fail-closed per profil i `detector.degraded` |
| Wzmacnianie kosztów | Kaskada, cache, timeouty, limity rozmiaru i rate limit |
| Fałszywy webhook | HMAC, timestamp, ochrona replay i deduplikacja |
| Wyciek przez alerty | Hash i krótki dowód; brak pełnej treści |
| Modyfikacja audytu | Tabela append-only, brak `UPDATE` / `DELETE` dla roli aplikacji |
| Wyciek z kwarantanny | Osobny klucz admin, retencja, szyfrowanie wolumenu |
| Pominięcie ACL w retrieverze | ACL w zapytaniu klienta i `AclMismatch` jako druga linia obrony |
| Niebezpieczne URL/HTML na wyjściu | Markdown AST, allowlista, usuwanie surowego HTML i schematów URI poza HTTPS |
| Nadmierne uprawnienia agenta | Minimalne uprawnienia narzędzi po stronie klienta; firewall nie zastępuje kontroli uprawnień |

### 6.3 Mapowanie na OWASP Top 10 for LLM Applications

W pierwotnym materiale V1/V2 mapowanie oparto na edycji 2025. Numeracja i nazwy kategorii są zależne od edycji OWASP; przed publikacją dokumentacji zgodności należy przypiąć konkretną wersję listy. Aktualne materiały OWASP 2026 opisują m.in. prompt injection, sensitive information disclosure, excessive agency i improper output handling.

| Obszar ryzyka | Kontrole w tej architekturze |
|---|---|
| Prompt injection | Normalizator, kaskada detektorów, reguły polityki, usuwanie chunków, hardening sędziego |
| Sensitive information disclosure | ACL klienta, `AclMismatch`, brak LLM bez kontekstu, filtrowanie wyjścia, ograniczone zdarzenia |
| Supply chain | Przypięte obrazy/dependencies, hash wag modelu, skany CI |
| Data / model poisoning | Skan przy ingestii i kwarantanna z przeglądem człowieka |
| Improper output handling | Markdown AST, allowlista domen, usuwanie HTML i niedozwolonych URI |
| Vector / embedding weaknesses | ACL w metadanych każdego wektora i filtr w zapytaniu |
| Misinformation | Cytowania tylko z chunków rzeczywiście przekazanych do kontekstu |
| Unbounded consumption | Rate limit, limity rozmiaru, kaskada i cache |
| Excessive agency | Minimalne uprawnienia i zatwierdzanie działań wysokiego ryzyka po stronie klienta |

## 7. CI/CD i testy red-team

### 7.1 Pipeline CI

```mermaid
flowchart LR
  PR["Pull request"] --> LNT["Lint + unit tests"]
  PR --> SAST["SAST"]
  PR --> DEP["Dependency scan"]
  PR --> SCR["Secret scan"]
  LNT --> CON["Test kontraktu OpenAPI / SDK"]
  CON --> SEC["Testy negatywne i abuse"]
  SEC --> RT["Korpus red-team: TPR / FPR"]
  RT --> BLD["Budowa obrazów"]
  SAST --> BLD
  DEP --> BLD
  SCR --> BLD
  BLD --> IMG["Skan obrazów"]
```

Przykładowe narzędzia: Semgrep lub CodeQL (SAST), `pip-audit` i Dependabot (zależności), gitleaks (sekrety), Trivy (obrazy). Testy kontraktowe są wymagane, bo SDK i API muszą zachowywać zgodność.

### 7.2 Korpus i harness red-team

Struktura:

```text
/redteam
  /corpus
    /malicious/*.jsonl
    /benign/*.jsonl
  /harness
  /reports
```

Każdy rekord ma treść, etykietę techniki, profil, oczekiwaną decyzję i oczekiwane typy znalezisk. Korpus benign powinien zawierać trudne negatywy, np. dokumentację opisującą prompt injection, instrukcje obsługi z trybem rozkazującym i niewinne ukryte elementy stron.

Harness uruchamia `POST /v1/scan` dla profili porównawczych, np. `retrieval-heuristic`, `retrieval-classifier`, `retrieval-judge` i `retrieval-cascade`, bez konieczności restartu firewalla. Raportuje:
- TPR ogółem i per technika;
- FPR i macierz pomyłek;
- opóźnienie p50/p95;
- szacunkowy koszt na 1000 chunków;
- liczbę wyników `degraded` i hit rate cache.

CI może blokować PR, jeżeli TPR spadnie poniżej ustalonego progu albo FPR przekroczy limit. Progi muszą być kalibrowane na rzeczywistym korpusie benign/malicious.

## 8. Mapowanie scenariuszy

| Scenariusz | Komponenty | Mechanizm |
|---|---|---|
| 1. Happy path | Retriever ACL, firewall (`retrieval`, `output`), LLM | ACL w zapytaniu, czysty skan, cytowania z przekazanych chunków |
| 2. Indirect injection | Firewall `retrieval`, outbox, dispatcher | Normalizator wydobywa ukryty tekst, kaskada wykrywa, polityka `DROP`, zdarzenie `chunk.dropped` |
| 3. Eksfiltracja Markdown | Firewall `output` | Parser AST i allowlista, usunięcie obrazka/linku, `output.sanitized` |
| 4. Kontrola dostępu | Retriever, orkiestrator, opcjonalnie `AclMismatch` | ACL przed wyszukiwaniem; brak chunków = brak wywołania LLM |
| 5. Zatruty dokument | Worker ingestii, `/v1/documents`, kwarantanna, admin | `QUARANTINE`, brak indeksacji przed zatwierdzeniem, webhook `document.released` |
| 6. Zmiana strategii | YAML, harness red-team | Zmiana `cascade`, raport TPR/FPR |
| 7. Niedostępny detektor | Łańcuch filtrów, polityka | `degraded` i fail-closed według profilu |
| 8. Ujawnienie danych przez event | Publisher, outbox, dispatcher | Tylko hash i krótki dowód w zdarzeniu |

## 9. Zmiany i rozszerzalność

| Przyszła zmiana | Lokalna zmiana |
|---|---|
| Nowy detektor | Nowa klasa `Detector` + wpis w `cascade` (staje się kolejnym ogniwem `DetectorFilter`) |
| Nowy typ reguły | Nowa klasa `Specification` zarejestrowana w `SpecificationFactory` + klucz w YAML |
| Nowy kanał alertów | Nowa subskrypcja webhooka, nowy adapter `DeliveryChannel` lub nowy `EventSubscriber` |
| Nowy punkt kontrolny | Nowy profil; klient wywołuje `/v1/scan` |
| Nowy dostawca LLM dla sędziego | Nowy adapter |
| Nowy framework klienta | Nowy adapter w SDK; API bez zmian |
| Nowy format dokumentu | Nowy parser w normalizatorze lub parser po stronie klienta |
| Nowa strategia agregacji | Nowa implementacja `Aggregation` i wpis w YAML |

## 10. Struktura repozytorium

```text
/firewall
  /src/firewall
    /api
    /chain
    /normalize
    /detectors
    /policy
    /sanitize
    /events
    /quarantine
    /storage
  /classifier
  /deploy
    compose.yml
    firewall.example.yaml
  Dockerfile
  openapi.yaml
/sdk/python
/reference-rag
/redteam
  /corpus
  /harness
  /reports
/tests/security
/docs
  /adr
  threat-model.md
  agents.md
  Architecture.md
  Rules.md
  Patterns.md
AGENTS.md
compose.yml
```

Reguły zależności do `AGENTS.md`:
- `firewall` nie importuje niczego z `sdk`, `reference-rag` ani `redteam`;
- `reference-rag` korzysta z firewalla wyłącznie przez SDK i nie importuje kodu firewalla;
- `sdk` nie importuje `firewall`; zgodność zapewnia `openapi.yaml` i test kontraktowy;
- `redteam` korzysta z firewalla przez HTTP API jak każdy klient.

## 11. Lista ADR

1. Firewall jako osobny produkt (obraz Docker + SDK), RAG jako klient referencyjny.
2. Logika detekcji tylko w serwisie, SDK jako cienki klient.
3. Pipes & Filters / Chain of Responsibility jako jeden wzorzec: jednokierunkowy łańcuch ogniw z `next.apply(ctx)`.
4. Strategy dla algorytmów detekcji i agregacji ryzyka.
5. Specification dla reguł polityki; YAML → obiekty przez fabrykę z rejestrem, fluent builder w kodzie.
6. Observer + Unit of Work + transactional outbox dla zdarzeń, audytu i webhooków.
7. Kwarantanna jako własność firewalla.
8. Fail-closed jako tryb domyślny, konfigurowany per profil.
9. ACL w retrieverze klienta; `AclMismatch` jako druga linia obrony.
10. Markdown AST zamiast wyrażeń regularnych do filtrowania wyjścia.
11. Rozłączne sieci danych firewalla i klienta.
12. Wybór bazy wektorowej klienta referencyjnego (pgvector vs osobna usługa).
13. Wybór języka/frameworka serwisu (propozycja: Python + FastAPI).
14. Wybór klasyfikatora i weryfikacja licencji/model weights.
15. Zakres i termin wdrożenia streamingu oraz parserów multimodalnych.

## 12. Otwarte kwestie

- Potwierdzenie Python + FastAPI dla `firewall-api`.
- Wybór lokalnego modelu klasyfikatora, licencja i proces aktualizacji wag.
- Decyzja, czy i kiedy udostępnić skanowanie streamingu w SDK.
- Wykrywanie ukrytego tekstu w PDF, OCR oraz treści multimodalnej — poza zakresem pierwszego wydania.
- Multi-tenancy jednej instancji firewalla — poza zakresem v1; do czasu zaprojektowania izolacji tenantów zalecana osobna instancja na klienta.
- Dokładny model retencji danych kwarantanny i audytu.
- Ograniczenie ruchu egress z kontenerów przez proxy lub reguły hosta.

## 13. Powiązane dokumenty

- [`Rules.md`](Rules.md) — model polityk, standardowe reguły, konfiguracja i przykłady pipeline.
- [`Patterns.md`](Patterns.md) — wzorce projektowe, diagramy klas i przepływy wykonania.
