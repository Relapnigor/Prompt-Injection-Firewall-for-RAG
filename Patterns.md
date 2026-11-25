# RAG Firewall — wzorce projektowe i propozycje implementacji

> Dokument rozwija wzorce wskazane w architekturze V2. Diagramy przedstawiają proponowany podział klas i przepływy współpracy — są szkicem implementacyjnym, a nie deklaracją, że klasy już istnieją w kodzie.

## 1. Przegląd wzorców

| Wzorzec | Miejsce | Dlaczego go używamy |
|---|---|---|
| Pipes & Filters | Pipeline profilu | Każdy filtr wykonuje jedną odpowiedzialność na wspólnym `ScanContext`; profile składają pipeline z filtrów |
| Chain of Responsibility | Kaskada detektorów | Detektor może rozstrzygnąć przypadek albo przekazać go dalej; drogi LLM-as-judge uruchamiany jest tylko dla niepewnych przypadków |
| Strategy | Detektory i agregacja ryzyka | Można wymieniać heurystykę, lokalny classifier, LLM judge i sposób agregacji przez konfigurację |
| Specification | Reguły polityki | Warunki są obiektami, które można testować i łączyć przez `And`, `Or`, `Not` |
| Observer | Zdarzenia bezpieczeństwa | Firewall publikuje zdarzenie, nie znając odbiorców audytu, metryk i logów |
| Transactional Outbox | Trwała dostawa zdarzeń | Audyt i zlecenie webhooka zapisywane są w jednej transakcji; dispatcher wysyła je poza ścieżką skanowania |
| Adapter | Klient LLM, classifier i adapter frameworka RAG | Zmiana dostawcy lub frameworka bez zmian w logice firewalla |
| Facade | SDK klienta | Użytkownik SDK dostaje proste API bez szczegółów HTTP, retry, podpisów i obsługi błędów |

### 1.1 Który wzorzec robi co?

- **Pipes & Filters** dotyczy całego przetwarzania `ScanRequest` — np. normalizacja, detekcja, polityka i sanityzacja.
- **Chain of Responsibility** dotyczy jednego fragmentu tego pipeline'u — kaskady detektorów, w której można zakończyć analizę wcześniej.
- **Strategy** dostarcza wymienne algorytmy wykonywane przez elementy pipeline'u.
- **Specification** odpowiada na pytanie „czy warunek jest spełniony?”, nie wykonuje akcji i nie zna transportu.
- **Observer** dystrybuuje zdarzenie wewnątrz procesu; **Transactional Outbox** utrwala informację, że zdarzenie trzeba dostarczyć poza proces.
- **Adapter** dopasowuje zewnętrzny interfejs do interfejsu oczekiwanego przez firewall/klienta; **Facade** upraszcza publiczne API dla integratora.

## 2. Architektura klas — widok zbiorczy

Poniższy diagram pokazuje relacje między głównymi obszarami. Szczegółowe diagramy każdego wzorca znajdują się dalej.

```mermaid
classDiagram
  class Firewall {
    +scan(request) ScanResult
    +scan_document(request) DocumentScanResult
  }
  class ProfileRegistry {
    +get(profile_name) Profile
  }
  class Profile {
    +name
    +filters
    +policy
    +on_no_match
    +on_detector_error
  }
  class Pipeline {
    +run(ctx) ScanContext
  }
  class ScanContext {
    +original_text
    +normalized_text
    +hidden_segments
    +findings
    +risk
    +decision
    +sanitized_text
    +degraded
  }
  class Filter {
    <<interface>>
    +apply(ctx) ScanContext
  }
  class Normalizer
  class MarkdownFilter
  class DetectorCascade
  class PolicyFilter
  class Sanitizer
  class Detector {
    <<interface>>
    +detect(ctx) List~Finding~
  }
  class HeuristicDetector
  class ClassifierDetector
  class LlmJudgeDetector
  class AggregationStrategy {
    <<interface>>
    +combine(findings) float
  }
  class Policy {
    +decide(ctx) Decision
  }
  class Rule {
    +id
    +specification
    +action
  }
  class Specification {
    <<interface>>
    +isSatisfiedBy(ctx) bool
  }
  class EventPublisher {
    +publish(event)
    +subscribe(subscriber)
  }
  class EventSubscriber {
    <<interface>>
    +on(event, unitOfWork)
  }
  class UnitOfWork {
    +begin()
    +commit()
    +rollback()
  }
  class QuarantineService {
    +hold(document)
    +approve(id)
    +reject(id)
  }
  class ScanCache {
    +get(key)
    +put(key, result)
  }
  Firewall --> ProfileRegistry
  ProfileRegistry --> Profile
  Firewall --> Pipeline
  Firewall --> ScanCache
  Pipeline --> ScanContext
  Pipeline --> Filter
  Filter <|.. Normalizer
  Filter <|.. MarkdownFilter
  Filter <|.. DetectorCascade
  Filter <|.. PolicyFilter
  Filter <|.. Sanitizer
  DetectorCascade --> Detector
  Detector <|.. HeuristicDetector
  Detector <|.. ClassifierDetector
  Detector <|.. LlmJudgeDetector
  DetectorCascade --> AggregationStrategy
  PolicyFilter --> Policy
  Policy --> Rule
  Rule --> Specification
  Firewall --> EventPublisher
  EventPublisher --> EventSubscriber
  EventSubscriber --> UnitOfWork
  Firewall --> QuarantineService
```

## 3. Pipes & Filters — pipeline profilu

### 3.1 Idea

Każdy filtr implementuje ten sam kontrakt `apply(ctx) -> ctx`. Filtry nie powinny wywoływać się wzajemnie ani znać RAG klienta. `Pipeline` odpowiada wyłącznie za kolejność wykonania. Lista filtrów i ich konfiguracja pochodzą z profilu YAML.

Przykład pipeline'u `retrieval`:

```mermaid
flowchart LR
  REQ["ScanRequest"] --> N["Normalizer"]
  N --> D["DetectorCascade"]
  D --> A["Aggregation"]
  A --> P["PolicyFilter"]
  P --> OUT["ScanResult"]
```

Przykład `output` dodaje parser Markdown oraz sanityzator:

```mermaid
flowchart LR
  REQ["Output item"] --> N["Normalizer"]
  N --> MD["MarkdownFilter (AST)"]
  MD --> D["DetectorCascade"]
  D --> A["Aggregation"]
  A --> P["PolicyFilter"]
  P --> S["Sanitizer"]
  S --> OUT["ScanResult"]
```

### 3.2 Diagram klas

```mermaid
classDiagram
  class Pipeline {
    -filters: List~Filter~
    +run(ctx) ScanContext
  }
  class Filter {
    <<interface>>
    +apply(ctx) ScanContext
  }
  class ScanContext {
    +original_text
    +normalized_text
    +findings
    +risk
    +decision
    +sanitized_text
  }
  class Normalizer {
    +apply(ctx) ScanContext
  }
  class DetectorCascade {
    +apply(ctx) ScanContext
  }
  class MarkdownFilter {
    +apply(ctx) ScanContext
  }
  class PolicyFilter {
    +apply(ctx) ScanContext
  }
  class Sanitizer {
    +apply(ctx) ScanContext
  }
  Pipeline o--> Filter : executes in order
  Filter <|.. Normalizer
  Filter <|.. DetectorCascade
  Filter <|.. MarkdownFilter
  Filter <|.. PolicyFilter
  Filter <|.. Sanitizer
  Filter ..> ScanContext : reads / updates
```

### 3.3 Przepływ wykonania

```mermaid
sequenceDiagram
  participant F as Firewall
  participant P as Pipeline
  participant N as Normalizer
  participant D as DetectorCascade
  participant A as Aggregation
  participant R as PolicyFilter
  participant S as Sanitizer
  F->>P: run(ScanContext)
  P->>N: apply(ctx)
  N-->>P: ctx + normalized text + findings
  P->>D: apply(ctx)
  D-->>P: ctx + detector findings
  P->>A: combine(findings)
  A-->>P: ctx + risk score
  P->>R: apply(ctx)
  R-->>P: ctx + decision
  opt decision == SANITIZE
    P->>S: apply(ctx)
    S-->>P: ctx + sanitized_text
  end
  P-->>F: ScanContext
```

### 3.4 Proponowany kontrakt

```python
from typing import Protocol

class Filter(Protocol):
    def apply(self, ctx: "ScanContext") -> "ScanContext":
        """Apply one transformation / decision step and return context."""
```

Wymagania implementacyjne:
- filtr nie zapisuje samodzielnie zdarzeń do webhooka;
- filtr nie wykonuje zapytań do bazy klienta;
- filtr nie modyfikuje `original_text`;
- jeżeli tworzy nową reprezentację tekstu, zachowuje mapowanie zakresów do oryginału;
- błąd filtra jest przekazywany do mechanizmu fail-closed profilu, nie jest cicho ignorowany;
- konfiguracja profilu powinna być walidowana przed uruchomieniem pipeline'u.

## 4. Chain of Responsibility — kaskada detektorów

### 4.1 Idea

Kaskada rozwiązuje problem kosztu. Heurystyka jest tania, klasyfikator lokalny ma średni koszt, a LLM-as-judge jest najdroższy i może wysyłać dane poza środowisko. Każdy detektor może:
- zwrócić pewne trafienie i zakończyć łańcuch;
- zwrócić wynik niepewny, po czym analiza przechodzi do kolejnego detektora;
- zgłosić błąd/timeout, co ustawia `degraded` i uruchamia politykę awaryjną.

Brak trafienia heurystyki **nie** jest dowodem bezpieczeństwa i nie powinien automatycznie kończyć kaskady.

### 4.2 Diagram klas

```mermaid
classDiagram
  class DetectorCascade {
    -steps: List~DetectorStep~
    +run(ctx) DetectionResult
  }
  class DetectorStep {
    +detector: Detector
    +stopCondition
    +timeoutMs
  }
  class Detector {
    <<interface>>
    +detect(ctx) DetectorResult
  }
  class DetectorResult {
    +findings
    +score
    +confidence
    +status
  }
  class HeuristicDetector
  class ClassifierDetector
  class LlmJudgeDetector
  class StopCondition {
    <<interface>>
    +shouldStop(result) bool
  }
  class ScoreThreshold
  DetectorCascade o--> DetectorStep
  DetectorStep --> Detector
  Detector <|.. HeuristicDetector
  Detector <|.. ClassifierDetector
  Detector <|.. LlmJudgeDetector
  DetectorStep --> StopCondition
  StopCondition <|.. ScoreThreshold
```

### 4.3 Przepływ działania

```mermaid
sequenceDiagram
  participant C as DetectorCascade
  participant H as HeuristicDetector
  participant M as ClassifierDetector
  participant J as LlmJudgeDetector
  C->>H: detect(ctx)
  H-->>C: score=0.96, confidence=high
  alt wynik pewny i stop_if spełniony
    Note over C: kończy kaskadę
  else wynik niepewny
    C->>M: detect(ctx)
    M-->>C: score=0.53, confidence=medium
    alt classifier rozstrzygnął
      Note over C: zwraca wynik
    else wynik nadal niepewny
      C->>J: detect(ctx) z timeoutem
      J-->>C: verdict + score + rationale
    end
  end
  C-->>C: łączy znaleziska i status detektorów
```

### 4.4 Proponowany kontrakt

```python
class Detector(Protocol):
    def detect(self, ctx: "ScanContext") -> "DetectorResult":
        """Return findings, score, confidence and execution status."""
```

Wynik powinien rozróżniać co najmniej statusy `OK`, `TIMEOUT`, `ERROR`. Nie należy reprezentować błędu detektora jako wyniku `score=0`, bo to myli „brak ryzyka” z „brakiem oceny”.

### 4.5 Przykładowa kaskada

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

Konfiguracja może zmienić kolejność lub wyłączyć `llm_judge` dla środowisk, które nie mogą przesyłać treści do zewnętrznego dostawcy.

## 5. Strategy — wymienne detektory i agregacja

### 5.1 Idea

Strategy wydziela algorytm za interfejsem. `DetectorCascade` nie musi wiedzieć, czy wynik pochodzi z wyrażeń heurystycznych, lokalnego modelu czy zewnętrznego LLM. Podobnie agregator może być wymieniony z `max` na średnią ważoną bez modyfikowania detektorów.

### 5.2 Diagram klas

```mermaid
classDiagram
  class Detector {
    <<interface>>
    +detect(ctx) DetectorResult
  }
  class HeuristicDetector {
    +detect(ctx) DetectorResult
  }
  class ClassifierDetector {
    +detect(ctx) DetectorResult
  }
  class LlmJudgeDetector {
    +detect(ctx) DetectorResult
  }
  class AggregationStrategy {
    <<interface>>
    +combine(findings) float
  }
  class MaxAggregation {
    +combine(findings) float
  }
  class WeightedAverageAggregation {
    +combine(findings) float
  }
  class DetectorCascade {
    -detectors
    -aggregation
    +run(ctx) DetectionResult
  }
  Detector <|.. HeuristicDetector
  Detector <|.. ClassifierDetector
  Detector <|.. LlmJudgeDetector
  AggregationStrategy <|.. MaxAggregation
  AggregationStrategy <|.. WeightedAverageAggregation
  DetectorCascade o--> Detector
  DetectorCascade --> AggregationStrategy
```

### 5.3 Przepływ wyboru strategii

```mermaid
flowchart TD
  CFG["firewall.yaml"] --> FACTORY["DetectorFactory"]
  FACTORY --> H["HeuristicDetector"]
  FACTORY --> C["ClassifierDetector"]
  FACTORY --> J["LlmJudgeDetector"]
  CFG --> AGG["AggregationFactory"]
  AGG --> MAX["MaxAggregation"]
  AGG --> AVG["WeightedAverageAggregation"]
  H --> CASCADE["DetectorCascade"]
  C --> CASCADE
  J --> CASCADE
  MAX --> CASCADE
  AVG --> CASCADE
```

### 5.4 Praktyczne zasady

- Detektor powinien być możliwie bezstanowy; konfiguracja i klient zewnętrzny są wstrzykiwane w konstruktorze.
- Wersja detektora (`heuristic@1.2.0`) trafia do `Finding`, aby wynik był audytowalny.
- Strategia agregacji musi być częścią `config_version`.
- Nie należy uruchamiać wszystkich detektorów zawsze równolegle — każdy element zapłaciłby koszt LLM-as-judge.
- `llm_judge` powinien mieć twardy timeout i limit długości, a jego odpowiedź musi przejść walidację schematu.

## 6. Specification — kompozycja warunków polityki

### 6.1 Idea

Polityka nie powinna zawierać jednego dużego `if/else`. Każdy warunek ma własną klasę, może być testowany niezależnie i może być składany w wyrażenie złożone. `Rule` łączy specyfikację z akcją.

### 6.2 Diagram klas

```mermaid
classDiagram
  class Specification {
    <<interface>>
    +isSatisfiedBy(ctx) bool
  }
  class RiskAbove {
    +threshold: float
    +isSatisfiedBy(ctx) bool
  }
  class HasFinding {
    +findingType: str
    +isSatisfiedBy(ctx) bool
  }
  class SourceTrust {
    +level: str
    +isSatisfiedBy(ctx) bool
  }
  class AclMismatch {
    +isSatisfiedBy(ctx) bool
  }
  class Degraded {
    +isSatisfiedBy(ctx) bool
  }
  class CompositeSpecification {
    <<abstract>>
    +children
  }
  class AndSpec {
    +isSatisfiedBy(ctx) bool
  }
  class OrSpec {
    +isSatisfiedBy(ctx) bool
  }
  class NotSpec {
    +isSatisfiedBy(ctx) bool
  }
  class Rule {
    +id: str
    +specification: Specification
    +action: Decision
  }
  class Policy {
    -rules: List~Rule~
    +decide(ctx) Decision
  }
  Specification <|.. RiskAbove
  Specification <|.. HasFinding
  Specification <|.. SourceTrust
  Specification <|.. AclMismatch
  Specification <|.. Degraded
  Specification <|.. CompositeSpecification
  CompositeSpecification <|-- AndSpec
  CompositeSpecification <|-- OrSpec
  CompositeSpecification <|-- NotSpec
  Rule --> Specification
  Policy o--> Rule
```

### 6.3 Przykład złożonej specyfikacji

Warunek „źródło zewnętrzne i ryzyko powyżej 0.4”:

```mermaid
flowchart TD
  ROOT["AndSpec"] --> TRUST["SourceTrust(external)"]
  ROOT --> RISK["RiskAbove(0.4)"]
  TRUST --> RESULT["true tylko, gdy oba warunki są spełnione"]
  RISK --> RESULT
```

### 6.4 Przepływ oceny polityki

```mermaid
sequenceDiagram
  participant PF as PolicyFilter
  participant P as Policy
  participant R1 as Rule: acl-deny
  participant R2 as Rule: high-risk
  participant R3 as Rule: external-risk
  PF->>P: decide(ctx)
  P->>R1: matches(ctx)?
  R1-->>P: false
  P->>R2: matches(ctx)?
  R2-->>P: false
  P->>R3: matches(ctx)?
  R3-->>P: true
  Note over P: pierwsza pasująca reguła wygrywa
  P-->>PF: DROP + rule_id
```

### 6.5 Proponowane interfejsy

```python
class Specification(Protocol):
    def is_satisfied_by(self, ctx: "ScanContext") -> bool: ...

@dataclass(frozen=True)
class Rule:
    id: str
    specification: Specification
    action: "Decision"
    severity: str

class Policy:
    def __init__(self, rules: list[Rule], on_no_match: "Decision") -> None:
        self.rules = rules
        self.on_no_match = on_no_match

    def decide(self, ctx: "ScanContext") -> "PolicyResult":
        for rule in self.rules:
            if rule.specification.is_satisfied_by(ctx):
                return PolicyResult(rule.action, rule.id, rule.severity)
        return PolicyResult(self.on_no_match, None, "info")
```

W implementacji trzeba obsłużyć `degraded` przed domyślnym `ALLOW` — przez regułę awaryjną w kolejności lub osobne `on_detector_error`. Nie wolno traktować błędu detektora jako braku znaleziska.

## 7. Observer + Transactional Outbox — zdarzenia bez utraty audytu

### 7.1 Idea

`EventPublisher` publikuje zdarzenie do subskrybentów w procesie. Firewall nie zna szczegółów audytu, metryk ani integracji webhook.

Sam Observer nie zapewnia trwałości. Dlatego subskrybenci odpowiedzialni za audyt/outbox muszą używać tej samej transakcji bazodanowej (wspólnego `UnitOfWork`). `AuditSubscriber` zapisuje audyt, a `OutboxSubscriber` zapisuje rekord do późniejszej wysyłki. Oba zapisy są zatwierdzane atomowo.

### 7.2 Diagram klas

```mermaid
classDiagram
  class EventPublisher {
    -subscribers: List~EventSubscriber~
    +subscribe(subscriber)
    +publish(event, unitOfWork)
  }
  class EventSubscriber {
    <<interface>>
    +on(event, unitOfWork)
  }
  class AuditSubscriber {
    +on(event, unitOfWork)
  }
  class OutboxSubscriber {
    +on(event, unitOfWork)
  }
  class MetricsSubscriber {
    +on(event, unitOfWork)
  }
  class LogSubscriber {
    +on(event, unitOfWork)
  }
  class UnitOfWork {
    +begin()
    +commit()
    +rollback()
    +auditRepository
    +outboxRepository
  }
  class AuditRepository {
    +append(event)
  }
  class OutboxRepository {
    +enqueue(event)
    +pending() List~OutboxMessage~
  }
  class Dispatcher {
    +dispatchPending()
  }
  class WebhookClient {
    +send(message, signature)
  }
  EventPublisher --> EventSubscriber
  EventSubscriber <|.. AuditSubscriber
  EventSubscriber <|.. OutboxSubscriber
  EventSubscriber <|.. MetricsSubscriber
  EventSubscriber <|.. LogSubscriber
  AuditSubscriber --> UnitOfWork
  OutboxSubscriber --> UnitOfWork
  UnitOfWork --> AuditRepository
  UnitOfWork --> OutboxRepository
  Dispatcher --> OutboxRepository
  Dispatcher --> WebhookClient
```

### 7.3 Przepływ zdarzenia

```mermaid
sequenceDiagram
  participant POL as Policy / Quarantine
  participant PUB as EventPublisher
  participant UOW as UnitOfWork
  participant AUD as AuditSubscriber
  participant OUT as OutboxSubscriber
  participant DB as firewall-db
  participant DSP as Dispatcher
  participant WH as Webhook receiver
  POL->>PUB: publish(SecurityEvent)
  PUB->>UOW: begin transaction
  PUB->>AUD: on(event, uow)
  AUD->>UOW: append audit record
  PUB->>OUT: on(event, uow)
  OUT->>UOW: enqueue outbox message
  UOW->>DB: COMMIT audit + outbox atomically
  DSP->>DB: read pending outbox
  DSP->>WH: POST webhook + HMAC headers
  WH-->>DSP: 2xx
  DSP->>DB: mark delivered
```

Jeśli webhook odbiorcy jest niedostępny, dispatcher nie blokuje skanowania. Wiadomość pozostaje w outboxie i zostanie wysłana ponownie według polityki retry.

### 7.4 Semantyka dostawy

- Dostawa jest **at-least-once**, nie exactly-once.
- Odbiorca musi być idempotentny i deduplikować po `event_id`.
- Podpis obejmuje ciało i timestamp; należy uwzględnić ochronę przed replay.
- W payloadzie nie umieszczamy pełnej treści dokumentu/chunku.
- Audyt ma politykę append-only; konto aplikacyjne nie ma `UPDATE` i `DELETE`.

## 8. Adapter — integracja z dostawcami i frameworkami

### 8.1 Adapter dostawcy LLM / klasyfikatora

Wewnętrzny interfejs firewalla nie powinien zależeć od konkretnego SDK dostawcy. Adapter tłumaczy wywołanie na format konkretnej usługi.

```mermaid
classDiagram
  class JudgePort {
    <<interface>>
    +evaluate(text, prompt) JudgeResult
  }
  class LlmJudgeDetector {
    -judge: JudgePort
    +detect(ctx) DetectorResult
  }
  class OpenAiJudgeAdapter {
    +evaluate(text, prompt) JudgeResult
  }
  class OtherProviderJudgeAdapter {
    +evaluate(text, prompt) JudgeResult
  }
  class ClassifierPort {
    <<interface>>
    +classify(text) ClassifierResult
  }
  class LocalClassifierHttpAdapter {
    +classify(text) ClassifierResult
  }
  JudgePort <|.. OpenAiJudgeAdapter
  JudgePort <|.. OtherProviderJudgeAdapter
  LlmJudgeDetector --> JudgePort
  ClassifierPort <|.. LocalClassifierHttpAdapter
  ClassifierDetector --> ClassifierPort
```

Zewnętrzny klient LLM musi spełniać wymagania hardeningu z `Architecture.md`: brak narzędzi, ustrukturyzowany wynik, timeout, limit długości i oznaczenie treści jako niezaufanych danych.

### 8.2 Adapter frameworka RAG

SDK ma pozostać cienką warstwą HTTP. Adapter frameworka, np. `FirewallNodePostprocessor` dla LlamaIndex, mapuje typ obiektu frameworka na model `ScanItem`, wywołuje SDK i filtruje elementy z `DROP`.

```mermaid
classDiagram
  class FrameworkPostprocessor {
    <<interface>>
    +postprocess_nodes(nodes, query) nodes
  }
  class FirewallNodePostprocessor {
    -client: FirewallClient
    +postprocess_nodes(nodes, query) nodes
  }
  class FirewallClient {
    +scan(items, profile, context) ScanResponse
  }
  class FrameworkNode
  FrameworkPostprocessor <|.. FirewallNodePostprocessor
  FirewallNodePostprocessor --> FirewallClient
  FirewallNodePostprocessor ..> FrameworkNode : maps to/from
```

### 8.3 Zasady adapterów

- Adapter mapuje typy i błędy, ale nie kopiuje logiki detekcji.
- Błąd API nie może być zamieniony na pusty wynik skanowania i traktowany jako `ALLOW`.
- Adapter frameworka powinien zachować ID elementu i metadane potrzebne do cytowań.
- Nowy framework nie wymaga zmiany serwisu firewalla ani OpenAPI.

## 9. Facade — SDK jako proste API klienta

### 9.1 Idea

SDK ukrywa szczegóły HTTP, retry, timeoutów, serializacji, podpisów i fail-closed. Klient powinien wykonać jedną operację `scan(...)` i otrzymać typowany wynik.

### 9.2 Diagram klas

```mermaid
classDiagram
  class FirewallClient {
    +scan(items, profile, context) ScanResponse
    +scan_document(file, metadata) DocumentScanResponse
    +get_document_status(id) DocumentStatus
    +verify_webhook(headers, body) bool
  }
  class HttpTransport {
    <<interface>>
    +post(path, payload) Response
    +get(path) Response
  }
  class RetryPolicy {
    +shouldRetry(error, attempt) bool
  }
  class SignatureVerifier {
    +verify(headers, body) bool
  }
  class ScanRequestBuilder {
    +build(items, profile, context) dict
  }
  class FirewallApi
  class FrameworkAdapter
  FirewallClient --> HttpTransport
  FirewallClient --> RetryPolicy
  FirewallClient --> SignatureVerifier
  FirewallClient --> ScanRequestBuilder
  HttpTransport --> FirewallApi
  FrameworkAdapter --> FirewallClient
```

### 9.3 Przepływ klienta

```mermaid
sequenceDiagram
  participant APP as Aplikacja klienta
  participant SDK as FirewallClient (Facade)
  participant HTTP as HttpTransport
  participant FW as firewall-api
  APP->>SDK: scan(items, "retrieval", context)
  SDK->>SDK: walidacja / budowa request
  SDK->>HTTP: POST /v1/scan
  HTTP->>FW: request + scan key
  FW-->>HTTP: ScanResponse
  HTTP-->>SDK: response
  SDK-->>APP: typowany ScanResponse
  Note over SDK,APP: Przy niedostępności firewalla SDK zgłasza błąd (fail-closed domyślnie)
```

### 9.4 Zakres SDK

SDK może zawierać:
- typowane modele `ScanRequest`, `ScanResponse`, `Finding`, `SecurityEvent`;
- klienta HTTP i konfigurowalne timeouty;
- retry dla bezpiecznych do ponowienia operacji;
- domyślną obsługę fail-closed;
- weryfikację webhook HMAC i ochronę replay;
- helper do spotlightingu tekstu jako niezaufanych danych;
- adaptery frameworków jako moduły opcjonalne.

SDK nie może zawierać:
- detektorów;
- polityk i progów ryzyka;
- własnej alternatywnej implementacji normalizatora;
- lokalnej kopii reguł decyzyjnych różniącej się od serwisu.

## 10. Kwarantanna — cykl życia dokumentu

Kwarantanna jest komponentem firewalla, a nie wzorcem samym w sobie. Jej stan można zaimplementować jako jawny model przejść stanów, aby uniemożliwić nielegalne przejścia.

### 10.1 Diagram stanów

```mermaid
stateDiagram-v2
  [*] --> PENDING: policy QUARANTINE
  PENDING --> RELEASED: reviewer approves
  PENDING --> REJECTED: reviewer rejects
  RELEASED --> EXPIRED: retention elapsed
  REJECTED --> EXPIRED: retention elapsed
  EXPIRED --> [*]
```

### 10.2 Diagram klas

```mermaid
classDiagram
  class QuarantineService {
    +hold(document, findings) QuarantineRecord
    +approve(id, reviewer) QuarantineRecord
    +reject(id, reviewer) QuarantineRecord
    +getStatus(id) QuarantineStatus
  }
  class QuarantineRecord {
    +id
    +documentHash
    +contentRef
    +status
    +createdAt
    +expiresAt
  }
  class QuarantineRepository {
    <<interface>>
    +save(record)
    +get(id) QuarantineRecord
  }
  class ReviewPolicy {
    +canApprove(reviewer, record) bool
  }
  class EventPublisher {
    +publish(event)
  }
  QuarantineService --> QuarantineRepository
  QuarantineService --> ReviewPolicy
  QuarantineService --> EventPublisher
  QuarantineRepository --> QuarantineRecord
```

### 10.3 Reguły implementacyjne

- Tylko `PENDING` może przejść do `RELEASED` albo `REJECTED`.
- Operacja approve/reject wymaga klucza `admin` i tożsamości recenzenta.
- Aktualizacja stanu, wpis audytowy i outbox webhooka są zatwierdzane w jednej transakcji.
- Indeksacja po `document.released` musi być idempotentna.
- Po retencji usuwana jest treść, ale pozostają hash, decyzje, znaleziska i historia zdarzeń zgodnie z polityką retencji.

## 11. Współpraca wzorców — pełny przebieg skanu

Poniższy diagram pokazuje, jak wzorce współdziałają w pojedynczym żądaniu retrievalu.

```mermaid
sequenceDiagram
  participant SDK as SDK Facade
  participant API as Firewall API
  participant CACHE as ScanCache
  participant PIPE as Pipes & Filters
  participant CAS as DetectorCascade
  participant DET as Detector Strategies
  participant POL as Specification Policy
  participant PUB as Observer Publisher
  participant DB as Transactional Outbox / Audit
  SDK->>API: POST /v1/scan (N items)
  API->>CACHE: get(hash + profile + config_version)
  alt cache hit
    CACHE-->>API: cached ScanResult
  else cache miss
    API->>PIPE: run(ScanContext)
    PIPE->>CAS: apply(ctx)
    CAS->>DET: heuristic → classifier → judge if needed
    DET-->>CAS: findings + detector status
    CAS-->>PIPE: findings
    PIPE->>POL: evaluate ordered Rules / Specifications
    POL-->>PIPE: Decision + rule_id
    PIPE-->>API: ScanResult
    API->>CACHE: put(result)
  end
  opt decision != ALLOW or degraded
    API->>PUB: publish(SecurityEvent)
    PUB->>DB: append audit + enqueue outbox atomically
  end
  API-->>SDK: ScanResponse
```

## 12. Odrzucone alternatywy i antywzorce

| Alternatywa / antywzorzec | Dlaczego odrzucamy |
|---|---|
| Jeden duży `if/else` wewnątrz detektora | Trudno rozszerzać, testować i porównywać strategie |
| Dziedziczenie klas dla każdej kombinacji detektora i profilu | Kombinatoryczna eksplozja klas; konfiguracja strategii jest prostsza |
| Wszystkie detektory zawsze uruchamiane równolegle | Każdy element ponosi koszt LLM-as-judge; trudniej kontrolować limit kosztów |
| Bezpośrednie wywołania Slack/e-mail z firewalla | Silne sprzężenie; wolny odbiorca blokuje ścieżkę skanowania |
| Redis pub/sub jako jedyne źródło zdarzeń | Brak trwałej gwarancji dostarczenia i słabsza spójność z audytem |
| Logika detekcji w SDK | Powstają dwie implementacje i różne zachowanie klientów w różnych językach |
| ACL dopiero po wyszukaniu wektorów | Niepotrzebne ujawnienie wyników i ryzyko przekazania niedozwolonych danych do kolejnych komponentów |
| Regex jako jedyny parser Markdown | Łatwe obejście przez linki referencyjne, HTML i różne reprezentacje URL |
| Błąd detektora traktowany jak `score=0` | Niebezpieczne pomylenie „nie wykryto” z „nie oceniono” |
| Automatyczne indeksowanie dokumentu w stanie `PENDING` | Treść kwarantannowana mogłaby trafić do kontekstu przed decyzją recenzenta |

## 13. Proponowany podział modułów

```text
firewall/src/firewall/
  api/
    routes.py
    auth.py
    schemas.py
  pipeline/
    context.py
    pipeline.py
    profile_registry.py
    filters.py
  normalize/
    normalizer.py
    html_parser.py
    markdown_parser.py
    unicode_normalizer.py
  detectors/
    base.py
    cascade.py
    heuristic.py
    classifier.py
    llm_judge.py
    aggregation.py
  policy/
    rule.py
    policy.py
    specification.py
    builtins.py
    config_loader.py
  sanitize/
    markdown_ast.py
    url_policy.py
    sanitizer.py
  events/
    publisher.py
    subscribers.py
    outbox.py
    dispatcher.py
    webhook_signing.py
  quarantine/
    service.py
    models.py
    repository.py
  storage/
    cache.py
    unit_of_work.py
    repositories.py
```

`Patterns.md` powinien być używany jako punkt odniesienia podczas dodawania klas. W pierwszej kolejności implementujemy interfejsy i kontrakty testowe, a dopiero potem konkretne strategie.

## 14. Testy architektury i kryteria akceptacji

- Test kontraktowy: każdy filtr spełnia `apply(ctx) -> ctx` i nie usuwa `original_text`.
- Test kaskady: brak trafienia heurystyki uruchamia kolejny detektor; pewne trafienie zatrzymuje kaskadę zgodnie z `stop_if`.
- Test awarii: timeout detektora ustawia `degraded`, nie `score=0` i uruchamia `on_detector_error` profilu.
- Test Strategy: zmiana wpisu w YAML zmienia implementację detektora/agregatora bez zmiany kodu `Pipeline`.
- Test Specification: `And`, `Or`, `Not` mają niezależne testy wartości brzegowych.
- Test kolejności reguł: pierwsza pasująca reguła decyduje; reguły zasłonięte przez wcześniejsze muszą być wykrywane przy walidacji konfiguracji.
- Test Outbox: audyt i outbox są zapisywane atomowo; rollback nie pozostawia jednego bez drugiego.
- Test dostawy: ponowienie webhooka nie powoduje podwójnej operacji w kliencie (deduplikacja `event_id`).
- Test Adaptera: zamiana dostawcy LLM/classifiera nie zmienia kontraktu `Detector`.
- Test Facade: błąd firewalla jest widoczny jako błąd SDK i domyślnie nie przepuszcza treści.
- Test kwarantanny: `PENDING` nie może być indeksowany; tylko `RELEASED` może uruchomić indeksację.

## 15. Powiązane dokumenty

- [`Architecture.md`](Architecture.md) — docelowa architektura logiczna/fizyczna i kontrakt API.
- [`Rules.md`](Rules.md) — profile, warunki, przykłady reguł, standardowe przypadki ataków i testy polityk.
