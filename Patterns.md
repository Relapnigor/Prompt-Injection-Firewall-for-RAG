# RAG Firewall — wzorce projektowe i propozycje implementacji

> Dokument rozwija wzorce wskazane w architekturze V2. Diagramy przedstawiają proponowany podział klas i przepływy współpracy — są szkicem implementacyjnym, a nie deklaracją, że klasy już istnieją w kodzie.

## 1. Przegląd wzorców

| Wzorzec | Miejsce | Dlaczego go używamy |
|---|---|---|
| Pipes & Filters / Chain of Responsibility | Łańcuch filtrów profilu (normalizer → detektory → analyzer → polityka → sanitizer) | Jednokierunkowa lista ogniw o wspólnym kontrakcie `apply(ctx)`; każde ogniwo samo wywołuje `next.apply(ctx)`, może pominąć swoją pracę albo zakończyć łańcuch |
| Strategy | Algorytmy detekcji i agregacji ryzyka | Ogniwo łańcucha deleguje do wymiennej strategii: heurystyka, lokalny classifier, LLM judge, `max` / średnia ważona |
| Specification | Reguły polityki | Warunki są obiektami, które można testować i łączyć przez `And`, `Or`, `Not` |
| Simple Factory z rejestrem + Builder (wzorce pomocnicze) | Między YAML a obiektami `Specification` / ogniwami łańcucha | YAML → drzewo obiektów przez fabrykę parametryzowaną; w kodzie i testach — fluent builder inspirowany query builderem |
| Observer | Zdarzenia bezpieczeństwa | Firewall publikuje zdarzenie, nie znając odbiorców audytu, outboxu, metryk i logów |
| Unit of Work | Granica transakcji dla zdarzeń, audytu, outboxu i kwarantanny | Wszystkie skutki jednej operacji biznesowej są zatwierdzane albo cofane razem; UoW zarządza też cyklem życia zdarzeń |
| Transactional Outbox | Trwała dostawa zdarzeń poza proces | Zlecenie webhooka zapisywane w tej samej transakcji co audyt; dispatcher wysyła je poza ścieżką skanowania |
| Adapter | Dostawcy LLM/classifiera, baza danych (repozytoria, UoW), kanały dostawy, frameworki RAG | Domena firewalla zależy od własnych portów; zmiana dostawcy, bazy czy kanału nie zmienia logiki |
| Facade | SDK klienta | Użytkownik SDK dostaje proste API bez szczegółów HTTP, retry, podpisów i obsługi błędów |

### 1.1 Który wzorzec robi co?

- **Pipes & Filters / Chain of Responsibility** traktujemy jako **jeden wzorzec**: pipeline profilu jest jednokierunkową listą ogniw. Z Pipes & Filters bierzemy jednolity kontrakt i wspólny `ScanContext`, z Chain of Responsibility — to, że **kolejność wynika z samych powiązań `next`**, a każde ogniwo decyduje, czy przekazać kontekst dalej. Nie ma centralnego orkiestratora, który iteruje po liście.
- **Strategy** dostarcza wymienne algorytmy, do których delegują ogniwa łańcucha (`DetectorFilter` → `Detector`, `RiskAnalyzer` → `AggregationStrategy`).
- **Specification** odpowiada na pytanie „czy warunek jest spełniony?”, nie wykonuje akcji i nie zna transportu. **Fabryka** zamienia YAML w drzewo specyfikacji, **builder** pozwala zbudować to samo drzewo w kodzie.
- **Observer** dystrybuuje zdarzenie wewnątrz procesu; **Unit of Work** wyznacza transakcję, w której subskrybenci zapisują skutki; **Transactional Outbox** utrwala informację, że zdarzenie trzeba dostarczyć poza proces.
- **Adapter** dopasowuje zewnętrzny interfejs (SDK dostawcy, sterownik bazy, API Slacka, typ węzła frameworka) do portu oczekiwanego przez firewall/klienta; **Facade** upraszcza publiczne API dla integratora.

## 2. Architektura klas — widok zbiorczy

Poniższy diagram pokazuje relacje między głównymi obszarami. Szczegółowe diagramy każdego wzorca znajdują się dalej.

```mermaid
classDiagram
  class Firewall {
    +scan(request) ScanResult
    +scan_document(request) DocumentScanResult
  }
  class ProfileRegistry {
    +head(profile_name) Filter
  }
  class ChainBuilder {
    +build(profile) Filter
  }
  class ScanContext {
    +original_text
    +normalized_text
    +hidden_segments
    +findings
    +detection_settled
    +risk
    +decision
    +sanitized_text
    +degraded
  }
  class Filter {
    <<interface>>
    +apply(ctx) ScanContext
  }
  class ChainedFilter {
    <<abstract>>
    #next: Filter
  }
  class Normalizer
  class MarkdownFilter
  class DetectorFilter
  class RiskAnalyzer
  class PolicyFilter
  class Sanitizer
  class EndOfChain
  class Detector {
    <<interface>>
    +detect(ctx) DetectorResult
  }
  class AggregationStrategy {
    <<interface>>
    +combine(findings) float
  }
  class Policy {
    +decide(ctx) PolicyResult
  }
  class Rule {
    +id
    +specification
    +action
  }
  class Specification {
    <<interface>>
    +is_satisfied_by(ctx) bool
  }
  class SpecificationFactory {
    +create(node) Specification
  }
  class UnitOfWork {
    <<interface>>
    +collect(event)
    +commit()
    +rollback()
  }
  class EventPublisher {
    +publish_in_transaction(events, uow)
    +publish_after_commit(events)
  }
  class QuarantineService {
    +hold(document)
    +approve(id)
    +reject(id)
  }
  Firewall --> ProfileRegistry
  ProfileRegistry --> ChainBuilder
  Firewall --> Filter : head.apply(ctx)
  Filter <|.. ChainedFilter
  Filter <|.. EndOfChain
  ChainedFilter --> Filter : next
  ChainedFilter <|-- Normalizer
  ChainedFilter <|-- MarkdownFilter
  ChainedFilter <|-- DetectorFilter
  ChainedFilter <|-- RiskAnalyzer
  ChainedFilter <|-- PolicyFilter
  ChainedFilter <|-- Sanitizer
  DetectorFilter --> Detector
  RiskAnalyzer --> AggregationStrategy
  PolicyFilter --> Policy
  Policy --> Rule
  Rule --> Specification
  ChainBuilder ..> SpecificationFactory
  Firewall --> UnitOfWork
  UnitOfWork --> EventPublisher
  QuarantineService --> UnitOfWork
```

## 3. Pipes & Filters / Chain of Responsibility — łańcuch filtrów profilu

### 3.1 Idea

Pipeline profilu jest **jednokierunkową listą** ogniw. Każde ogniwo implementuje `apply(ctx) -> ctx` i zna wyłącznie swojego następnika (`self.next`). `Firewall` zna tylko głowę łańcucha i wywołuje `head.apply(ctx)` — dalej sterowanie przechodzi wyłącznie przez wywołania `self.next.apply(ctx)` wewnątrz ogniw. Nie istnieje obiekt, który „zarządza” kolejnością w pętli `for filter in filters`; kolejność jest zakodowana w powiązaniach listy, zbudowanej raz z konfiguracji profilu.

Każde ogniwo ma do wyboru dokładnie trzy zachowania:

| Zachowanie | Kod | Przykład |
|---|---|---|
| Przetwórz i przekaż dalej | `return self.next.apply(ctx.with_...(...))` | `Normalizer` dodaje tekst znormalizowany i znaleziska |
| Przekaż dalej bez pracy | `return self.next.apply(ctx)` | `DetectorFilter[llm_judge]`, gdy wcześniejszy detektor rozstrzygnął detekcję |
| Zakończ łańcuch | `return ctx` (bez `next`) | `PolicyFilter` przy decyzji `DROP` / `BLOCK` / `QUARANTINE` |

Ważna zasada: **zakończyć łańcuch może tylko ogniwo, które ustawiło `decision`**. Pewny wynik heurystyki kończy *detekcję*, a nie *przetwarzanie* — dlatego detektor ustawia `ctx.detection_settled = True` i nadal wywołuje `next.apply(ctx)`, żeby `RiskAnalyzer` i `PolicyFilter` mogły podjąć decyzję. Jeżeli łańcuch wróci do `Firewall` bez decyzji, jest to błąd konfiguracji i obowiązuje fail-closed profilu.

Ostatnim elementem listy jest `EndOfChain` (Null Object) — zwraca kontekst bez zmian, więc ogniwa nie muszą sprawdzać `if self.next is None`.

Łańcuch profilu `retrieval`:

```mermaid
flowchart LR
  REQ["ScanRequest"] --> N["Normalizer"]
  N -->|"next.apply(ctx)"| DH["DetectorFilter<br/>heuristic"]
  DH -->|"next.apply(ctx)"| DC["DetectorFilter<br/>classifier"]
  DC -->|"next.apply(ctx)"| DJ["DetectorFilter<br/>llm_judge"]
  DJ -->|"next.apply(ctx)"| RA["RiskAnalyzer"]
  RA -->|"next.apply(ctx)"| P["PolicyFilter"]
  P -->|"ALLOW: next.apply(ctx)"| END["EndOfChain"]
  P -.->|"DROP: return ctx"| STOP(["koniec łańcucha"])
```

Łańcuch profilu `output` dodaje parser Markdown i sanityzator:

```mermaid
flowchart LR
  REQ["Output item"] --> N["Normalizer"]
  N -->|"next.apply(ctx)"| MD["MarkdownFilter (AST)"]
  MD -->|"next.apply(ctx)"| DH["DetectorFilter<br/>heuristic"]
  DH -->|"next.apply(ctx)"| RA["RiskAnalyzer"]
  RA -->|"next.apply(ctx)"| P["PolicyFilter"]
  P -->|"ALLOW / SANITIZE: next.apply(ctx)"| S["Sanitizer"]
  S -->|"next.apply(ctx)"| END["EndOfChain"]
  P -.->|"BLOCK: return ctx"| STOP(["koniec łańcucha"])
```

### 3.2 Diagram klas

```mermaid
classDiagram
  class Filter {
    <<interface>>
    +apply(ctx) ScanContext
  }
  class ChainedFilter {
    <<abstract>>
    #next: Filter
    +apply(ctx) ScanContext
  }
  class EndOfChain {
    +apply(ctx) ScanContext
  }
  class Normalizer {
    +apply(ctx) ScanContext
  }
  class MarkdownFilter {
    +apply(ctx) ScanContext
  }
  class DetectorFilter {
    -detector: Detector
    -stopCondition: StopCondition
    -timeoutMs: int
    +apply(ctx) ScanContext
  }
  class RiskAnalyzer {
    -aggregation: AggregationStrategy
    +apply(ctx) ScanContext
  }
  class PolicyFilter {
    -policy: Policy
    +apply(ctx) ScanContext
  }
  class Sanitizer {
    +apply(ctx) ScanContext
  }
  class StopCondition {
    <<interface>>
    +should_stop(result) bool
  }
  class ChainBuilder {
    -filterFactory: FilterFactory
    +build(profile) Filter
  }
  class FilterFactory {
    -registry: dict
    +create(step, next) Filter
  }
  class ProfileRegistry {
    -heads: dict
    +head(profile) Filter
  }
  Filter <|.. ChainedFilter
  Filter <|.. EndOfChain
  ChainedFilter --> Filter : next (jednokierunkowo)
  ChainedFilter <|-- Normalizer
  ChainedFilter <|-- MarkdownFilter
  ChainedFilter <|-- DetectorFilter
  ChainedFilter <|-- RiskAnalyzer
  ChainedFilter <|-- PolicyFilter
  ChainedFilter <|-- Sanitizer
  DetectorFilter --> StopCondition
  ChainBuilder --> FilterFactory
  ProfileRegistry --> ChainBuilder
  ChainBuilder ..> Filter : buduje listę od końca
```

### 3.3 Przepływ wykonania — `retrieval`, classifier rozstrzyga, polityka `DROP`

Kolejność wywołań wynika z łańcucha: każde ogniwo wywołuje następne, a wynik wraca tą samą drogą (stos wywołań). Heurystyka jest niepewna, classifier rozstrzyga, więc LLM judge jest pomijany; polityka zwraca `DROP` i nie wywołuje `EndOfChain`.

```mermaid
sequenceDiagram
  participant F as Firewall
  participant N as Normalizer
  participant DH as DetectorFilter[heuristic]
  participant DC as DetectorFilter[classifier]
  participant DJ as DetectorFilter[llm_judge]
  participant RA as RiskAnalyzer
  participant PF as PolicyFilter
  participant E as EndOfChain
  F->>+N: head.apply(ctx)
  N->>N: NFKC, confusables, ukryte segmenty → findings
  N->>+DH: next.apply(ctx)
  DH->>DH: heuristic.detect → score 0.55 (stop_if niespełniony)
  DH->>+DC: next.apply(ctx)
  DC->>DC: classifier.detect → score 0.91, stop_if spełniony
  Note over DC: ctx.detection_settled = true
  DC->>+DJ: next.apply(ctx)
  Note over DJ: detekcja rozstrzygnięta → bez wywołania LLM
  DJ->>+RA: next.apply(ctx)
  RA->>RA: aggregation.combine → risk 0.91
  RA->>+PF: next.apply(ctx)
  PF->>PF: policy.decide → DROP (critical-injection)
  Note over PF,E: DROP jest decyzją końcową — EndOfChain nie jest wywoływany
  PF-->>-RA: ctx (DROP)
  RA-->>-DJ: ctx
  DJ-->>-DC: ctx
  DC-->>-DH: ctx
  DH-->>-N: ctx
  N-->>-F: ScanContext (DROP, rule_id)
```

### 3.4 Przepływ wykonania — `output`, sanityzacja i timeout detektora

Wariant z awarią: detektor przekracza timeout, ustawia `degraded` i **przekazuje dalej** — o skutkach awarii decyduje polityka (`on_detector_error`), nie detektor.

```mermaid
sequenceDiagram
  participant F as Firewall
  participant N as Normalizer
  participant MD as MarkdownFilter
  participant DH as DetectorFilter[heuristic]
  participant RA as RiskAnalyzer
  participant PF as PolicyFilter
  participant S as Sanitizer
  participant E as EndOfChain
  F->>+N: head.apply(ctx)
  N->>+MD: next.apply(ctx)
  MD->>MD: AST: link spoza allowlisty → finding disallowed_url
  MD->>+DH: next.apply(ctx)
  DH-xDH: heuristic.detect → TIMEOUT
  Note over DH: ctx.degraded = true, finding detector_error
  DH->>+RA: next.apply(ctx)
  RA->>+PF: next.apply(ctx)
  PF->>PF: policy.decide → SANITIZE (output-disallowed-url)
  PF->>+S: next.apply(ctx)
  S->>S: usuń link/obrazek, ustaw sanitized_text
  S->>+E: next.apply(ctx)
  E-->>-S: ctx
  S-->>-PF: ctx
  PF-->>-RA: ctx
  RA-->>-DH: ctx
  DH-->>-MD: ctx
  MD-->>-N: ctx
  N-->>-F: ScanContext (SANITIZE, degraded)
```

### 3.5 Proponowany kontrakt i implementacja ogniw

```python
from abc import ABC
from typing import Protocol

class Filter(Protocol):
    def apply(self, ctx: "ScanContext") -> "ScanContext": ...


class ChainedFilter(ABC):
    """Ogniwo jednokierunkowej listy. Zna tylko swojego następnika."""

    def __init__(self, next_filter: Filter) -> None:
        self.next = next_filter


class EndOfChain:
    """Null Object — koniec listy, brak sprawdzania `next is None`."""

    def apply(self, ctx: "ScanContext") -> "ScanContext":
        return ctx


class Normalizer(ChainedFilter):
    def apply(self, ctx):
        normalized, mapping, findings = self._normalize(ctx.original_text)
        ctx = ctx.with_normalized(normalized, mapping).add_findings(findings)
        return self.next.apply(ctx)                       # przetwórz i przekaż


class DetectorFilter(ChainedFilter):
    def __init__(self, next_filter, detector: "Detector",
                 stop_condition: "StopCondition", timeout_ms: int) -> None:
        super().__init__(next_filter)
        self.detector = detector                          # Strategy
        self.stop_condition = stop_condition
        self.timeout_ms = timeout_ms

    def apply(self, ctx):
        if ctx.detection_settled:
            return self.next.apply(ctx)                   # przekaż bez pracy
        result = run_with_timeout(self.detector.detect, ctx, self.timeout_ms)
        if result.status is not DetectorStatus.OK:        # TIMEOUT / ERROR
            return self.next.apply(ctx.mark_degraded(self.detector.name, result))
        ctx = ctx.add_detector_result(result)
        if self.stop_condition.should_stop(result):
            ctx = ctx.settle_detection(by=self.detector.name)
        return self.next.apply(ctx)


class RiskAnalyzer(ChainedFilter):
    def __init__(self, next_filter, aggregation: "AggregationStrategy") -> None:
        super().__init__(next_filter)
        self.aggregation = aggregation                    # Strategy

    def apply(self, ctx):
        return self.next.apply(ctx.with_risk(self.aggregation.combine(ctx.findings)))


class PolicyFilter(ChainedFilter):
    FINAL = {Decision.DROP, Decision.BLOCK, Decision.QUARANTINE}

    def __init__(self, next_filter, policy: "Policy") -> None:
        super().__init__(next_filter)
        self.policy = policy

    def apply(self, ctx):
        ctx = ctx.with_decision(self.policy.decide(ctx))
        if ctx.decision in self.FINAL:
            return ctx                                    # zakończ łańcuch
        return self.next.apply(ctx)


class Sanitizer(ChainedFilter):
    def apply(self, ctx):
        if ctx.decision is Decision.SANITIZE:
            ctx = ctx.with_sanitized(self._sanitize(ctx.markdown_ast))
        return self.next.apply(ctx)
```

`ScanContext` jest niemutowalny — metody `with_*`, `add_*`, `mark_*` zwracają nową instancję. Dzięki temu ogniwo nie może przypadkiem zmienić `original_text`, a łańcuch może być współdzielony przez równoległe żądania.

### 3.6 Budowa łańcucha z profilu

`ChainBuilder` buduje listę **od końca**: zaczyna od `EndOfChain` i dokleja kolejne ogniwa przed nim. Wpis `detector_cascade` z profilu jest rozwijany w kolejne `DetectorFilter` zgodnie z sekcją `detection.cascade`, a `risk_analyzer` dostaje strategię z `detection.aggregation`.

```python
class ChainBuilder:
    def __init__(self, filter_factory: "FilterFactory") -> None:
        self.filter_factory = filter_factory

    def build(self, profile: "ProfileConfig") -> Filter:
        head: Filter = EndOfChain()
        for step in reversed(self._expand(profile)):      # detector_cascade → N × DetectorFilter
            head = self.filter_factory.create(step, next_filter=head)
        return head
```

```yaml
profiles:
  retrieval:
    chain:
      - normalizer
      - detector_cascade        # rozwijane w DetectorFilter[heuristic] → [classifier] → [llm_judge]
      - risk_analyzer
      - policy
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

Łańcuch jest budowany raz dla `config_version` i przechowywany w `ProfileRegistry`. Zmiana konfiguracji buduje nową listę i atomowo podmienia głowę — żądania w trakcie kończą się na starej wersji.

Brak trafienia heurystyki **nie** jest dowodem bezpieczeństwa i nie ustawia `detection_settled`. Stop condition powinna rozstrzygać tylko pewne wyniki (wysoki score albo — dla classifiera — bardzo niski score).

### 3.7 Wymagania implementacyjne

- ogniwo wywołuje wyłącznie `self.next.apply(ctx)`; nie zna dalszych ogniw ani pozycji w liście;
- lista jest kierunkowa i acykliczna — budowana raz przez `ChainBuilder`, bez `set_next` w runtime;
- zakończyć łańcuch (`return ctx` bez `next`) może tylko ogniwo ustawiające decyzję;
- ogniwa są bezstanowe; cały stan żądania jest w `ScanContext`;
- ogniwo nie zapisuje samodzielnie zdarzeń, nie otwiera transakcji i nie wykonuje zapytań do bazy klienta (zdarzenia powstają po powrocie łańcucha — sekcja 6);
- ogniwo nie modyfikuje `original_text`; nowa reprezentacja tekstu zachowuje mapowanie zakresów do oryginału;
- błąd detektora jest zamieniany na `degraded` i przekazywany dalej; nieoczekiwany wyjątek innego ogniwa propaguje w górę stosu do `Firewall`, który stosuje fail-closed profilu;
- konfiguracja profilu jest walidowana przed zbudowaniem łańcucha (np. `sanitizer` wymaga wcześniejszego `markdown_filter`, `policy` musi wystąpić dokładnie raz).

## 4. Strategy — wymienne detektory i agregacja

### 4.1 Idea

Strategy wydziela algorytm za interfejsem. Ogniwo `DetectorFilter` odpowiada za mechanikę łańcucha (timeout, `stop_if`, `settled`, `degraded`), a sam algorytm detekcji jest strategią `Detector` — nie wie, czy wynik pochodzi z wyrażeń heurystycznych, lokalnego modelu czy zewnętrznego LLM. Podobnie `RiskAnalyzer` deleguje do `AggregationStrategy`, którą można zmienić z `max` na średnią ważoną bez modyfikowania detektorów.

### 4.2 Diagram klas

```mermaid
classDiagram
  class Detector {
    <<interface>>
    +name
    +detect(ctx) DetectorResult
  }
  class DetectorResult {
    +findings
    +score
    +confidence
    +status
  }
  class HeuristicDetector {
    +detect(ctx) DetectorResult
  }
  class ClassifierDetector {
    -classifier: ClassifierPort
    +detect(ctx) DetectorResult
  }
  class LlmJudgeDetector {
    -judge: JudgePort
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
  class DetectorFilter {
    -detector: Detector
  }
  class RiskAnalyzer {
    -aggregation: AggregationStrategy
  }
  Detector <|.. HeuristicDetector
  Detector <|.. ClassifierDetector
  Detector <|.. LlmJudgeDetector
  Detector ..> DetectorResult
  AggregationStrategy <|.. MaxAggregation
  AggregationStrategy <|.. WeightedAverageAggregation
  DetectorFilter --> Detector
  RiskAnalyzer --> AggregationStrategy
```

### 4.3 Wybór strategii z konfiguracji

```mermaid
flowchart TD
  CFG["firewall.yaml"] --> FF["FilterFactory"]
  FF --> DF["DetectorFactory"]
  DF --> H["HeuristicDetector"]
  DF --> C["ClassifierDetector"]
  DF --> J["LlmJudgeDetector"]
  FF --> AF["AggregationFactory"]
  AF --> MAX["MaxAggregation"]
  AF --> AVG["WeightedAverageAggregation"]
  H --> DFH["DetectorFilter[heuristic]"]
  C --> DFC["DetectorFilter[classifier]"]
  J --> DFJ["DetectorFilter[llm_judge]"]
  MAX --> RA["RiskAnalyzer"]
  AVG --> RA
```

`DetectorFactory` i `AggregationFactory` działają tak samo jak fabryka specyfikacji (sekcja 5.3): rejestr `nazwa → kreator`.

### 4.4 Proponowany kontrakt

```python
class Detector(Protocol):
    name: str
    def detect(self, ctx: "ScanContext") -> "DetectorResult":
        """Return findings, score, confidence and execution status."""
```

Wynik rozróżnia co najmniej statusy `OK`, `TIMEOUT`, `ERROR`. Nie należy reprezentować błędu detektora jako wyniku `score=0`, bo to myli „brak ryzyka” z „brakiem oceny”.

### 4.5 Praktyczne zasady

- Detektor jest bezstanowy; konfiguracja i klient zewnętrzny (port, sekcja 7) są wstrzykiwane w konstruktorze.
- Wersja detektora (`heuristic@1.2.0`) trafia do `Finding`, aby wynik był audytowalny.
- Strategia agregacji jest częścią `config_version`.
- Nie uruchamiamy wszystkich detektorów zawsze równolegle — każdy element zapłaciłby koszt LLM-as-judge.
- `llm_judge` ma twardy timeout i limit długości, a jego odpowiedź musi przejść walidację schematu.

## 5. Specification — kompozycja warunków polityki

### 5.1 Idea

Polityka nie zawiera jednego dużego `if/else`. Każdy warunek ma własną klasę, jest testowany niezależnie i może być składany w wyrażenie złożone (`And`, `Or`, `Not` — Composite). `Rule` łączy specyfikację z akcją, a `Policy` sprawdza reguły w kolejności — pierwsza pasująca wygrywa.

To samo drzewo specyfikacji może powstać na dwa sposoby:
- z **YAML** — konfiguracja administratora instancji, przez fabrykę (5.3);
- z **kodu** — reguły bazowe, testy, pluginy, przez fluent builder inspirowany query builderem (5.6).

### 5.2 Diagram klas

```mermaid
classDiagram
  class Specification {
    <<interface>>
    +is_satisfied_by(ctx) bool
    +explain(ctx) Trace
    +to_config() dict
  }
  class SpecOps {
    <<mixin>>
    +__and__(other) AndSpec
    +__or__(other) OrSpec
    +__invert__() NotSpec
  }
  class RiskAbove {
    +threshold: float
  }
  class HasAnyFinding {
    +types: frozenset
  }
  class SourceTrust {
    +level: str
  }
  class AclMismatch
  class Degraded
  class AndSpec {
    +children: tuple
  }
  class OrSpec {
    +children: tuple
  }
  class NotSpec {
    +child: Specification
  }
  class SpecificationFactory {
    -registry: dict
    +register(key) decorator
    +create(node, path) Specification
    +freeze()
  }
  class RuleFactory {
    +create(node) Rule
  }
  class RuleBuilder {
    +when(spec) RuleBuilder
    +and_where(spec) RuleBuilder
    +or_where(spec) RuleBuilder
    +then(decision) RuleBuilder
    +build() Rule
  }
  class Rule {
    +id: str
    +specification: Specification
    +action: Decision
    +severity: str
  }
  class Policy {
    -rules: List~Rule~
    +decide(ctx) PolicyResult
  }
  Specification <|.. RiskAbove
  Specification <|.. HasAnyFinding
  Specification <|.. SourceTrust
  Specification <|.. AclMismatch
  Specification <|.. Degraded
  Specification <|.. AndSpec
  Specification <|.. OrSpec
  Specification <|.. NotSpec
  SpecOps <|-- RiskAbove
  SpecOps <|-- AndSpec
  AndSpec o--> Specification
  OrSpec o--> Specification
  NotSpec --> Specification
  RuleFactory --> SpecificationFactory
  RuleFactory ..> Rule : tworzy z YAML
  RuleBuilder ..> Rule : tworzy w kodzie
  Rule --> Specification
  Policy o--> Rule
```

### 5.3 Co jest pomiędzy YAML a obiektami? — fabryka parametryzowana z rejestrem

Między tekstem YAML a drzewem `Specification` stoi łańcuch: **loader → walidator schematu → `RuleFactory` → `SpecificationFactory` → walidator polityki**.

`SpecificationFactory` to **Simple Factory (fabryka parametryzowana) oparta na rejestrze**: klucz warunku z YAML (`risk_above`, `and`, `source_trust`…) wybiera klasę z rejestru, a klasa dostarcza **statyczną metodę wytwórczą** `from_config(params, factory, path)`, która waliduje parametry i tworzy instancję. Dla `and` / `or` / `not` metoda `from_config` wywołuje rekurencyjnie `factory.create(...)` dla dzieci — tak powstaje drzewo Composite.

Dlaczego nie inne fabryki:

| Wariant | Dlaczego nie |
|---|---|
| **Abstract Factory** | Służy do tworzenia *rodzin* powiązanych produktów (np. komplet widgetów dla Windows/macOS) z wymiennymi implementacjami fabryki. Mamy jeden rodzaj produktu (`Specification`) i jedną fabrykę — nie ma rodzin do podmiany. |
| **Factory Method (GoF)** | Wymaga hierarchii klas twórców nadpisujących metodę wytwórczą. Rozszerzenie przez dziedziczenie fabryki byłoby nadmiarowe — nowy warunek dodajemy rejestracją, nie nową podklasą fabryki. |
| **`if key == ...` w jednej funkcji** | Każdy nowy warunek wymaga edycji fabryki (łamie Open/Closed) i utrudnia pluginy. |

Ta sama technika (rejestr `nazwa → kreator`) jest użyta w `FilterFactory`, `DetectorFactory`, `AggregationFactory` i dla `stop_if` (`StopConditionFactory`).

```mermaid
sequenceDiagram
  participant CL as ConfigLoader
  participant SV as SchemaValidator
  participant RF as RuleFactory
  participant SF as SpecificationFactory
  participant ANDS as AndSpec.from_config
  participant PV as PolicyValidator
  participant PR as ProfileRegistry
  CL->>CL: yaml.safe_load(firewall.yaml)
  CL->>SV: validate(raw)
  SV-->>CL: OK (znane pola, typy, zakresy 0..1)
  CL->>RF: create(rule: untrusted-source)
  RF->>SF: create({and: [...]}, path="untrusted-source.when")
  SF->>SF: registry["and"] → AndSpec
  SF->>ANDS: from_config([...], factory, path)
  ANDS->>SF: create({source_trust: external}, path[0])
  SF-->>ANDS: SourceTrust("external")
  ANDS->>SF: create({risk_above: 0.4}, path[1])
  SF-->>ANDS: RiskAbove(0.4)
  ANDS-->>SF: AndSpec(SourceTrust, RiskAbove)
  SF-->>RF: Specification
  RF-->>CL: Rule(id, spec, DROP, severity)
  CL->>PV: validate(policy)
  PV-->>CL: brak reguł nieosiągalnych, reguły bazowe obecne
  CL->>PR: activate(policy, config_version)
```

```python
class ConfigError(ValueError): ...

class SpecificationFactory:
    def __init__(self) -> None:
        self._registry: dict[str, type] = {}
        self._frozen = False

    def register(self, key: str):
        def decorator(cls):
            if self._frozen:
                raise RuntimeError("rejestr zamknięty po starcie aplikacji")
            if key in self._registry:
                raise ValueError(f"warunek '{key}' jest już zarejestrowany")
            self._registry[key] = cls
            cls.config_key = key
            return cls
        return decorator

    def freeze(self) -> None:
        self._frozen = True

    def create(self, node: Mapping[str, Any], path: str = "when") -> Specification:
        if not isinstance(node, Mapping) or len(node) != 1:
            raise ConfigError(f"{path}: warunek musi mieć dokładnie jeden klucz")
        (key, params), = node.items()
        cls = self._registry.get(key)
        if cls is None:
            raise ConfigError(f"{path}: nieznany warunek '{key}'")
        return cls.from_config(params, factory=self, path=f"{path}.{key}")


specs = SpecificationFactory()


@specs.register("risk_above")
@dataclass(frozen=True)
class RiskAbove(SpecOps):
    threshold: float

    @classmethod
    def from_config(cls, params, factory, path):
        return cls(threshold=require_probability(params, path))

    def is_satisfied_by(self, ctx) -> bool:
        return ctx.risk > self.threshold


@specs.register("and")
@dataclass(frozen=True)
class AndSpec(SpecOps):
    children: tuple[Specification, ...]

    @classmethod
    def from_config(cls, params, factory, path):
        require_non_empty_list(params, path)
        return cls.of(*(factory.create(p, f"{path}[{i}]") for i, p in enumerate(params)))

    @classmethod
    def of(cls, *specs):                       # spłaszcza And(And(a, b), c) → And(a, b, c)
        flat = tuple(c for s in specs for c in (s.children if isinstance(s, AndSpec) else (s,)))
        return flat[0] if len(flat) == 1 else cls(flat)

    def is_satisfied_by(self, ctx) -> bool:
        return all(c.is_satisfied_by(ctx) for c in self.children)
```

### 5.4 Przykładowe warunki

Pełny katalog warunków jest w `Rules.md` (sekcja 2.2). Najważniejsze klasy:

| Klucz YAML | Klasa | Parametry | `is_satisfied_by(ctx)` |
|---|---|---|---|
| `risk_above` | `RiskAbove` | `0.7` | `ctx.risk > 0.7` |
| `risk_below` | `RiskBelow` | `0.1` | `ctx.risk < 0.1` |
| `has_finding` | `HasFinding` | `hidden_text` | znalezisko danego typu występuje |
| `has_any_finding` | `HasAnyFinding` | `[instruction_override, role_spoofing]` | część wspólna typów niepusta |
| `has_hidden_segment` | `HasHiddenSegment` | `true` | normalizator wydobył segment ukryty |
| `has_disallowed_url` | `HasDisallowedUrl` | `true` | `MarkdownFilter` znalazł URL spoza allowlisty |
| `source_trust` | `SourceTrust` | `external` | `ctx.source.trust == "external"` |
| `acl_mismatch` | `AclMismatch` | `true` | ACL elementu nie dopuszcza `ctx.user` |
| `degraded` | `Degraded` | `true` | wymagany detektor nie odpowiedział |
| `item_kind` | `ItemKind` | `CHUNK` | element należy do wskazanego punktu kontrolnego |
| `and` / `or` / `not` | `AndSpec` / `OrSpec` / `NotSpec` | lista / lista / jeden warunek | kompozycja |

### 5.5 Jak dodać własny warunek (programista)

Nowy warunek nie wymaga zmian w `Policy`, `RuleFactory` ani łańcuchu filtrów:

1. **Klasa** implementująca `is_satisfied_by(ctx)` — czysta funkcja nad `ScanContext`, bez I/O, bez wywołań sieciowych, deterministyczna.
2. **`from_config`** — walidacja parametrów z czytelnym błędem wskazującym ścieżkę w YAML (`retrieval.policy[3].when.and[1].finding_count_at_least`).
3. **Fragment JSON Schema** parametrów, używany przez `SchemaValidator` do walidacji przed aktywacją.
4. **Rejestracja** `@specs.register("klucz")` w `policy/builtins.py` albo w pakiecie plugina zarejestrowanym przez entry point `rag_firewall.specifications`. Rejestr jest zamykany (`freeze()`) po starcie — warunków nie można dodać przez API ani przez YAML.
5. **`to_config()` i `explain(ctx)`** — serializacja z powrotem do YAML i ślad oceny do audytu.
6. **Testy** wartości brzegowych + test równoważności YAML ↔ builder + wpis w katalogu warunków w `Rules.md`. Wersja pakietu z warunkami wchodzi do `config_version`.

Przykład — „co najmniej N znalezisk danego typu” (np. wiele ukrytych segmentów w jednym dokumencie):

```python
@specs.register("finding_count_at_least")
@dataclass(frozen=True)
class FindingCountAtLeast(SpecOps):
    finding_type: str
    count: int

    SCHEMA = {"type": "object", "required": ["type", "count"],
              "properties": {"type": {"enum": FINDING_TYPES},
                             "count": {"type": "integer", "minimum": 1}},
              "additionalProperties": False}

    @classmethod
    def from_config(cls, params, factory, path):
        validate_schema(params, cls.SCHEMA, path)
        return cls(finding_type=params["type"], count=params["count"])

    def is_satisfied_by(self, ctx) -> bool:
        return sum(1 for f in ctx.findings if f.type == self.finding_type) >= self.count

    def to_config(self) -> dict:
        return {self.config_key: {"type": self.finding_type, "count": self.count}}
```

```yaml
- id: many-hidden-segments
  when:
    and:
      - { finding_count_at_least: { type: hidden_text, count: 3 } }
      - { source_trust: external }
  then: QUARANTINE
```

Inne przykłady warunków, które łatwo dodać tą drogą: `detector_score_above: { detector: classifier, threshold: 0.6 }` (wynik konkretnego detektora, a nie zagregowany), `metadata_equals: { key: source.department, value: hr }` (tylko dla kluczy z jawnej allowlisty metadanych — warunek nie może czytać dowolnych atrybutów kontekstu), `text_longer_than: 20000`.

Czego nie robimy: `eval`, wyrażeń w stylu `when: "ctx.risk > 0.4"`, dynamicznego importu klasy po nazwie z YAML ani dostępu do dowolnego pola przez refleksję — konfiguracja nie może stać się kanałem wykonania kodu.

### 5.6 Builder inspirowany query builderem

Query buildery (SQLAlchemy, Knex, Laravel Eloquent) pozwalają składać warunek `WHERE` fluentnym API i operatorami zamiast sklejać stringi SQL. Stosujemy to samo podejście: **pola** (`risk`, `source`, `finding`, `acl`, `detectors`) zwracają specyfikacje po użyciu operatorów porównania, a `&`, `|`, `~` składają je w `AndSpec`, `OrSpec`, `NotSpec`. `RuleBuilder` dodaje fluentne `when / and_where / or_where / then`.

```python
from firewall.policy.dsl import rule, risk, source, finding, acl, detectors
from firewall.policy import Decision

baseline = [
    rule("acl-deny")
        .when(acl.mismatch())
        .then(Decision.DROP).severity("high")
        .build(),

    rule("untrusted-source")
        .when(source.trust == "external")
        .and_where(risk > 0.4)
        .then(Decision.DROP).severity("medium")
        .build(),

    rule("hidden-injection")
        .when(finding.has("hidden_text") & finding.has_any("instruction_override", "role_spoofing"))
        .or_where(finding.count("hidden_text") >= 3)
        .then(Decision.QUARANTINE)
        .build(),

    rule("degraded")
        .when(detectors.degraded())
        .and_where(~source.trust.in_("internal", "partner"))
        .then(Decision.DROP)
        .build(),
]
```

Semantyka jak w query builderach: `and_where` dokleja warunek do bieżącej grupy, a `or_where` otwiera nową grupę — `when(a).and_where(b).or_where(c)` oznacza `(a AND b) OR c`. Złożone wyrażenia wewnątrz jednej grupy zapisuje się operatorami `&`, `|`, `~`.

```python
class SpecOps:
    def __and__(self, other): return AndSpec.of(self, other)
    def __or__(self, other):  return OrSpec.of(self, other)
    def __invert__(self):     return NotSpec(self)


class RiskField:
    def __gt__(self, threshold: float) -> Specification: return RiskAbove(threshold)
    def __lt__(self, threshold: float) -> Specification: return RiskBelow(threshold)

risk = RiskField()


class RuleBuilder:
    def __init__(self, rule_id: str) -> None:
        self._id, self._groups, self._action, self._severity = rule_id, [], None, "info"

    def when(self, spec):       self._groups = [[spec]];        return self
    def and_where(self, spec):  self._groups[-1].append(spec);  return self
    def or_where(self, spec):   self._groups.append([spec]);    return self
    def then(self, decision):   self._action = decision;        return self
    def severity(self, value):  self._severity = value;         return self

    def build(self) -> Rule:
        if not self._groups or self._action is None:
            raise BuilderError(f"{self._id}: reguła wymaga when(...) i then(...)")
        spec = OrSpec.of(*(AndSpec.of(*group) for group in self._groups))
        return Rule(self._id, spec, self._action, self._severity)

def rule(rule_id: str) -> RuleBuilder:
    return RuleBuilder(rule_id)
```

Podobnie jak `query.toSQL()` w query builderze, każda specyfikacja ma:
- `to_config()` — zwraca postać YAML; panel admina pokazuje efektywną politykę (reguły bazowe z kodu + reguły klienta z YAML) w jednym formacie;
- `explain(ctx)` — ślad oceny zapisywany w audycie razem z `rule_id`:

```text
untrusted-source → true
  AND → true
    source_trust == external → true
    risk_above 0.4 (risk = 0.62) → true
```

Test równoważności pilnuje, że obie drogi dają to samo drzewo (frozen dataclasses porównują się wartościowo):

```python
def test_yaml_and_builder_are_equivalent():
    from_yaml = specs.create({"and": [{"source_trust": "external"}, {"risk_above": 0.4}]})
    from_code = (source.trust == "external") & (risk > 0.4)
    assert from_yaml == from_code
    assert from_code.to_config() == {"and": [{"source_trust": "external"}, {"risk_above": 0.4}]}
```

### 5.7 Przepływ oceny polityki

```mermaid
sequenceDiagram
  participant PF as PolicyFilter
  participant P as Policy
  participant R1 as Rule: acl-deny
  participant R2 as Rule: critical-injection
  participant R3 as Rule: untrusted-source
  participant S3 as AndSpec
  PF->>P: decide(ctx)
  P->>R1: specification.is_satisfied_by(ctx)
  R1-->>P: false
  P->>R2: specification.is_satisfied_by(ctx)
  R2-->>P: false
  P->>R3: specification.is_satisfied_by(ctx)
  R3->>S3: is_satisfied_by(ctx)
  S3->>S3: SourceTrust(external) ∧ RiskAbove(0.4)
  S3-->>R3: true
  R3-->>P: true
  Note over P: pierwsza pasująca reguła wygrywa
  P-->>PF: PolicyResult(DROP, untrusted-source, trace)
```

### 5.8 Proponowane interfejsy

```python
class Specification(Protocol):
    def is_satisfied_by(self, ctx: "ScanContext") -> bool: ...
    def explain(self, ctx: "ScanContext") -> "Trace": ...
    def to_config(self) -> dict: ...

@dataclass(frozen=True)
class Rule:
    id: str
    specification: Specification
    action: "Decision"
    severity: str

class Policy:
    def __init__(self, rules: list[Rule], on_no_match: "Decision",
                 on_detector_error: "Decision") -> None:
        self.rules = rules
        self.on_no_match = on_no_match
        self.on_detector_error = on_detector_error

    def decide(self, ctx: "ScanContext") -> "PolicyResult":
        for rule in self.rules:
            if rule.specification.is_satisfied_by(ctx):
                return PolicyResult(rule.action, rule.id, rule.severity,
                                    rule.specification.explain(ctx))
        if ctx.degraded:                                   # nigdy ALLOW przy braku oceny
            return PolicyResult(self.on_detector_error, None, "high", None)
        return PolicyResult(self.on_no_match, None, "info", None)
```

Nie wolno traktować błędu detektora jako braku znaleziska — `degraded` jest obsługiwane przed `on_no_match`.

## 6. Observer + Unit of Work + Transactional Outbox — zdarzenia bez utraty audytu

### 6.1 Problem

Jedna decyzja firewalla ma kilka skutków ubocznych o różnej wadze:

| Skutek | Musi być trwały? | Musi być atomowy z innymi? | Może zablokować odpowiedź? |
|---|---|---|---|
| Wpis audytowy | tak | tak — z outboxem i stanem kwarantanny | tak (fail-closed) |
| Rekord outboxu (webhook) | tak | tak — z audytem | tak |
| Zmiana stanu kwarantanny | tak | tak — z audytem i outboxem | tak |
| Metryki, log | nie | nie | nie |
| Faktyczne wysłanie webhooka | — | — | nie — robi to dispatcher poza żądaniem |

Każdy wzorzec rozwiązuje inną część:
- **Observer** — źródło zdarzenia (polityka, kwarantanna) nie zna odbiorców; nowy odbiorca to nowy subskrybent.
- **Unit of Work** — wszystko, co ma być trwałe, ląduje w jednej transakcji: albo wszystko, albo nic. UoW zarządza też **cyklem życia zdarzeń**: zbiera je, dostarcza subskrybentom we właściwej fazie i odrzuca przy rollbacku.
- **Transactional Outbox** — wysyłka poza proces jest odroczona: w transakcji zapisujemy tylko „trzeba wysłać”.

### 6.2 Unit of Work — odpowiedzialności

Unit of Work (Fowler, *PoEAA*) utrzymuje listę zmian dokonanych w ramach jednej operacji biznesowej i koordynuje ich zapis jako jedną transakcję. W firewallu UoW:

1. otwiera sesję/transakcję bazy przy wejściu do bloku `with`;
2. udostępnia repozytoria związane z **tą samą** transakcją: `uow.audit`, `uow.outbox`, `uow.quarantine`;
3. zbiera zdarzenia domenowe: `uow.collect(event)` — nic nie jest jeszcze publikowane;
4. przy `commit()`:
   1. dostarcza zebrane zdarzenia subskrybentom fazy **IN_TRANSACTION** (audyt, outbox) — zapisują przez repozytoria tego samego UoW; subskrybent może zebrać kolejne zdarzenie, więc kolejka jest opróżniana w pętli z limitem rund;
   2. wykonuje `COMMIT`;
   3. dopiero po udanym commicie dostarcza zdarzenia subskrybentom fazy **AFTER_COMMIT** (metryki, log) — ich błąd jest logowany i nie cofa transakcji;
5. przy wyjątku lub braku jawnego `commit()` — `ROLLBACK`, zebrane zdarzenia są odrzucane, subskrybenci AFTER_COMMIT nie są wywoływani (nie raportujemy metryki zdarzenia, które się nie wydarzyło).

| Faza | Subskrybenci | Dostęp do UoW | Błąd subskrybenta |
|---|---|---|---|
| `IN_TRANSACTION` | `AuditSubscriber`, `OutboxSubscriber`, `QuarantineSubscriber` | tak — `on(event, uow)` | propaguje → rollback całej jednostki |
| `AFTER_COMMIT` | `MetricsSubscriber`, `LogSubscriber`, `CacheInvalidationSubscriber` | nie — `on(event)` | logowany, nie wpływa na wynik |

Zasada: ogniwa łańcucha filtrów **nie** dotykają UoW (sekcja 3.7). UoW jest otwierany przez `Firewall` po powrocie łańcucha albo przez `QuarantineService` / `Dispatcher` — czyli na granicy przypadku użycia.

### 6.3 Diagram klas

```mermaid
classDiagram
  class UnitOfWork {
    <<interface>>
    +audit: AuditRepository
    +outbox: OutboxRepository
    +quarantine: QuarantineRepository
    +collect(event)
    +commit()
    +rollback()
    +__enter__() UnitOfWork
    +__exit__(exc)
  }
  class SqlUnitOfWork {
    -session
    -events: List~SecurityEvent~
    -publisher: EventPublisher
  }
  class InMemoryUnitOfWork {
    +committed: bool
  }
  class EventPublisher {
    -inTransaction: List~TransactionalSubscriber~
    -afterCommit: List~AfterCommitSubscriber~
    +subscribe(subscriber)
    +subscribe_after_commit(subscriber)
    +publish_in_transaction(events, uow)
    +publish_after_commit(events)
  }
  class TransactionalSubscriber {
    <<interface>>
    +accepts(event) bool
    +on(event, uow)
  }
  class AfterCommitSubscriber {
    <<interface>>
    +on(event)
  }
  class AuditSubscriber
  class OutboxSubscriber {
    -subscriptions: WebhookSubscriptions
  }
  class MetricsSubscriber
  class LogSubscriber
  class AuditRepository {
    <<interface>>
    +append(record)
  }
  class OutboxRepository {
    <<interface>>
    +enqueue(message)
    +claim_pending(limit, lease) List~OutboxMessage~
    +mark_delivered(id)
    +schedule_retry(id, at)
  }
  class QuarantineRepository {
    <<interface>>
    +get(id) QuarantineRecord
    +save(record)
  }
  class Firewall
  class QuarantineService
  class Dispatcher
  UnitOfWork <|.. SqlUnitOfWork
  UnitOfWork <|.. InMemoryUnitOfWork
  SqlUnitOfWork --> EventPublisher : commit() publikuje
  UnitOfWork --> AuditRepository
  UnitOfWork --> OutboxRepository
  UnitOfWork --> QuarantineRepository
  EventPublisher o--> TransactionalSubscriber
  EventPublisher o--> AfterCommitSubscriber
  TransactionalSubscriber <|.. AuditSubscriber
  TransactionalSubscriber <|.. OutboxSubscriber
  AfterCommitSubscriber <|.. MetricsSubscriber
  AfterCommitSubscriber <|.. LogSubscriber
  TransactionalSubscriber ..> UnitOfWork : zapisuje przez repozytoria
  Firewall ..> UnitOfWork : otwiera po skanie
  QuarantineService ..> UnitOfWork
  Dispatcher ..> UnitOfWork
```

### 6.4 Implementacja

```python
class UnitOfWork(Protocol):
    audit: "AuditRepository"
    outbox: "OutboxRepository"
    quarantine: "QuarantineRepository"
    def collect(self, event: "SecurityEvent") -> None: ...
    def commit(self) -> None: ...
    def rollback(self) -> None: ...
    def __enter__(self) -> "UnitOfWork": ...
    def __exit__(self, exc_type, exc, tb) -> None: ...


class SqlUnitOfWork:
    MAX_ROUNDS = 3

    def __init__(self, session_factory, publisher: "EventPublisher") -> None:
        self._session_factory = session_factory
        self._publisher = publisher

    def __enter__(self):
        self._session = self._session_factory()           # BEGIN
        self.audit = SqlAuditRepository(self._session)    # adaptery na tę samą sesję
        self.outbox = SqlOutboxRepository(self._session)
        self.quarantine = SqlQuarantineRepository(self._session)
        self._pending: list[SecurityEvent] = []
        self._committed = False
        return self

    def collect(self, event: "SecurityEvent") -> None:
        self._pending.append(event)

    def commit(self) -> None:
        published: list[SecurityEvent] = []
        for _ in range(self.MAX_ROUNDS):                  # subskrybent może zebrać kolejne zdarzenie
            if not self._pending:
                break
            batch, self._pending = self._pending, []
            self._publisher.publish_in_transaction(batch, self)   # audyt + outbox
            published += batch
        else:
            raise EventLoopError("zbyt wiele rund zdarzeń w jednej transakcji")
        self._session.commit()                            # COMMIT — atomowo
        self._committed = True
        self._publisher.publish_after_commit(published)   # metryki, log

    def rollback(self) -> None:
        self._pending.clear()
        self._session.rollback()

    def __exit__(self, exc_type, exc, tb) -> None:
        if not self._committed:                           # wyjątek lub brak commit() = rollback
            self.rollback()
        self._session.close()


class EventPublisher:
    def __init__(self) -> None:
        self._in_tx: list[TransactionalSubscriber] = []
        self._after: list[AfterCommitSubscriber] = []

    def subscribe(self, s: "TransactionalSubscriber") -> None: self._in_tx.append(s)
    def subscribe_after_commit(self, s: "AfterCommitSubscriber") -> None: self._after.append(s)

    def publish_in_transaction(self, events, uow) -> None:
        for event in events:
            for s in self._in_tx:
                if s.accepts(event):
                    s.on(event, uow)                      # wyjątek → rollback całości

    def publish_after_commit(self, events) -> None:
        for event in events:
            for s in self._after:
                try:
                    s.on(event)
                except Exception:
                    log.exception("after-commit subscriber failed", subscriber=type(s).__name__)


class AuditSubscriber:
    def accepts(self, event) -> bool: return True
    def on(self, event, uow) -> None:
        uow.audit.append(AuditRecord.from_event(event))


class OutboxSubscriber:
    def __init__(self, subscriptions: "WebhookSubscriptions") -> None:
        self.subscriptions = subscriptions
    def accepts(self, event) -> bool:
        return self.subscriptions.any_for(event.type, event.severity)
    def on(self, event, uow) -> None:
        for endpoint in self.subscriptions.matching(event.type, event.severity):
            uow.outbox.enqueue(OutboxMessage.for_endpoint(event, endpoint))  # bez pełnej treści
```

Użycie w `Firewall` po powrocie łańcucha:

```python
def scan(self, request):
    ctx = self.profiles.head(request.profile).apply(ScanContext.from_request(request))
    events = SecurityEventMapper.from_context(ctx)        # pusta lista dla ALLOW bez degraded
    if events:
        with self.uow_factory() as uow:
            for event in events:
                uow.collect(event)
            uow.commit()
    return ScanResult.from_context(ctx)
```

Jeśli zapis zdarzeń się nie powiedzie, API zwraca `503` — SDK traktuje to jak niedostępność firewalla (fail-closed). Nie zwracamy decyzji, której nie da się zaudytować.

### 6.5 Przepływ — skan z decyzją `DROP`

```mermaid
sequenceDiagram
  participant FW as Firewall
  participant UOW as SqlUnitOfWork
  participant PUB as EventPublisher
  participant AUD as AuditSubscriber
  participant OUT as OutboxSubscriber
  participant DB as firewall-db
  participant MET as MetricsSubscriber
  participant LOG as LogSubscriber
  FW->>UOW: __enter__()
  UOW->>DB: BEGIN
  FW->>UOW: collect(injection.detected)
  FW->>UOW: collect(chunk.dropped)
  FW->>UOW: commit()
  UOW->>PUB: publish_in_transaction(events, uow)
  PUB->>AUD: on(injection.detected, uow)
  AUD->>UOW: audit.append(record)
  PUB->>OUT: on(injection.detected, uow)
  OUT->>UOW: outbox.enqueue(message)
  PUB->>AUD: on(chunk.dropped, uow)
  AUD->>UOW: audit.append(record)
  PUB->>OUT: on(chunk.dropped, uow)
  OUT->>UOW: outbox.enqueue(message)
  UOW->>DB: INSERT audit, INSERT outbox, COMMIT
  DB-->>UOW: OK
  UOW->>PUB: publish_after_commit(events)
  PUB->>MET: on(event) — licznik decyzji
  PUB->>LOG: on(event) — log strukturalny
  FW->>UOW: __exit__()
```

### 6.6 Przepływ — rollback

Gdy którykolwiek subskrybent IN_TRANSACTION zawiedzie, nic nie zostaje zapisane: nie ma audytu bez outboxu ani outboxu bez audytu.

```mermaid
sequenceDiagram
  participant FW as Firewall
  participant UOW as SqlUnitOfWork
  participant PUB as EventPublisher
  participant AUD as AuditSubscriber
  participant OUT as OutboxSubscriber
  participant DB as firewall-db
  participant MET as MetricsSubscriber
  FW->>UOW: collect(chunk.dropped)
  FW->>UOW: commit()
  UOW->>PUB: publish_in_transaction(events, uow)
  PUB->>AUD: on(event, uow)
  AUD->>UOW: audit.append(record)
  PUB->>OUT: on(event, uow)
  OUT--xPUB: IntegrityError
  PUB--xUOW: wyjątek
  UOW--xFW: wyjątek
  FW->>UOW: __exit__(exc)
  UOW->>DB: ROLLBACK (audyt również cofnięty)
  Note over MET: AFTER_COMMIT nie jest wywoływany
  FW-->>FW: 503 → SDK fail-closed
```

### 6.7 Przepływ — zatwierdzenie dokumentu z kwarantanny

Zmiana stanu, audyt i outbox webhooka `document.released` są w jednej jednostce pracy — to dokładnie wymaganie z sekcji 9.3.

```mermaid
sequenceDiagram
  participant ADM as Admin API
  participant QS as QuarantineService
  participant UOW as UnitOfWork
  participant REC as QuarantineRecord
  participant PUB as EventPublisher
  participant DB as firewall-db
  ADM->>QS: approve(id, reviewer)
  QS->>UOW: __enter__()
  QS->>UOW: quarantine.get(id) (SELECT ... FOR UPDATE)
  UOW-->>QS: record (PENDING)
  QS->>REC: release(reviewer)
  REC-->>QS: RELEASED albo IllegalTransition
  QS->>UOW: quarantine.save(record)
  QS->>UOW: collect(document.released)
  QS->>UOW: commit()
  UOW->>PUB: publish_in_transaction → audyt + outbox
  UOW->>DB: UPDATE quarantine, INSERT audit, INSERT outbox, COMMIT
  UOW->>PUB: publish_after_commit → metryki, log
  QS-->>ADM: RELEASED
```

```python
class QuarantineService:
    def approve(self, record_id: str, reviewer: "Reviewer") -> "QuarantineRecord":
        with self.uow_factory() as uow:
            record = uow.quarantine.get(record_id, for_update=True)
            self.review_policy.ensure_can_approve(reviewer, record)
            record.release(reviewer)                      # PENDING → RELEASED, inaczej wyjątek
            uow.quarantine.save(record)
            uow.collect(SecurityEvent.document_released(record, reviewer))
            uow.commit()
            return record
```

### 6.8 Dispatcher — osobne jednostki pracy

Wysyłka HTTP **nie** odbywa się wewnątrz transakcji (długa transakcja trzymałaby blokady podczas oczekiwania na odbiorcę). Dispatcher używa dwóch krótkich jednostek pracy na partię:

```mermaid
sequenceDiagram
  participant DSP as Dispatcher
  participant U1 as UnitOfWork (1)
  participant CH as DeliveryChannel (adapter)
  participant WH as Odbiorca
  participant U2 as UnitOfWork (2)
  DSP->>U1: outbox.claim_pending(limit=50, lease=60s)
  Note over U1: SELECT ... FOR UPDATE SKIP LOCKED, ustaw lease
  U1-->>DSP: messages
  DSP->>U1: commit()
  loop każda wiadomość
    DSP->>CH: deliver(message)
    CH->>WH: POST + HMAC
    WH-->>CH: 2xx / 429 / 5xx
    CH-->>DSP: Delivered / Retryable / Permanent
  end
  DSP->>U2: mark_delivered / schedule_retry / dead_letter
  DSP->>U2: commit()
```

Jeśli dispatcher padnie między wysyłką a `U2`, lease wygasa i wiadomość zostanie wysłana ponownie — stąd at-least-once i deduplikacja po `event_id` u odbiorcy. `SKIP LOCKED` pozwala uruchomić kilka instancji dispatchera bez podwójnego pobrania tej samej wiadomości.

### 6.9 Semantyka dostawy

- Dostawa jest **at-least-once**, nie exactly-once.
- Odbiorca musi być idempotentny i deduplikować po `event_id`.
- Podpis obejmuje ciało i timestamp; należy uwzględnić ochronę przed replay.
- W payloadzie nie umieszczamy pełnej treści dokumentu/chunku.
- Audyt ma politykę append-only; konto aplikacyjne nie ma `UPDATE` i `DELETE` na tabeli audytu.

## 7. Adapter — porty firewalla i ich implementacje

### 7.1 Idea

Domena firewalla (łańcuch, polityka, kwarantanna, zdarzenia) zależy wyłącznie od **portów** — interfejsów, które sama definiuje. **Adapter** implementuje port, tłumacząc wywołania i typy na API konkretnej technologii, a błędy tej technologii na błędy domenowe. Firewall ma cztery grupy adapterów:

| Port | Adaptery produkcyjne | Adaptery testowe | Kto używa |
|---|---|---|---|
| `JudgePort`, `ClassifierPort` | `OpenAiJudgeAdapter`, `LocalClassifierHttpAdapter` | `StubJudge` | detektory (Strategy) |
| `UnitOfWork`, `AuditRepository`, `OutboxRepository`, `QuarantineRepository` | `SqlUnitOfWork`, `SqlAuditRepository`… (PostgreSQL) | `InMemoryUnitOfWork`, `InMemory*Repository` | `Firewall`, `QuarantineService`, `Dispatcher` |
| `DeliveryChannel` | `HmacWebhookAdapter`, `SlackAdapter`, `EmailGatewayAdapter` | `RecordingChannel` | `Dispatcher` |
| `FrameworkPostprocessor` (po stronie klienta) | `FirewallNodePostprocessor` (LlamaIndex) | — | aplikacja klienta |

### 7.2 Adaptery persystencji — repozytoria i Unit of Work

Repozytorium jest adapterem: domena operuje na `AuditRecord` / `QuarantineRecord`, adapter mapuje je na wiersze tabel i wyjątki sterownika na wyjątki domenowe. `SqlUnitOfWork` jest adapterem dla transakcji bazy — w testach podmieniamy go na `InMemoryUnitOfWork` z tym samym `EventPublisher`, więc testy zdarzeń i kwarantanny nie potrzebują bazy.

```mermaid
classDiagram
  class UnitOfWork {
    <<interface>>
    +audit
    +outbox
    +quarantine
    +collect(event)
    +commit()
    +rollback()
  }
  class AuditRepository {
    <<interface>>
    +append(record)
  }
  class QuarantineRepository {
    <<interface>>
    +get(id, for_update) QuarantineRecord
    +save(record)
  }
  class SqlUnitOfWork {
    -session: Session
  }
  class SqlAuditRepository {
    -session: Session
    +append(record)
  }
  class SqlQuarantineRepository {
    -session: Session
    +get(id, for_update) QuarantineRecord
    +save(record)
  }
  class InMemoryUnitOfWork {
    +committed: bool
    +rolled_back: bool
  }
  class InMemoryAuditRepository {
    +records: list
  }
  class Session {
    <<external>>
  }
  UnitOfWork <|.. SqlUnitOfWork
  UnitOfWork <|.. InMemoryUnitOfWork
  AuditRepository <|.. SqlAuditRepository
  AuditRepository <|.. InMemoryAuditRepository
  QuarantineRepository <|.. SqlQuarantineRepository
  SqlUnitOfWork --> Session
  SqlAuditRepository --> Session
  SqlQuarantineRepository --> Session
  SqlUnitOfWork --> SqlAuditRepository : ta sama sesja
  SqlUnitOfWork --> SqlQuarantineRepository : ta sama sesja
  InMemoryUnitOfWork --> InMemoryAuditRepository
```

```python
class SqlQuarantineRepository:
    def __init__(self, session) -> None:
        self._session = session

    def get(self, record_id: str, for_update: bool = False) -> QuarantineRecord:
        stmt = select(quarantine_table).where(quarantine_table.c.id == record_id)
        if for_update:
            stmt = stmt.with_for_update()
        row = self._session.execute(stmt).one_or_none()
        if row is None:
            raise QuarantineNotFound(record_id)               # błąd domenowy, nie NoResultFound
        return QuarantineRecord.from_row(row)

    def save(self, record: QuarantineRecord) -> None:
        try:
            self._session.execute(upsert(quarantine_table).values(**record.to_row()))
        except sa_exc.IntegrityError as e:
            raise ConcurrentModification(record.id) from e


class InMemoryUnitOfWork:
    """Ten sam kontrakt i ta sama semantyka faz zdarzeń — bez bazy."""

    def __init__(self, publisher: EventPublisher) -> None:
        self._publisher = publisher
        self.audit, self.outbox = InMemoryAuditRepository(), InMemoryOutboxRepository()
        self.quarantine = InMemoryQuarantineRepository()
        self.committed = self.rolled_back = False

    def __enter__(self):
        self._snapshot = (self.audit.copy(), self.outbox.copy(), self.quarantine.copy())
        self._pending, self.committed = [], False
        return self

    def collect(self, event): self._pending.append(event)

    def commit(self):
        events, self._pending = self._pending, []
        self._publisher.publish_in_transaction(events, self)
        self.committed = True
        self._publisher.publish_after_commit(events)

    def rollback(self):
        self.audit, self.outbox, self.quarantine = self._snapshot
        self._pending, self.rolled_back = [], True

    def __exit__(self, exc_type, exc, tb):
        if not self.committed:
            self.rollback()
```

Test atomowości korzysta z adaptera testowego i nie wymaga Postgresa:

```python
def test_outbox_failure_rolls_back_audit():
    publisher = EventPublisher()
    publisher.subscribe(AuditSubscriber())
    publisher.subscribe(FailingOutboxSubscriber())
    uow = InMemoryUnitOfWork(publisher)
    with pytest.raises(OutboxError):
        with uow:
            uow.collect(make_event("chunk.dropped"))
            uow.commit()
    assert uow.rolled_back and uow.audit.records == []
```

Ten sam zestaw testów kontraktowych uruchamiamy dla `InMemoryUnitOfWork` i `SqlUnitOfWork` (z bazą w CI), żeby adapter testowy nie rozjechał się z produkcyjnym.

### 7.3 Adaptery kanałów dostawy

`Dispatcher` nie zna HTTP, Slacka ani SMTP. Każdy kanał to adapter portu `DeliveryChannel`, który mapuje `OutboxMessage` na format odbiorcy oraz odpowiedź odbiorcy na jeden z trzech wyników domenowych.

```mermaid
classDiagram
  class DeliveryChannel {
    <<interface>>
    +deliver(message) DeliveryResult
  }
  class DeliveryResult {
    <<enum>>
    DELIVERED
    RETRYABLE
    PERMANENT_FAILURE
  }
  class HmacWebhookAdapter {
    -http: HttpClient
    -signer: HmacSigner
    +deliver(message) DeliveryResult
  }
  class SlackAdapter {
    -slack: SlackWebClient
    +deliver(message) DeliveryResult
  }
  class EmailGatewayAdapter {
    -smtp: SmtpClient
    +deliver(message) DeliveryResult
  }
  class Dispatcher {
    -channels: dict
    -uow_factory
    +dispatch_pending()
  }
  DeliveryChannel <|.. HmacWebhookAdapter
  DeliveryChannel <|.. SlackAdapter
  DeliveryChannel <|.. EmailGatewayAdapter
  DeliveryChannel ..> DeliveryResult
  Dispatcher --> DeliveryChannel
```

```python
class SlackAdapter:
    def __init__(self, slack: "SlackWebClient", channel_id: str) -> None:
        self._slack, self._channel_id = slack, channel_id

    def deliver(self, message: OutboxMessage) -> DeliveryResult:
        blocks = [                                              # tylko metadane, bez treści chunku
            {"type": "header", "text": {"type": "plain_text", "text": message.event_type}},
            {"type": "section", "text": {"type": "mrkdwn", "text":
                f"*{message.severity}* · profil `{message.profile}` · reguła `{message.rule_id}`"}},
        ]
        try:
            self._slack.chat_postMessage(channel=self._channel_id, blocks=blocks)
            return DeliveryResult.DELIVERED
        except SlackRateLimited as e:
            return DeliveryResult.retry_after(e.retry_after)
        except (SlackTimeout, SlackServerError):
            return DeliveryResult.RETRYABLE
        except SlackInvalidAuth:
            return DeliveryResult.PERMANENT_FAILURE             # → dead letter + alert operacyjny
```

### 7.4 Adapter dostawcy LLM / klasyfikatora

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
  class ClassifierDetector {
    -classifier: ClassifierPort
    +detect(ctx) DetectorResult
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

Adapter sędziego odpowiada za format żądania dostawcy, ustrukturyzowany wynik, timeout, limit długości i oznaczenie treści jako niezaufanych danych (hardening z `Architecture.md`, sekcja 3.5). Odpowiedź niezgodna ze schematem jest mapowana na `JudgeResult(status=ERROR)`, a nie na „bezpiecznie”.

### 7.5 Adapter frameworka RAG (po stronie klienta)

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

### 7.6 Zasady adapterów

- Port definiuje domena firewalla; adapter zależy od portu, nigdy odwrotnie.
- Adapter mapuje typy i błędy, ale nie kopiuje logiki detekcji, polityki ani reguł przejść kwarantanny.
- Błąd zewnętrznego API nie może być zamieniony na pusty wynik i potraktowany jako `ALLOW`.
- Repozytoria są tworzone przez `UnitOfWork` na jego sesji — nie są wstrzykiwane osobno, żeby nie dało się zapisać czegoś poza transakcją.
- Każdy port ma adapter testowy i wspólny zestaw testów kontraktowych dla wszystkich implementacji.
- Adapter frameworka zachowuje ID elementu i metadane potrzebne do cytowań; nowy framework nie wymaga zmiany serwisu firewalla ani OpenAPI.

## 8. Facade — SDK jako proste API klienta

### 8.1 Idea

SDK ukrywa szczegóły HTTP, retry, timeoutów, serializacji, podpisów i fail-closed. Klient powinien wykonać jedną operację `scan(...)` i otrzymać typowany wynik.

### 8.2 Diagram klas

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

### 8.3 Przepływ klienta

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

### 8.4 Zakres SDK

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

## 9. Kwarantanna — cykl życia dokumentu

Kwarantanna jest komponentem firewalla, a nie wzorcem samym w sobie. Jej stan można zaimplementować jako jawny model przejść stanów, aby uniemożliwić nielegalne przejścia. Każde przejście jest wykonywane w jednej jednostce pracy (sekcja 6.7).

### 9.1 Diagram stanów

```mermaid
stateDiagram-v2
  [*] --> PENDING: policy QUARANTINE
  PENDING --> RELEASED: reviewer approves
  PENDING --> REJECTED: reviewer rejects
  RELEASED --> EXPIRED: retention elapsed
  REJECTED --> EXPIRED: retention elapsed
  EXPIRED --> [*]
```

### 9.2 Diagram klas

```mermaid
classDiagram
  class QuarantineService {
    -uow_factory
    -review_policy: ReviewPolicy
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
    +release(reviewer)
    +reject(reviewer)
  }
  class UnitOfWork {
    <<interface>>
    +quarantine: QuarantineRepository
    +collect(event)
    +commit()
  }
  class QuarantineRepository {
    <<interface>>
    +save(record)
    +get(id, for_update) QuarantineRecord
  }
  class ReviewPolicy {
    +ensure_can_approve(reviewer, record)
  }
  QuarantineService --> UnitOfWork
  QuarantineService --> ReviewPolicy
  UnitOfWork --> QuarantineRepository
  QuarantineRepository --> QuarantineRecord
```

### 9.3 Reguły implementacyjne

- Tylko `PENDING` może przejść do `RELEASED` albo `REJECTED`; przejście waliduje sam `QuarantineRecord`.
- Operacja approve/reject wymaga klucza `admin` i tożsamości recenzenta.
- Aktualizacja stanu, wpis audytowy i outbox webhooka są zatwierdzane w jednej jednostce pracy.
- Rekord jest blokowany (`SELECT ... FOR UPDATE`) na czas przejścia — dwóch recenzentów nie może jednocześnie zmienić stanu.
- Indeksacja po `document.released` musi być idempotentna.
- Po retencji usuwana jest treść, ale pozostają hash, decyzje, znaleziska i historia zdarzeń zgodnie z polityką retencji.

## 10. Współpraca wzorców — pełny przebieg skanu

Diagram pokazuje pojedyncze żądanie retrievalu. Kolejność wywołań wewnątrz łańcucha wynika z powiązań `next` — API wywołuje tylko głowę.

```mermaid
sequenceDiagram
  participant SDK as SDK (Facade)
  participant API as Firewall API
  participant CACHE as ScanCache
  participant N as Normalizer
  participant D as DetectorFilter × N (Strategy)
  participant RA as RiskAnalyzer
  participant PF as PolicyFilter (Specification)
  participant UOW as UnitOfWork
  participant PUB as EventPublisher (Observer)
  participant DB as Audit + Outbox
  SDK->>API: POST /v1/scan (N items)
  API->>CACHE: get(hash + profile + config_version)
  alt cache hit
    CACHE-->>API: cached ScanResult
  else cache miss
    API->>+N: head.apply(ctx)
    N->>+D: next.apply(ctx)
    D->>D: heuristic → classifier → judge (do rozstrzygnięcia)
    D->>+RA: next.apply(ctx)
    RA->>+PF: next.apply(ctx)
    PF->>PF: Rules / Specifications → DROP
    PF-->>-RA: ctx
    RA-->>-D: ctx
    D-->>-N: ctx
    N-->>-API: ScanContext
    API->>CACHE: put(result)
  end
  opt decision != ALLOW or degraded
    API->>UOW: collect(events), commit()
    UOW->>PUB: publish_in_transaction
    PUB->>DB: audit + outbox (jedna transakcja)
    UOW->>PUB: publish_after_commit (metryki, log)
  end
  API-->>SDK: ScanResponse
```

## 11. Odrzucone alternatywy i antywzorce

| Alternatywa / antywzorzec | Dlaczego odrzucamy |
|---|---|
| Centralny `Pipeline` iterujący pętlą po liście filtrów | Kolejność i przerwanie łańcucha rozmywają się w orkiestratorze; ogniwa nie mogą same zdecydować o przekazaniu dalej |
| Detektor kończący cały łańcuch po pewnym trafieniu | Brak decyzji polityki, `rule_id` i audytu — koniec detekcji to nie koniec przetwarzania |
| Jeden duży `if/else` wewnątrz detektora lub polityki | Trudno rozszerzać, testować i porównywać strategie/warunki |
| Dziedziczenie klas dla każdej kombinacji detektora i profilu | Kombinatoryczna eksplozja klas; konfiguracja strategii jest prostsza |
| Abstract Factory dla specyfikacji | Nie ma rodzin produktów do podmiany; rejestr z fabryką parametryzowaną wystarcza |
| `eval` / wyrażenia tekstowe / dynamiczny import klasy z YAML | Konfiguracja staje się kanałem wykonania kodu |
| Wszystkie detektory zawsze uruchamiane równolegle | Każdy element ponosi koszt LLM-as-judge; trudniej kontrolować limit kosztów |
| Bezpośrednie wywołania Slack/e-mail z firewalla | Silne sprzężenie; wolny odbiorca blokuje ścieżkę skanowania |
| Wysyłka webhooka wewnątrz transakcji | Długie transakcje i blokady; brak spójności przy awarii w trakcie |
| Każdy subskrybent z własną transakcją | Audyt bez outboxu (lub odwrotnie) po częściowej awarii |
| Redis pub/sub jako jedyne źródło zdarzeń | Brak trwałej gwarancji dostarczenia i słabsza spójność z audytem |
| Logika detekcji w SDK | Dwie implementacje i różne zachowanie klientów w różnych językach |
| ACL dopiero po wyszukaniu wektorów | Niepotrzebne ujawnienie wyników i ryzyko przekazania niedozwolonych danych dalej |
| Regex jako jedyny parser Markdown | Łatwe obejście przez linki referencyjne, HTML i różne reprezentacje URL |
| Błąd detektora traktowany jak `score=0` | Niebezpieczne pomylenie „nie wykryto” z „nie oceniono” |
| Automatyczne indeksowanie dokumentu w stanie `PENDING` | Treść kwarantannowana mogłaby trafić do kontekstu przed decyzją recenzenta |

## 12. Proponowany podział modułów

```text
firewall/src/firewall/
  api/
    routes.py
    auth.py
    schemas.py
  chain/
    context.py            # ScanContext (niemutowalny)
    filter.py             # Filter, ChainedFilter, EndOfChain
    builder.py            # ChainBuilder
    factory.py            # FilterFactory (rejestr)
    profile_registry.py
  normalize/
    normalizer.py
    html_parser.py
    markdown_parser.py
    unicode_normalizer.py
  detectors/
    base.py               # Detector, DetectorResult
    detector_filter.py    # ogniwo DetectorFilter + StopCondition
    heuristic.py
    classifier.py
    llm_judge.py
    aggregation.py
    risk_analyzer.py
  policy/
    rule.py
    policy.py
    policy_filter.py
    specification.py      # Specification, SpecOps, And/Or/Not
    factory.py            # SpecificationFactory, RuleFactory
    builtins.py           # wbudowane warunki
    dsl.py                # RuleBuilder, pola risk/source/finding
    config_loader.py
  sanitize/
    markdown_ast.py
    url_policy.py
    sanitizer.py
  events/
    publisher.py
    subscribers.py
    mapper.py             # ScanContext → SecurityEvent
    dispatcher.py
    channels/             # adaptery DeliveryChannel
      webhook.py
      slack.py
      email.py
    webhook_signing.py
  quarantine/
    service.py
    models.py
  storage/
    unit_of_work.py       # port UnitOfWork
    sql/                  # SqlUnitOfWork, Sql*Repository
    memory/               # InMemoryUnitOfWork, InMemory*Repository
    cache.py
  adapters/
    judge_openai.py
    classifier_http.py
```

`Patterns.md` powinien być używany jako punkt odniesienia podczas dodawania klas. W pierwszej kolejności implementujemy interfejsy (porty) i kontrakty testowe, a dopiero potem konkretne strategie i adaptery.

## 13. Testy architektury i kryteria akceptacji

- Test łańcucha: każde ogniwo wywołuje `next.apply` dokładnie raz albo wcale; tylko `PolicyFilter` może zakończyć łańcuch; `EndOfChain` jest zawsze ostatni.
- Test kolejności: mock-ogniwa zapisują ślad wywołań; ślad odpowiada kolejności z profilu (`normalizer → detektory → analyzer → policy → …`).
- Test kontraktowy: żadne ogniwo nie zmienia `original_text`; zbudowany łańcuch jest acykliczny.
- Test kaskady: brak trafienia heurystyki uruchamia kolejny detektor; pewne trafienie ustawia `detection_settled`, kolejne detektory są pomijane, a `RiskAnalyzer` i `PolicyFilter` nadal się wykonują.
- Test awarii: timeout detektora ustawia `degraded`, nie `score=0`, łańcuch idzie dalej, a polityka stosuje `on_detector_error`.
- Test Strategy: zmiana wpisu w YAML zmienia implementację detektora/agregatora bez zmiany kodu ogniw.
- Test Specification: `And`, `Or`, `Not` mają niezależne testy wartości brzegowych; YAML i builder dają równe drzewa; `to_config()` jest odwracalne.
- Test fabryki: nieznany klucz, zły typ parametru i rejestracja po `freeze()` kończą się błędem ze ścieżką w YAML.
- Test kolejności reguł: pierwsza pasująca reguła decyduje; reguły zasłonięte przez wcześniejsze są wykrywane przy walidacji konfiguracji.
- Test Unit of Work: błąd dowolnego subskrybenta IN_TRANSACTION cofa audyt, outbox i stan kwarantanny; AFTER_COMMIT nie jest wywoływany po rollbacku; błąd AFTER_COMMIT nie cofa commitu.
- Test kontraktowy adapterów: ten sam zestaw testów przechodzi dla `InMemoryUnitOfWork` i `SqlUnitOfWork`.
- Test dostawy: ponowienie webhooka nie powoduje podwójnej operacji w kliencie (deduplikacja `event_id`); dwie instancje dispatchera nie pobierają tej samej wiadomości.
- Test Adaptera: zamiana dostawcy LLM/classifiera/kanału nie zmienia kontraktu `Detector` ani `Dispatcher`.
- Test Facade: błąd firewalla jest widoczny jako błąd SDK i domyślnie nie przepuszcza treści.
- Test kwarantanny: `PENDING` nie może być indeksowany; tylko `RELEASED` może uruchomić indeksację; równoległe approve/reject — tylko jedno się udaje.

## 14. Powiązane dokumenty

- [`Architecture.md`](Architecture.md) — docelowa architektura logiczna/fizyczna i kontrakt API.
- [`Rules.md`](Rules.md) — profile, warunki, przykłady reguł, standardowe przypadki ataków i testy polityk.
