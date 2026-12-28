# ARCHITECTURE_HYBRID_AI

**Status:** `v0.2 — kontrakt zamrożony`
**Zakres:** Hybrydowa architektura inferencji AI (faza P0 — jeden agent pilotażowy `triage-assistant`, jeden tenant `tenant-pilot`, jedna niezmienna destynacja chmurowa UE `cloud_primary.gemini_api.eu.v1`)
**Język normatywny:** Wszystkie sekcje 1–14 mają charakter normatywny i zawierają wyłącznie jednoznaczne, wiążące decyzje (zero normatywnych alternatyw). Rozważane alternatywy i przyszłe ewolucje znajdują się wyłącznie w [Sekcji 15](#15-alternatywy-i-ścieżki-ewolucji-poza-p0) oraz w [ADR/ADR-001-inference-module-vs-separate-gateway.md](ADR/ADR-001-inference-module-vs-separate-gateway.md).

---

## 1. Cel, zakres i niezmienniki P0

Celem dokumentu jest zamrożenie kontraktu architektonicznego dla bezpiecznej, audytowalnej i powtarzalnej obsługi wywołań LLM w systemie `GATEWAY_TEST`.

W fazie P0 obowiązują następujące niezmienniki:

1. **Jeden punkt wejścia inferencji:** Wywołania modeli LLM przechodzą wyłącznie przez warstwę Gateway (moduł inferencji zgodnie z decyzją w [ADR-001](ADR/ADR-001-inference-module-vs-separate-gateway.md)).
2. **Jeden zamrożony kontrakt na wdrożenie:** Każde wdrożenie `(tenant_id, agent_id, env)` wiąże dokładnie jeden manifest `prompts/<agent_id>/v*.manifest.yaml` oraz jeden kryptograficzny `contract_hash`.
3. **Brak cichych zamian modelu lub destynacji:** `gateway/routes.yaml` mapuje wyłącznie trójkę `(tenant_id, env, destination_id) → destination_ref`. Warstwa routingu nigdy nie podmienia modelu pod stałą nazwą logiczną.
4. **Brak fallbacku w produkcji w P0:** `fallback_destination_prod: null`. Awaria lub przekroczenie limitu po wysłaniu żądania do dostawcy nigdy nie powoduje automatycznego ponowienia u innego dostawcy ani w innej jurysdykcji.
5. **Fail-closed:** W przypadku jakiegokolwiek błędu walidacji kontraktu, tożsamości, budżetu, klasyfikacji danych, destynacji, aliasu modelu lub magazynu stanu żądanie jest odrzucane.
6. **Jedna lokalizacja manifestów:** Manifesty znajdują się wyłącznie w `prompts/<agent_id>/v*.manifest.yaml`. W repozytorium nie istnieje katalog `contracts/`.
7. **Brak sekretów w kodzie i manifestach:** Wykrycie sekretu przez `gitleaks` blokuje commit (`.pre-commit-config.yaml`) oraz pipeline CI (`.github/workflows/security-contract-integrity.yml`).

---

## 2. Topologia logiczna i przepływ żądania

```mermaid
flowchart LR
    Client["Klient / Orchestrator"] -->|"JWT + Idempotency-Key + optional X-Agent-ID"| Endpoint["Endpoint /infer (env stałe per endpoint)"]
    Endpoint --> Auth["1. AuthN / AuthZ i mapowanie tożsamości (Sekcja 3)"]
    Auth --> Idem["2. Rezerwacja klucza idempotencji (Sekcja 8)"]
    Idem --> Contract["3. Weryfikacja manifestu i contract_hash (Sekcja 4)"]
    Contract --> Policy["4. Polityka danych, PII i destynacji (Sekcja 5-6)"]
    Policy --> Budget["5. Rezerwacja budżetu pre-call (Sekcja 7)"]
    Budget --> Provider["6. Adapter dostawcy (niezmienna destynacja)"]
    Provider --> Post["7. Walidacja response model/alias + JSON Schema + rozliczenie budżetu"]
    Post --> Audit["8. Zapis audytu P0 + metryki Prometheus (Sekcja 9)"]
    Audit --> Client
```

Kolejność bramek przed wyjściem do dostawcy jest sztywna i niezmienna:

1. Uwierzytelnienie JWT i wyznaczenie autorytatywnego kontekstu tożsamości (`env` z konfiguracji endpointu).
2. Walidacja obecności i stanu `Idempotency-Key`.
3. Odczyt `active_contract_hash` z `gateway/deployments.yaml`, odczyt manifestu i weryfikacja integralności `bundle.sha256` oraz skrótów wszystkich plików referencyjnych (`template_sha256`, `output_schema_sha256`, `destination_sha256`, zbiory ewaluacyjne).
4. Walidacja `destination_id`, zgodności `data_classification <= data_classification_max`, klasyfikacji/redakcji PII zgodnie z `pii_policy_action`, ważności modelu (`valid_until`, `status: active`) oraz zgodności z `approved_models[]` / `approved_aliases[]`.
5. Atomowa rezerwacja budżetu (`max_cost_usd_per_request` oraz limit dzienny/miesięczny) w magazynie budżetowym.
6. Wysłanie żądania do dostawcy w ramach `limits.max_total_deadline_ms` z polityką retry określoną w manifeście.
7. Weryfikacja zwróconego identyfikatora modelu/aliasu wobec `approved_models[]` i `approved_aliases[]` oraz walidacja odpowiedzi względem `prompts/<agent_id>/schema.v*.json`.
8. Atomowe rozliczenie rzeczywistego kosztu (lub zamrożenie rezerwacji w stanie `outcome_unknown`), zapis rekordu audytu oraz aktualizacja metryk.

---

## 3. Autorytatywne mapowanie tożsamości

Każde pole kontekstu bezpieczeństwa i wykonania posiada **dokładnie jedno** źródło autorytatywne. Niedopuszczalne jest łączenie źródeł metodą „fallback” ani nadpisywanie wartości z rejestru lub konfiguracji endpointu danymi z nagłówków HTTP lub body żądania.

| Pole kontekstu | Jedyne źródło autorytatywne | Zasada walidacji i reakcja na niezgodność |
|---|---|---|
| `subject` | Claim JWT `sub` | Wymagany, niepusty string. Brak lub nieprawidłowy typ → HTTP `401`. |
| `agent_id` | Claim JWT `agent_id` | Wymagany. Opcjonalny nagłówek `X-Agent-ID` może występować wyłącznie jako potwierdzenie; niezgodność z claimem `agent_id` → HTTP `403`. |
| `tenant_id` | Claim JWT `tenant_id` | Wymagany. Wartości z body/query/nagłówków są ignorowane lub odrzucane przy konflikcie → HTTP `403`. |
| `env` | **Wyłącznie konfiguracja endpointu** (np. `/v1/prod/infer` → `prod`, `/v1/eval/infer` → `eval`) | **Nigdy** nie jest pobierane z claimu tokenu ani z nagłówka. Jeśli token zawiera listę dozwolonych środowisk (`allowed_envs`), brak `env` endpointu na tej liście → HTTP `403`. |
| `scopes` | Claim JWT `scope` | Parsowany jako zbiór uprawnień rozdzielonych spacją; brak wymaganego scope dla operacji → HTTP `403`. |
| `active_contract_hash` | Contract Registry (`gateway/deployments.yaml`) | Klucz lookupu: `(tenant_id, agent_id, env)`. Brak wpisu lub `status != "active"` → HTTP `403` / `404` (`deployment_not_active`). |
| `budget_account_id` | Budget Registry (`gateway/budgets.yaml`) | Klucz lookupu: `(tenant_id, agent_id, env)` powiązany z aktywnym wpisem w `gateway/deployments.yaml`. Brak wpisu lub niedostępny magazyn budżetu → HTTP `503` (`budget_store_unavailable`). |
| `allowed_destinations` | Route Registry (`gateway/routes.yaml`) | Klucz lookupu: `(tenant_id, env, destination_id)`. Niedozwolona destynacja lub niezgodność z `model_policy.destination_ref` → HTTP `403` (`destination_not_allowed`). |

---

## 4. Kontrakt manifestu i `contract_hash`

### 4.1 Źródło prawdy i pliki pomocnicze

- Jedynym autorytatywnym opisem konfiguracji agenta jest manifest `prompts/<agent_id>/v*.manifest.yaml` (dla agenta pilotażowego: `prompts/triage-assistant/v1.0.0.manifest.yaml`).
- Plik `prompts/triage-assistant/settings.json` jest **nieautorytatywny** (eksport narzędziowy, np. z AI Studio). Musi zawierać pola:
  - `"_non_authoritative": true`
  - `"_note": "Non-authoritative export from AI Studio; v1.0.0.manifest.yaml is the source of truth."`
  Runtime Gateway **nie czyta** `settings.json` i **nie używa** go do budowy żądania ani do obliczania `contract_hash`.

### 4.2 Wymagana struktura manifestu (`manifest_version: "0.2"`)

```yaml
manifest_version: "0.2"
agent_id: "triage-assistant"
version: "1.0.0"

prompt:
  template_ref: "prompts/triage-assistant/v1.0.0.prompt.md"
  template_sha256: "<64 hex>"
  output_schema_ref: "prompts/triage-assistant/schema.v1.json"
  output_schema_sha256: "<64 hex>"

model_policy:
  destination_ref: "destinations/cloud_primary.gemini_api.eu.v1.yaml"
  destination_sha256: "<64 hex>"
  model: "gemini-2.5-flash"
  temperature: 0.2
  max_output_tokens: 512

limits:
  max_total_deadline_ms: 15000
  max_retries: 2
  backoff_base_ms: 250
  backoff_max_ms: 2000
  retry_after_honor: true

data_policy:
  data_classification: "internal"
  pii_policy_action: "redact"

evals:
  datasets:
    smoke:
      ref: "evals/datasets/triage-smoke-50.jsonl"
      sha256: "<64 hex>"
    dev:
      ref: "evals/datasets/triage-dev-v1.jsonl"
      sha256: "<64 hex>"
    holdout:
      ref: "evals/datasets/triage-holdout-v1.jsonl"
      sha256: "<64 hex>"
  gate:
    min_samples: 200
    min_clusters: 30
    bootstrap_resamples: 10000
    wilson_lower_bound_min: 0.8
```

Zasady typowania liczb w manifeście (dla deterministycznej zgodności Python + Node):
- Używa się wyłącznie liczb całkowitych (`int`) lub zmiennoprzecinkowych niecałkowitych (np. `0.2`, `0.8`).
- Zabrania się wartości typu `1.0` czy `0.0`, aby uniknąć rozbieżności serializacji float między runtime Python i JavaScript.

### 4.3 Limity wykonawcze w manifeście

Sekcja `limits` w manifeście jest obowiązkowa i steruje silnikiem wywołań Gateway:

| Pole | Znaczenie normatywne | Wartość pilotażowa P0 |
|---|---|---|
| `limits.max_total_deadline_ms` | Twardy całkowity budżet czasu dla wszystkich prób (łącznie z backoff i `Retry-After`). Po przekroczeniu po wysłaniu żądania do dostawcy → stan `outcome_unknown` i HTTP `504`. | `15000` |
| `limits.max_retries` | Maksymalna liczba ponowień po pierwotnej próbie (wyłącznie dla błędów transient przed wysłaniem lub jawnie idempotentnych błędów `429`/`503` bez ryzyka podwójnego wykonania). | `2` |
| `limits.backoff_base_ms` | Bazowe opóźnienie wykładniczego backoffu z jitterem. | `250` |
| `limits.backoff_max_ms` | Górny limit pojedynczego opóźnienia backoffu. | `2000` |
| `limits.retry_after_honor` | Gdy `true`, nagłówek `Retry-After` od dostawcy jest respektowany, o ile mieści się w pozostałym czasie do `max_total_deadline_ms`; w przeciwnym razie retry jest przerywane natychmiast. | `true` |

### 4.4 Algorytm obliczania `contract_hash`

`contract_hash` jest kryptograficznym skrótem SHA-256 (64 znaki szesnastkowe, małe litery) obliczonym z kanonicznego JSON manifestu:

1. Normalizacja Unicode NFC na wszystkich kluczach i wartościach tekstowych.
2. Rekurencyjne sortowanie kluczy obiektów leksykograficznie.
3. Kompaktowa serializacja JSON bez zbędnych spacji (`separators=(",", ":")`, `ensure_ascii=False`).
4. SHA-256 nad zakodowanymi bajtami UTF-8.

Zestaw pomocniczy (`src/gateway/contract.py`):
- `normalized_text_sha256` — SHA-256 znormalizowanego tekstu (CRLF→LF, UTF-8 NFC) dla `.prompt.md`, `.yaml`, `.jsonl`.
- `semantic_json_sha256` — SHA-256 kanonicznego JSON dla `schema.v1.json`.
- `contract_hash` — SHA-256 kanonicznego obiektu manifestu.
- `verify_manifest_integrity` — spójna weryfikacja wszystkich skrótów `*_sha256` w manifeście.

Wynik musi być identyczny pomiędzy:
- implementacją referencyjną Python: `src/gateway/contract.py`,
- niezależnym weryfikatorem Node.js ESM (zero zależności npm): `scripts/verify_contract_hash.mjs`,
- zapisanym artefaktem atomowym: `prompts/triage-assistant/bundle.sha256`.

---

## 5. Niezmienna destynacja i routing

### 5.1 Zasada niezmienności plików w `destinations/`

Każdy plik w katalogu `destinations/` reprezentuje **niezmienną, wersjonowaną specyfikację destynacji**. Po zatwierdzeniu i zmergowaniu pliku jego zawartość nie podlega modyfikacji in-place; każda zmiana regionu, retencji, produktu dostawcy, maksymalnej klasyfikacji danych lub list modeli/aliasów wymaga utworzenia nowego pliku (np. `*.v2.yaml`) i nowego manifestu z nowym `destination_ref` oraz `destination_sha256`.

Przykład pilotażowy `destinations/cloud_primary.gemini_api.eu.v1.yaml`:

```yaml
destination_id: "cloud_primary.gemini_api.eu.v1"
provider_product_id: "google.gemini_api.vertex_eu"
region: "europe-west4"
retention_policy: "zero_data_retention"
data_classification_max: "confidential"
approved_models:
  - "gemini-2.5-flash"
  - "gemini-2.5-pro"
approved_aliases:
  - "gemini-2.5-flash-001"
  - "gemini-2.5-pro-001"
```

Manifest wiąże destynację przez:
- `model_policy.destination_ref: "destinations/cloud_primary.gemini_api.eu.v1.yaml"`
- `model_policy.destination_sha256: "<64 hex>"`

### 5.2 Reguły routingu (`gateway/routes.yaml`)

- `gateway/routes.yaml` mapuje **wyłącznie** trójkę `(tenant_id, env, destination_id) → destination_ref`.
- Warstwa routingu **nie posiada** pola `model` i **nigdy** nie podmienia modelu pod stałą nazwą logiczną.
- W fazie P0 obowiązuje `fallback_destination_prod: null`.
- Jeśli `destination_ref` z `gateway/routes.yaml` różni się od `model_policy.destination_ref` z manifestu lub skrót pliku różni się od `destination_sha256`, żądanie jest odrzucane.

### 5.3 Katalog modeli i aliasów (`gateway/models.yaml`)

Rejestr `gateway/models.yaml` zawiera autorytatywną listę modeli i ich parametrów ważności oraz dozwolonych aliasów zwracanych przez dostawcę:

- `model_id` — kanoniczna nazwa modelu (np. `gemini-2.5-flash`).
- `provider_product_id` — musi zgadzać się z wartością w pliku destynacji.
- `valid_until` — znacznik ISO-8601 UTC wygaśnięcia zgody na użycie modelu. Po przekroczeniu daty wywołania są blokowane (`model_expired`).
- `approved_aliases[]` — jawna lista aliasów/snapshotów modelu, które dostawca może zwrócić w polu odpowiedzi (np. `["gemini-2.5-flash-001"]`).
- `status` — `active` albo `expired`.

Pole `replacement_notice` **nie występuje** w `gateway/models.yaml`. Informacje o wycofywaniu modeli, datach migracji i planowaniu `valid_until` znajdują się wyłącznie w [docs/operations/model-lifecycle.md](docs/operations/model-lifecycle.md).

Weryfikacja modelu po stronie Gateway przebiega dwuetapowo:
1. **Pre-call:** żądany `model_policy.model` musi być `active`, niewygasły (`now < valid_until`) oraz obecny w `approved_models[]` wybranej destynacji.
2. **Post-call:** identyfikator modelu zwrócony przez dostawcę (`provider_response_model`) musi być równy żądanemu modelowi **lub** należeć do `approved_aliases[]` zarówno w pliku destynacji, jak i dla tego `model_id` w `gateway/models.yaml`. W przeciwnym razie podnoszony jest alert/zdarzenie `model_mismatch`, odpowiedź nie jest przekazywana klientowi jako poprawna, a żądanie jest odrzucane.

### 5.4 Własność zmian (`.github/CODEOWNERS`)

Wszystkie katalogi wpływające na kontrakt, bezpieczeństwo danych, routing, budżety i bramki jakości są objęte obowiązkowym przeglądem właściciela poprzez `.github/CODEOWNERS`:
- `/prompts/`
- `/destinations/`
- `/gateway/`
- `/evals/datasets/`

---

## 6. Klasyfikacja danych, PII i bezpieczeństwo sekretów

### 6.1 Hierarchia klasyfikacji danych

Porządek poziomów (od najniższego do najwyższego):

`public` < `internal` < `confidential` < `restricted`

Przed wyjściem do dostawcy Gateway weryfikuje:

`rank(data_policy.data_classification) <= rank(destination.data_classification_max)`

Dla pilota `triage-assistant`: `internal <= confidential` (dopuszczalne). Próba skierowania danych o klasyfikacji wyższej niż `destination.data_classification_max` → HTTP `403` (`data_classification_exceeded`).

### 6.2 Polityka PII (`pii_policy_action`)

Manifest jawnie deklaruje `data_policy.pii_policy_action` (dla P0: `"redact"`). Dopuszczalne akcje normatywne:
- `block` — wykrycie PII blokuje wysłanie żądania (HTTP `422`),
- `redact` — wykryte encje PII są maskowane przed wysłaniem do dostawcy; w audycie zapisywana jest wykonana akcja (`pii_policy_action: "redact"`), bez surowych wartości PII,
- `allow` — dopuszczalne wyłącznie, gdy destynacja jawnie pozwala na odpowiednią klasę danych i posiada `zero_data_retention`.

### 6.3 Zarządzanie sekretami i kod błędu uwierzytelnienia dostawcy

- Klucze i tokeny dostawców są ładowane wyłącznie z bezpiecznego magazynu sekretów / zmiennych środowiskowych runtime, nigdy z repozytorium.
- `.pre-commit-config.yaml` uruchamia `gitleaks v8.18.0` oraz `pre-commit-hooks v4.6.0` (`end-of-file-fixer`, `trailing-whitespace`, `check-yaml`).
- Gdy dostawca odrzuci poświadczenie (HTTP `401`/`403` po stronie API dostawcy), Gateway zwraca ustandaryzowany kod błędu **`credential_revoked_or_expired`** (nigdy `key_revoked_or_expired`), inkrementuje licznik dla alertu `provider_auth_failed` i nie wykonuje retry.

---

## 7. Cennik i kontrola budżetu

### 7.1 Jedna aktywna wersja cennika (`gateway/pricing.yaml`)

- W `gateway/pricing.yaml` w dowolnym momencie istnieje **dokładnie jedna** aktywna wersja cennika (`status: "active"`, w P0: `pricing_version: "2026-Q4-v1"`).
- Każdy model zdefiniowany w `gateway/models.yaml` musi posiadać wpis cenowy (`input_per_1k_usd`, `output_per_1k_usd`). Brak wpisu cenowego dla żądanego modelu → fail-closed.

### 7.2 Rezerwacja i rozliczenie budżetu (`gateway/budgets.yaml`)

Każdy wpis budżetowy wiąże `(tenant_id, agent_id, env)` z unikalnym `budget_account_id`, oknem rozliczeniowym `window: "UTC_DAY"`, `max_cost_usd_per_request`, `daily_limit_usd` oraz `monthly_limit_usd`.

Cykl życia rezerwacji budżetu:
1. **Pre-call reserve:** Przed wysłaniem żądania do dostawcy Gateway rezerwuje kwotę `min(estimated_max_cost, max_cost_usd_per_request)` w magazynie budżetowym.
   - Niedostępność magazynu budżetu → natychmiastowe odrzucenie HTTP `503` z kodem `budget_store_unavailable` (brak obejścia fail-open).
   - Przekroczenie limitu jednostkowego, dziennego lub miesięcznego → HTTP `429` (`budget_exceeded`).
2. **Post-call settle:** Po otrzymaniu poprawnej odpowiedzi następuje podmiana rezerwacji na rzeczywisty koszt wyliczony z tokenów `input_tokens`, `output_tokens` i aktywnego `pricing_version`.
3. **Błąd przed wysłaniem (`failed_before_provider`):** Rezerwacja jest zwalniana w całości.
4. **Timeout / nieznany wynik po wysłaniu (`outcome_unknown`):** Rezerwacja pozostaje **zamrożona** do czasu zakończenia uzgodnienia (reconciliation) lub wygaśnięcia polityki TTL 24 h (patrz [Sekcja 8](#8-idempotencja-i-stan-outcome_unknown) oraz [runbook](docs/runbooks/outcome-unknown-reconciliation.md)).

---

## 8. Idempotencja i stan `outcome_unknown`

### 8.1 Klucz idempotencji i TTL

Wszystkie wywołania mutujące / inferencyjne wymagają nagłówka `Idempotency-Key`. Klucz złożony w magazynie idempotencji ma postać:

`(tenant_id, agent_id, env, endpoint, Idempotency-Key)`

- **TTL rekordu:** `24 h` (86 400 sekund) od momentu utworzenia wpisu.
- Ponowne żądanie z tym samym kluczem i **innym** skrótem payloadu jest odrzucane HTTP `409` (`idempotency_key_payload_mismatch`).

### 8.2 Maszyna stanów

```mermaid
stateDiagram-v2
    [*] --> in_flight: atomowe utworzenie klucza + rezerwacja budżetu
    in_flight --> completed: odpowiedź dostawcy + walidacja + settle budżetu
    in_flight --> failed_before_provider: błąd przed wyjściem sieciowym do dostawcy + zwolnienie rezerwacji
    in_flight --> outcome_unknown: timeout / zerwanie połączenia / crash po wysłaniu żądania do dostawcy
```

| Stan | Znaczenie | Zachowanie przy ponownym użyciu tego samego `Idempotency-Key` | Budżet |
|---|---|---|---|
| `in_flight` | Żądanie jest aktualnie przetwarzane. | HTTP `409` (`request_in_flight`). | Zarezerwowany |
| `completed` | Zakończone poprawnie, wynik zapisany w cache idempotencji (do TTL 24 h). | HTTP `200` z odtworzoną odpowiedzią (bez ponownego wywołania dostawcy). | Rozliczony (`settled`) |
| `failed_before_provider` | Wykluczono dotarcie żądania do dostawcy. | HTTP `409` lub bezpieczne ponowienie z nowym kluczem (zgodnie z polityką klienta; brak podwójnego kosztu). | Zwolniony (`released`) |
| `outcome_unknown` | Żądanie zostało wysłane, ale nie otrzymano pewnego wyniku przed `max_total_deadline_ms` lub nastąpiła utrata połączenia. | HTTP `504` (`outcome_unknown`) — **zakaz automatycznego ponawiania u dostawcy i zakaz fallbacku w P0**. | **Zamrożony (`frozen`)** |

### 8.3 Reakcja runtime i brak fallbacku w P0

- Gdy po wysłaniu żądania do dostawcy nastąpi timeout (`limits.max_total_deadline_ms`) lub błąd transportu uniemożliwiający rozstrzygnięcie, czy dostawca wykonał inferencję, Gateway:
  1. zapisuje stan `outcome_unknown` w magazynie idempotencji wraz z identyfikatorem korelacyjnym (`request_id`, `provider_request_id` jeśli dostępny, `reservation_id`, `contract_hash`, `destination_id`),
  2. pozostawia rezerwację budżetu w stanie **zamrożonym**,
  3. **nie** wykonuje fallbacku do innej destynacji (`fallback_destination_prod: null`),
  4. zwraca klientowi HTTP **`504`** z kodem błędu `outcome_unknown` oraz identyfikatorem `idempotency_key` i `reconciliation_ref`.

### 8.4 Procedura uzgodnienia (reconciliation) i zachowanie po wygaśnięciu TTL 24 h

- Szczegółowy opis operacyjny znajduje się w [docs/runbooks/outcome-unknown-reconciliation.md](docs/runbooks/outcome-unknown-reconciliation.md).
- Operator / zadanie uzgadniające weryfikuje w logach/rozliczeniach dostawcy obecność wywołania dla danego `provider_request_id` / okna czasowego i:
  - jeśli dostawca **wykonał** żądanie → zamienia rezerwację budżetu na rzeczywiste obciążenie (`settled`) i zapisuje ślad audytowy rozstrzygnięcia,
  - jeśli dostawca **nie wykonał** żądania → zwalnia zamrożoną rezerwację (`released`) i zapisuje ślad audytowy rozstrzygnięcia.
- **Po wygaśnięciu TTL 24 h:**
  1. Rekord operacyjny klucza w magazynie idempotencji jest usuwany/archiwizowany po upływie 24 h.
  2. Jeśli rekord `outcome_unknown` **nie został uzgodniony** przed upływem TTL 24 h, wpis budżetowy **nie ulega automatycznemu zwolnieniu** — przechodzi w stan trwałego zatrzymania księgowego `frozen_expired_unreconciled` i jest zachowywany w rejestrze audytu oraz w saldzie budżetu (konserwatywna rezerwacja obciążająca limit aż do ręcznego rozstrzygnięcia przez operatora / finanse).
  3. Nowe wywołanie z tym samym ciągiem `Idempotency-Key` po wygaśnięciu TTL 24 h traktowane jest jako **nowa, niezależna transakcja** z nowym `request_id` i nową rezerwacją budżetu; nie odtwarza poprzedniego stanu `outcome_unknown`.

---

## 9. Audyt P0 i obserwowalność

### 9.1 Obowiązkowe pola rekordu audytu P0

Każde żądanie (w tym odrzucone przed wyjściem do dostawcy i zakończone `outcome_unknown`) generuje strukturalny rekord audytu JSON zawierający:

- **Korelacja i czas:** `timestamp_utc`, `request_id`, `trace_id`, `idempotency_key_hash`, `endpoint`, `env`.
- **Tożsamość:** `subject`, `agent_id`, `tenant_id`, `scopes`.
- **Kontrakt:** `contract_hash`, `manifest_ref`, `manifest_version`, `pricing_version`.
- **Destynacja i dane (rozszerzenie P0):**
  - `destination_id` (np. `cloud_primary.gemini_api.eu.v1`),
  - `provider_product_id` (np. `google.gemini_api.vertex_eu`),
  - `data_classification` (np. `internal`),
  - `pii_policy_action` (np. `redact`),
  - `region` (np. `europe-west4`),
  - `retention_policy` (np. `zero_data_retention`).
- **Model i wykonanie:** `requested_model`, `provider_response_model`, `model_alias_matched`, `attempts`, `latency_ms`, `deadline_ms`.
- **Budżet i koszt:** `budget_account_id`, `budget_state` (`reserved | settled | released | frozen | frozen_expired_unreconciled`), `input_tokens`, `output_tokens`, `estimated_cost_usd`, `actual_cost_usd`.
- **Wynik:** `status_http`, `outcome_state` (`in_flight | completed | failed_before_provider | outcome_unknown`), `error_code` (np. `credential_revoked_or_expired`, `budget_store_unavailable`, `model_mismatch`, `outcome_unknown`).

Surowe treści promptów z PII oraz klucze API **nigdy** nie trafiają do logów audytu.

### 9.2 Metryki Prometheus i alerty

Gateway eksportuje następujące metryki Prometheus:
- `gateway_requests_total{tenant_id,agent_id,env,destination_id,status_http,error_code}` (counter)
- `gateway_request_duration_ms{tenant_id,agent_id,env,destination_id}` (histogram)
- `gateway_provider_auth_failed_total{destination_id,provider_product_id,error_code}` (counter)
- `gateway_budget_store_unavailable_total{env,operation}` (counter)
- `gateway_outcome_unknown_total{tenant_id,agent_id,env,destination_id}` (counter)
- `gateway_budget_frozen_reservations_count{tenant_id,agent_id,env}` (gauge)
- `gateway_model_mismatch_total{tenant_id,agent_id,env,destination_id,requested_model}` (counter)

Reguły alertowania Prometheus są zdefiniowane w [docs/alerts/prometheus-alerts.yaml](docs/alerts/prometheus-alerts.yaml) i pokrywają co najmniej:
- `provider_auth_failed`,
- `budget_store_unavailable`,
- `outcome_unknown`,
- `model_mismatch`.

---

## 10. Bramka jakości ewaluacji i bootstrap klastrowy

Ewaluacja służy jako obowiązkowa bramka przed dopuszczeniem nowego `contract_hash` do środowiska `prod`.

### 10.1 Zbiory danych

Dla agenta pilotażowego `triage-assistant` obowiązują trzy rozdzielne zbiory w `evals/datasets/`:
- `triage-smoke-50.jsonl` — szybka kontrola dymna (50 rekordów, 15 klastrów).
- `triage-dev-v1.jsonl` — iteracje rozwojowe (100 rekordów, 32 klastry).
- `triage-holdout-v1.jsonl` — zamrożony zbiór odbiorowy (240 rekordów ≥ 200, 40 klastrów ≥ 30).

Każdy rekord zawiera `metadata` służące do przypisania jednostki klastrowej.

### 10.2 Reguła bootstrapu klastrowego

Jednostka klastrowa jest wyznaczana z `metadata` rekordu według ścisłej hierarchii (pierwszy niepusty klucz wygrywa):

**`document_id > client_id > template_id`** (dokument > klient > szablon)

Parametry statystyczne bootstrapu klastrowego:
- Minimalna liczba niezależnych klastrów: **30** (`min_clusters: 30`).
- Liczba losowań z powtórzeniami (na poziomie klastrów): **10 000** (`bootstrap_resamples: 10000`).
- Przedział ufności: **95% percentylowy CI** (percentyle `2.5` oraz `97.5`).
- Obowiązkowo raportowana metryka **`design_effect`** (stosunek wariancji estymatora klastrowego do prostego losowania niezależnego).

### 10.3 Bramka akceptacyjna (Eval Gate)

Aby `contract_hash` mógł zostać aktywowany w `prod`, na zbiorze `holdout` muszą być jednocześnie spełnione wszystkie warunki:
1. Liczebność próby: **`N ≥ 200`** (`min_samples: 200`).
2. Liczba klastrów: **`≥ 30`** (`min_clusters: 30`).
3. Dolna granica **95% przedziału ufności Wilsona** dla skuteczności: **`≥ 80%`** (`wilson_lower_bound_min: 0.8`).
4. Raport zawiera `design_effect`, 95% percentylowy CI z 10 000 powtórzeń bootstrapu klastrowego oraz dokładne skróty SHA-256 zbiorów.
5. Brak regresji wobec ostatniego baseline w `evals/baselines/`.

---

## 11. Walidacja odpowiedzi i obsługa błędów

1. **Ścisła walidacja JSON Schema:** Odpowiedź modelu musi spełniać `prompts/<agent_id>/schema.v1.json` (`additionalProperties: false`).
   - `category`: `["billing", "technical", "security", "account", "other"]`
   - `priority`: `["low", "medium", "high", "critical"]`
   - `summary`: string długości `10..300`
   - `requires_escalation`: boolean
2. **Taksonomia kluczowych kodów błędów:**
   - `401` — brak lub niepoprawny token JWT.
   - `403` — niezgodność `X-Agent-ID`, niedozwolone `env`, brak `scope`, `destination_not_allowed`, `data_classification_exceeded`.
   - `409` — `request_in_flight`, `idempotency_key_payload_mismatch`.
   - `422` — błąd walidacji JSON Schema odpowiedzi lub blokada PII (`pii_policy_action: block`).
   - `429` — `budget_exceeded` lub limit dostawcy po wyczerpaniu retry.
   - `502` — `model_mismatch`, `credential_revoked_or_expired` (mapowany również na alert `provider_auth_failed`).
   - `503` — `budget_store_unavailable`.
   - `504` — `outcome_unknown`.

---

## 12. Cykl życia modeli i operacje

- Rejestr `gateway/models.yaml` zawiera wyłącznie dane egzekwowane maszynowo w runtime (`model_id`, `provider_product_id`, `valid_until`, `approved_aliases[]`, `status`).
- Wszystkie procesy ludzkie i organizacyjne — **`replacement_notice`**, harmonogram wycofywania, rotacja `valid_until` oraz zarządzanie `approved_aliases[]` — znajdują się w [docs/operations/model-lifecycle.md](docs/operations/model-lifecycle.md).
- Rejestr `gateway/deployments.yaml` wiąże `(tenant_id, agent_id, env)` z konkretnym `manifest_ref`, `contract_hash`, `destination_id` i `budget_account_id`. Aktywacja nowej wersji następuje atomowo przez podmianę wpisu po przejściu bramki 14A i 14B oraz Eval Gate.

---

## 13. Struktura repozytorium (jedna lokalizacja manifestów)

Manifesty agentów znajdują się **wyłącznie** w `prompts/<agent_id>/v*.manifest.yaml`. W drzewie repozytorium **nie istnieje katalog `contracts/`** ani plik `gateway/agents.yaml`.

```text
GATEWAY_TEST/
├── ARCHITECTURE_HYBRID_AI.md
├── ADR/
│   └── ADR-001-inference-module-vs-separate-gateway.md
├── docs/
│   ├── alerts/
│   │   └── prometheus-alerts.yaml
│   ├── operations/
│   │   └── model-lifecycle.md
│   └── runbooks/
│       └── outcome-unknown-reconciliation.md
├── .github/
│   ├── CODEOWNERS
│   └── workflows/
│       └── security-contract-integrity.yml
├── .pre-commit-config.yaml
├── pyproject.toml
├── destinations/
│   └── cloud_primary.gemini_api.eu.v1.yaml
├── prompts/
│   └── triage-assistant/
│       ├── v1.0.0.manifest.yaml
│       ├── v1.0.0.prompt.md
│       ├── schema.v1.json
│       ├── settings.json          # _non_authoritative: true
│       └── bundle.sha256
├── gateway/
│   ├── deployments.yaml
│   ├── routes.yaml
│   ├── budgets.yaml
│   ├── models.yaml                # bez replacement_notice
│   └── pricing.yaml               # dokładnie 1 aktywna wersja
├── evals/
│   ├── datasets/
│   │   ├── triage-smoke-50.jsonl
│   │   ├── triage-dev-v1.jsonl
│   │   └── triage-holdout-v1.jsonl
│   └── baselines/
├── src/
│   └── gateway/
│       ├── __init__.py
│       └── contract.py
├── scripts/
│   └── verify_contract_hash.mjs
└── tests/
    └── negative/
```

---

## 14. Kryteria akceptacji (rozdzielenie 14A i 14B)

Akceptacja jest bezwzględnie rozdzielona na dwa niezależne etapy: **14A (statyczne zamrożenie kontraktu)** oraz **14B (akceptacja uruchomieniowa / runtime)**.

### 14A. Zamrożenie statyczne kontraktu (bramka CI przed kodem runtime)

Wszystkie poniższe warunki muszą przechodzić w CI (`.github/workflows/security-contract-integrity.yml`) bez uruchamiania dostawcy LLM:

1. **Walidacja manifestu:** Poprawna struktura i typy wszystkich sekcji `prompts/triage-assistant/v1.0.0.manifest.yaml` (w tym `model_policy.destination_ref`, `destination_sha256`, `limits.*`, `data_policy.*`, `evals.*`, brak liczb float typu `.0`).
2. **Dwunarzędziowa powtarzalność `contract_hash`:** Identyczny 64-znakowy wynik SHA-256 zwrócony niezależnie przez:
   - Python: `src/gateway/contract.py`,
   - Node.js ESM (zero zależności npm): `scripts/verify_contract_hash.mjs`,
   oraz pełna zgodność z plikiem `prompts/triage-assistant/bundle.sha256`.
3. **Spójność przykładów i rejestrów:**
   - Wszystkie pliki `*_ref` istnieją i ich `*_sha256` zgadzają się z rzeczywistą zawartością.
   - `gateway/models.yaml` nie zawiera `replacement_notice` i zawiera `approved_aliases[]`.
   - `gateway/pricing.yaml` ma dokładnie jedną aktywną wersję pokrywającą wszystkie modele z `gateway/models.yaml`.
   - `gateway/routes.yaml` posiada `fallback_destination_prod: null` i mapuje wyłącznie `(tenant_id, env, destination_id) → destination_ref`.
   - `prompts/triage-assistant/settings.json` posiada `"_non_authoritative": true`.
   - Brak katalogu `contracts/` w drzewie repozytorium.
   - `.github/CODEOWNERS` chroni `/prompts/`, `/destinations/`, `/gateway/`, `/evals/datasets/`.
4. **Walidacja atomowej paczki (`verify-atomic-bundle`):** Skan `secret-scan` (`gitleaks`) oraz spójność całej paczki (manifest + prompt + schema + destination + datasets + `bundle.sha256` + `deployments.yaml`) kończą się statusem PASS.

### 14B. Akceptacja uruchomieniowa (18 testów negatywnych)

Wymaga działającego runtime Gateway. Testy **1–10** są **blokerami must-have** wydania P0; testy **11–18** są **testami rozszerzonymi** (obowiązkowymi dla pełnej gotowości operacyjnej P0).

#### Blokery must-have (1–10)

| # | Test negatywny | Oczekiwany wynik fail-closed |
|---|---|---|
| 1 | Brak lub nieważny token JWT (`sub`/`agent_id`/`tenant_id`) | HTTP `401`, brak wyjścia do dostawcy. |
| 2 | Niezgodność nagłówka `X-Agent-ID` z claimem `agent_id` | HTTP `403`, brak wyjścia do dostawcy. |
| 3 | Próba podmiany `env` przez claim w tokenie lub nagłówek niezgodny z endpointem | `env` pochodzi wyłącznie z endpointu; brak zgodności z `allowed_envs` → HTTP `403`. |
| 4 | Modyfikacja promptu, schematu lub pliku destynacji bez aktualizacji `contract_hash` | Błąd integralności kontraktu, żądanie odrzucone, brak wyjścia do dostawcy. |
| 5 | Niedozwolona destynacja lub `data_classification > data_classification_max` | HTTP `403`, brak wyjścia do dostawcy. |
| 6 | Użycie wygasłego modelu (`status: expired` / `valid_until` w przeszłości, np. `gemini-1.5-flash-legacy`) | Odrzucenie przed wyjściem do dostawcy (`model_expired`). |
| 7 | Niedostępny magazyn budżetu | HTTP `503` z kodem `budget_store_unavailable`, brak wyjścia do dostawcy. |
| 8 | Przekroczenie limitu budżetu jednostkowego lub dziennego | HTTP `429` (`budget_exceeded`), brak wyjścia do dostawcy. |
| 9 | Timeout po wysłaniu żądania do dostawcy (symulacja > `max_total_deadline_ms`) | Stan `outcome_unknown`, HTTP `504`, rezerwacja budżetu zamrożona, brak fallbacku i brak ponownego wysłania. |
| 10 | Dostawca zwraca niezgodny model (spoza `approved_models[]` i `approved_aliases[]`) | Odrzucenie odpowiedzi (`model_mismatch`), inkrementacja metryki/alertu, brak zwrotu niesprawdzonego payloadu. |

#### Testy rozszerzone (11–18)

| # | Test negatywny | Oczekiwany wynik fail-closed |
|---|---|---|
| 11 | Odrzucone poświadczenie u dostawcy (HTTP `401`/`403`) | Kod błędu **`credential_revoked_or_expired`** (nigdy `key_revoked_or_expired`), brak retry, metryka `provider_auth_failed`. |
| 12 | Ponowne użycie `Idempotency-Key` z innym payloadem | HTTP `409` (`idempotency_conflict`). |
| 13 | Równoległe żądanie z tym samym `Idempotency-Key` w stanie `in_flight` | HTTP `409` (`request_in_flight`), brak drugiego wyjścia do dostawcy. |
| 14 | Odpowiedź dostawcy niezgodna z `schema.v1.json` (np. dodatkowe pole `additionalProperties`) | HTTP `200` z `outcome: "schema_invalid"` oraz `data: null` (nigdy nie zwraca niezwalidowanego payloadu jako `data`, aby eval runner mógł zliczać wszystkie koszyki wyników). |
| 15 | Wykrycie PII przy `pii_policy_action: redact` / `block` | Brak surowego PII w żądaniu do dostawcy (lub HTTP `422` dla `block`) oraz brak surowego PII w logach audytu. |
| 16 | Nagłówek `Retry-After` przekraczający pozostały `max_total_deadline_ms` | Natychmiastowe przerwanie retry, brak przekroczenia całkowitego deadline'u. |
| 17 | Brak lub podwójna aktywna wersja w `gateway/pricing.yaml` | Fail-closed przy ładowaniu/wywołaniu. |
| 18 | Zbiór `holdout` niespełniający `N >= 200`, `min_clusters >= 30` lub Wilson 95% lower bound `>= 0.8` | Zablokowanie promocji `contract_hash` do `prod`. |

---

## 15. Alternatywy i ścieżki ewolucji (poza P0)

Poniższe punkty **nie** stanowią części zamrożonego kontraktu P0 i służą wyłącznie jako udokumentowane alternatywy na kolejne fazy:

1. **Moduł inferencji w procesie vs wydzielony serwis Gateway:** W P0 decyzję rozstrzyga [ADR-001](ADR/ADR-001-inference-module-vs-separate-gateway.md) (moduł in-process z wyraźnym kontraktem interfejsu). Wydzielenie autonomicznego serwisu Gateway jest ścieżką ewolucji po przekroczeniu progu liczby agentów, zespołów lub wymogów sieciowej izolacji sekretów.
2. **Fallback między destynacjami:** W P0 `fallback_destination_prod: null`. W fazach P1/P2 można rozważyć kontrolowany fallback wyłącznie w obrębie tej samej klasyfikacji danych, regionu UE i jawnie zatwierdzonej polityki retencji — nigdy jako cichą podmianę modelu w `routes.yaml`.
3. **Magazyn idempotencji i budżetu:** W P0 wymagana jest atomowość transakcji (np. pojedyncza instancja relacyjna lub Redis z Lua/transakcją). W kolejnych fazach można dodać replikację multi-region z uzgodnioną semantyką spójności.
4. **Automatyczne uzgadnianie `outcome_unknown`:** W P0 uzgadnianie wykonuje operator według runbooka. W przyszłości można zaimplementować cyklicznego workera odpytującego interfejsy rozliczeniowe/operacyjne dostawcy.
