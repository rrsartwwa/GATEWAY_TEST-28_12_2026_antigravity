# Runbook: Uzgadnianie (reconciliation) stanu `outcome_unknown`

**Dotyczy:** `GATEWAY_TEST` (faza P0 — `tenant-pilot`, `triage-assistant`, `cloud_primary.gemini_api.eu.v1`)
**Powiązany alert:** `outcome_unknown` w [docs/alerts/prometheus-alerts.yaml](../alerts/prometheus-alerts.yaml)
**Kontrakt źródłowy:** [ARCHITECTURE_HYBRID_AI.md — Sekcja 8](../../ARCHITECTURE_HYBRID_AI.md#8-idempotencja-i-stan-outcome_unknown)

---

## 1. Kiedy stosować ten runbook

Procedura ma zastosowanie po wystąpieniu co najmniej jednego zdarzenia `outcome_unknown`:
- HTTP `504` zwrócone klientowi po wysłaniu żądania do dostawcy (przekroczenie `limits.max_total_deadline_ms` lub utrata połączenia),
- wzrost metryki `gateway_outcome_unknown_total`,
- zalegające wpisy w `gateway_budget_frozen_reservations_count > 0`.

**Zasady bezwzględne w P0:**
- **Nigdy** nie ponawiaj żądania u dostawcy w ramach tego samego `Idempotency-Key`.
- **Nigdy** nie przekierowuj ruchu na fallback (`fallback_destination_prod: null`).
- **Nigdy** nie zwalniaj zamrożonej rezerwacji budżetu bez dowodu po stronie dostawcy (lub formalnego zamknięcia księgowego po TTL 24 h).

---

## 2. Dane do zebrania

Dla każdego rekordu `outcome_unknown` zbierz z logów audytu P0 oraz magazynu idempotencji:

- `request_id` oraz `trace_id`,
- `tenant_id`, `agent_id`, `env`, `endpoint`,
- `idempotency_key_hash` (nie loguj jawnych danych PII),
- `destination_id` (`cloud_primary.gemini_api.eu.v1`), `provider_product_id` (`google.gemini_api.vertex_eu`), `region` (`europe-west4`),
- `contract_hash`, `requested_model`,
- `reservation_id`, `budget_account_id`, `estimated_cost_usd`,
- `timestamp_utc` wysłania oraz moment przekroczenia `deadline_ms`,
- `provider_request_id` (jeśli został odebrany w nagłówkach odpowiedzi przed zerwaniem połączenia).

---

## 3. Procedura krok po kroku

### Krok 1: Weryfikacja zakresu i wykluczenie awarii systemowej
1. Sprawdź panele metryk `gateway_outcome_unknown_total` oraz `gateway_provider_auth_failed_total`.
2. Jeśli zdarzenie dotyczy pojedynczego żądania — kontynuuj od Kroku 2.
3. Jeśli liczba zdarzeń gwałtownie rośnie (np. przekracza próg alertu), sprawdź status regionalny dostawcy (`europe-west4`, `google.gemini_api.vertex_eu`) i opóźnienia sieciowe. Nie włączaj fallbacku w P0 — poinformuj właściciela usługi o degradacji.

### Krok 2: Ustalenie stanu po stronie dostawcy
Wyszukaj wywołanie w logach/telemetrii/raporcie zużycia dostawcy dla `provider_product_id` i `region` używając:
1. `provider_request_id` (jeśli dostępny), lub
2. okna czasowego `[timestamp_utc - 60s, timestamp_utc + deadline_ms + 120s]` skojarzonego z `requested_model` i `tenant_id` / projektem dostawcy.

Zanotuj wynik w jednej z trzech kategorii:
- **A. Potwierdzone wykonanie:** Dostawca przetworzył żądanie i zarejestrował tokeny wejściowe/wyjściowe.
- **B. Potwierdzony brak wykonania:** Dostawca jednoznacznie odrzucił żądanie przed inferencją lub brak śladu wywołania po pełnym opóźnieniu indeksowania bilingowego dostawcy.
- **C. Nadal nierozstrzygnięte:** Brak pewnego dowodu z powodu opóźnienia raportowania dostawcy (oczekuj i ponów sprawdzenie przed upływem 24 h).

### Krok 3: Rozliczenie zamrożonej rezerwacji budżetu
- **Dla przypadku A (wykonane):**
  1. Wylicz koszt rzeczywisty na podstawie aktywnej wersji cennika z `gateway/pricing.yaml` (`input_tokens`, `output_tokens`).
  2. Zaktualizuj stan rezerwacji budżetu z `frozen` na `settled` z kwotą rzeczywistą.
  3. Zapisz ślad audytowy rozstrzygnięcia (`reconciliation_outcome: "charged"`, `operator`, `evidence_ref`, `timestamp_utc`).
- **Dla przypadku B (niewykonane):**
  1. Zmień stan rezerwacji budżetu z `frozen` na `released` (zwolnienie kwoty do salda `budget_account_id`).
  2. Zapisz ślad audytowy rozstrzygnięcia (`reconciliation_outcome: "released"`, `operator`, `evidence_ref`, `timestamp_utc`).
- **Dla przypadku C (nierozstrzygnięte przed 24 h):**
  1. Pozostaw rezerwację w stanie `frozen`.
  2. Zaplanuj kolejne sprawdzenie tak, aby zamknąć sprawę przed upływem 24 h TTL od `timestamp_utc`.

### Krok 4: Komunikacja z klientem
- Poinformuj zespół kliencki o wyniku rozstrzygnięcia (szczególnie gdy klient rozważa wysłanie ponownego żądania z **nowym** `Idempotency-Key`, co w P0 jest świadomą decyzją biznesową).

---

## 4. Polityka po wygaśnięciu TTL 24 h

Klucz idempotencji `(tenant_id, agent_id, env, endpoint, Idempotency-Key)` wygasa po **24 godzinach** (`86 400 s`).

Po upływie 24 h:
1. **Rekord idempotencji** zostaje usunięty z gorącego magazynu idempotencji (ślad audytowy pozostaje w archiwum audytu P0).
2. **Nierozstrzygnięta rezerwacja budżetu NIE jest automatycznie zwalniana.** Jej status przechodzi w `frozen_expired_unreconciled`, a kwota nadal konserwatywnie obciąża limity budżetowe konta `budget_account_id`.
3. **Eskalacja finansowa:** Wszystkie rekordy `frozen_expired_unreconciled` podlegają ręcznemu zamknięciu w cyklu dziennym/miesięcznym przez operatora razem z zespołem finansów po otrzymaniu ostatecznego eksportu bilingowego dostawcy.
4. **Ponowne użycie tego samego ciągu `Idempotency-Key`:** Po wygaśnięciu TTL 24 h serwer traktuje takie żądanie jako **zupełnie nową transakcję** (nowy `request_id`, nowa rezerwacja budżetu).

---

## 5. Lista kontrolna zamknięcia incydentu

- [ ] Stan każdej rezerwacji objętej incydentem to `settled` lub `released` (zero zaległych `frozen` / `frozen_expired_unreconciled`).
- [ ] Wpisano `evidence_ref` z systemu dostawcy dla każdego rozstrzygnięcia.
- [ ] Metryka `gateway_budget_frozen_reservations_count` wróciła do `0` (lub uzasadnionego poziomu bieżącego).
- [ ] W przypadku błędu po stronie dostawcy lub konfiguracji dodano notatkę post-mortem (bez modyfikowania niezmiennych plików w `destinations/`).
