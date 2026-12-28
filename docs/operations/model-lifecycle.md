# Zarządzanie cyklem życia modeli (`model-lifecycle`)

**Zakres:** `GATEWAY_TEST` — `gateway/models.yaml`, `gateway/pricing.yaml`, `destinations/*.yaml`, `prompts/*/v*.manifest.yaml`
**Powód istnienia dokumentu:** Operacyjne komunikaty o zamiennikach (`replacement_notice`) zostały celowo usunięte z `gateway/models.yaml`, aby rejestr runtime zawierał wyłącznie pola egzekwowane maszynowo i nie destabilizował walidacji kontraktu. Niniejszy dokument jest jedynym miejscem przechowywania `replacement_notice`, harmonogramów wycofywania, rotacji `valid_until` oraz zasad zarządzania `approved_aliases[]`.

---

## 1. Aktywne modele i `replacement_notice`

| `model_id` | `provider_product_id` | `status` | `valid_until` (UTC) | `approved_aliases[]` | `replacement_notice` |
|---|---|---|---|---|---|
| `gemini-2.5-flash` | `google.gemini_api.vertex_eu` | `active` | `2028-12-31T00:00:00Z` | `gemini-2.5-flash-001` | Brak zaplanowanego wycofania. Podstawowy model pilota `triage-assistant`. |
| `gemini-2.5-pro` | `google.gemini_api.vertex_eu` | `active` | `2028-12-31T00:00:00Z` | `gemini-2.5-pro-001` | Brak zaplanowanego wycofania. Dostępny wyłącznie dla manifestów jawnie wskazujących ten model. |
| `gemini-1.5-flash-legacy` | `google.gemini_api.vertex_eu` | `expired` | `2025-01-01T00:00:00Z` | _(brak)_ | Model wycofany; zachowany w rejestrze wyłącznie do testów negatywnych (blokada `model_expired`). Docelowy zamiennik: `gemini-2.5-flash`. |

---

## 2. Harmonogram wycofywania i rotacja `valid_until`

1. **Przegląd kwartalny:** Właściciel `/gateway/` i `/destinations/` (`.github/CODEOWNERS`) przegląda komunikaty deprecation dostawcy dla każdego `provider_product_id`.
2. **T − 90 dni przed `valid_until` lub ogłoszoną datą EOL dostawcy:**
   - Wpisz `replacement_notice` oraz planowany model docelowy w tabeli w Sekcji 1 niniejszego dokumentu.
   - Rozpocznij przygotowanie nowego manifestu (np. `v1.1.0.manifest.yaml`) z nowym modelem i pełną ewaluacją na `evals/datasets/triage-holdout-v1.jsonl`.
3. **T − 30 dni:**
   - Zakończ bramkę **14A**, bramkę **14B** oraz **Eval Gate** (`N >= 200`, `min_clusters >= 30`, Wilson 95% lower bound `>= 0.8`, 10 000 resamples, `design_effect`).
   - Przełącz `gateway/deployments.yaml` na nowy `contract_hash`.
4. **Dzień 0 (`valid_until`):**
   - Runtime automatycznie blokuje wywołania modelu po przekroczeniu `valid_until` (`model_expired`).
   - Ustaw `status: "expired"` w `gateway/models.yaml` (zachowaj wpis w `gateway/pricing.yaml` dla spójności historycznych audytów i testów negatywnych).

**Ważne:** Przedłużenie `valid_until` dla aktywnego modelu wymaga przeglądu CODEOWNERS dla `/gateway/` i aktualizacji niniejszej tabeli.

---

## 3. Zarządzanie `approved_aliases[]`

Dostawca może zwracać w odpowiedzi konkretny przypięty identyfikator snapshotu (alias) zamiast bazowej nazwy modelu (np. `gemini-2.5-flash-001` dla żądania `gemini-2.5-flash`).

Zasady normatywne:
1. Alias jest akceptowany wyłącznie wtedy, gdy znajduje się **jednocześnie** w:
   - `approved_aliases[]` dla danego `model_id` w `gateway/models.yaml`, oraz
   - `approved_aliases[]` w niezmiennym pliku destynacji w `destinations/*.yaml`.
2. Jeśli dostawca zwróci niezatwierdzony identyfikator modelu lub alias, Gateway traktuje to jako `model_mismatch`, odrzuca odpowiedź i uruchamia alert `model_mismatch`.
3. Dodanie nowego aliasu:
   - **Nie wolno** modyfikować istniejącego pliku w `destinations/` (pliki destynacji są niezmienne).
   - Należy utworzyć nową wersję pliku destynacji (np. `destinations/cloud_primary.gemini_api.eu.v2.yaml`), dodać alias w `gateway/models.yaml`, utworzyć nowy manifest z nowym `destination_ref` oraz `destination_sha256`, wygenerować `bundle.sha256`, przejść Eval Gate i 14A/14B.
   - Zaktualizować tabelę w Sekcji 1 tego dokumentu.
   - Zmiana wymaga zatwierdzenia przez właścicieli `/destinations/`, `/gateway/` i `/prompts/` zgodnie z `.github/CODEOWNERS`.

---

## 4. Spójność z `gateway/pricing.yaml`

- Każda zmiana listy modeli w `gateway/models.yaml` musi zachować zasadę: **każdy `model_id` ma wpis cenowy** w jedynej aktywnej wersji `gateway/pricing.yaml`.
- W `gateway/pricing.yaml` może istnieć wyłącznie **jedna** wersja ze `status: "active"`.
- Aktualizacja stawek oznacza utworzenie nowej wersji cennika (np. `2027-Q1-v1`) i jednoczesną dezaktywację poprzedniej w tym samym PR zatwierdzonym przez CODEOWNERS.
