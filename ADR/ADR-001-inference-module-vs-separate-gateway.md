# ADR-001: Moduł inferencji w procesie vs wydzielony serwis Gateway

**Status:** `Zaakceptowano (dla fazy P0)`
**Data:** `2026-12-28`
**Kontekst architektoniczny:** [ARCHITECTURE_HYBRID_AI.md](../ARCHITECTURE_HYBRID_AI.md) (`v0.2 — kontrakt zamrożony`)

---

## 1. Kontekst

W fazie P0 uruchamiamy jednego agenta pilotażowego (`triage-assistant`), dla jednego tenanta (`tenant-pilot`), z jedną niezmienną destynacją chmurową UE (`cloud_primary.gemini_api.eu.v1`, `europe-west4`, `zero_data_retention`). System musi od pierwszego dnia egzekwować wszystkie niezmienniki bezpieczeństwa:

- autorytatywne mapowanie tożsamości (`env` z konfiguracji endpointu),
- weryfikację integralności `contract_hash` i niezmiennych destynacji,
- fail-closed rezerwację budżetu oraz semantykę idempotencji `outcome_unknown` z TTL 24 h,
- pełny audyt P0 i metryki Prometheus.

Należy rozstrzygnąć, czy w fazie P0 warstwa Gateway powinna działać jako **wbudowany moduł inferencji** w procesie aplikacji (biblioteka `src/gateway/`), czy jako **osobny, sieciowo wydzielony serwis AI Gateway**.

---

## 2. Rozważane opcje

### Opcja A: Wbudowany moduł inferencji (`src/gateway/`) — decyzja P0

Warstwa Gateway jest pakietem Python uruchamianym w procesie usługi aplikacyjnej. Granice logiczne (tożsamość, kontrakt, idempotencja, budżet, routing, audyt, adapter dostawcy) są utrzymywane jako ściśle wydzielony moduł bez bezpośredniego dostępu kodu biznesowego do SDK dostawcy LLM.

**Zalety:**
- Minimalne opóźnienie sieciowe (brak dodatkowego hopu HTTP/gRPC przed wywołaniem LLM).
- Prostsze wdrożenie i debugowanie w fazie pilotażu P0 (jeden artefakt wdrożeniowy, jedna ścieżka testów CI i akceptacji 14A/14B).
- Brak ryzyka rozbieżności polityki retry i timeoutów między dwiema warstwami sieciowymi (jeden `limits.max_total_deadline_ms`).
- Łatwe wymuszenie niezmienności kontraktu przez CI (`src/gateway/contract.py` + `scripts/verify_contract_hash.mjs`).

**Wady / ryzyka:**
- Poświadczenia dostawcy LLM znajdują się w pamięci procesu aplikacji (ograniczone przez minimalne uprawnienia i brak logowania sekretów).
- W przypadku wielu aplikacji w różnych językach programowania konieczne byłoby powielenie logiki bramek — problem ten nie występuje dla jednego agenta P0.
- Trudniejsze wymuszenie twardego limitu sieciowego (egress firewall) na poziomie pojedynczego modułu w porównaniu z osobnym serwisem proxy.

### Opcja B: Wydzielony serwis AI Gateway

Gateway działa jako autonomiczny mikroserwis / proxy HTTP z własnym magazynem sekretów, osobnym procesem, osobnym pipeline wdrożeniowym i własnym budżetem SLO.

**Zalety:**
- Fizyczna separacja sekretów dostawców LLM od usług konsumenckich.
- Centralny punkt egzekwowania budżetów, audytu i egress polityki dla wielu języków i wielu zespołów.
- Niezależne skalowanie warstwy Gateway i izolacja awarii.

**Wady / ryzyka:**
- Dodatkowy narzut operacyjny w P0 (HA, autoskalowanie, mTLS, circuit breaker, kaskadowe timeouty, oddzielne monitorowanie i dyżury on-call).
- Złożoność obsługi `outcome_unknown` na dodatkowej granicy sieciowej (klient ↔ Gateway ↔ dostawca).
- Wydłużenie czasu dostarczenia pilota P0 bez proporcjonalnej wartości przy jednym agencie i jednym tenancie.

---

## 3. Decyzja

Dla fazy P0 wybieramy **Opcję A — wbudowany moduł inferencji (`src/gateway/`)** z architekturą gotową do późniejszej ekstrakcji do Opcji B.

Warunki architektoniczne zabezpieczające możliwość bezbolesnego przejścia na Opcję B:
1. Kod biznesowy agentów **nigdy** nie importuje bezpośrednio SDK dostawcy LLM; jedynym interfejsem jest kontrakt modułu `gateway`.
2. Wszystkie dane wejściowe bramek (tożsamość, `contract_hash`, `Idempotency-Key`, rezerwacje budżetu, wpisy w `gateway/*.yaml` i `destinations/*.yaml`) są serializowalne i niezależne od stanu globalnego procesu.
3. Semantyka błędów HTTP (`401`, `403`, `409`, `422`, `429`, `502`, `503`, `504`), kod `credential_revoked_or_expired` oraz rekord audytu P0 pozostają identyczne po wydzieleniu serwisu.
4. `scripts/verify_contract_hash.mjs` od początku potwierdza niezależność formatu kontraktu od runtime Python.

---

## 4. Kryteria ponownego otwarcia decyzji (wyzwalacze migracji do Opcji B)

Decyzja zostanie ponownie otwarta w kierunku wydzielonego serwisu AI Gateway, gdy zajdzie **co najmniej jeden** z poniższych warunków:
- więcej niż **1 niezależny zespół** lub **≥ 2 języki programowania** wywołują modele LLM,
- liczba produkcyjnych agentów przekroczy **3**,
- wymóg compliance/bezpieczeństwa nakaże **fizyczną separację** sekretów dostawców LLM lub centralny egress proxy od procesów aplikacyjnych,
- pojawi się potrzeba współdzielonego globalnego limitera RPM/TPM oraz globalnych budżetów cross-service w czasie rzeczywistym.
