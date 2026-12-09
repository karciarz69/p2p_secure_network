# P2P Zero Trust Secure Network

> **Projekt inżynierski:** *„Projekt i implementacja elementów sieci peer-to-peer z mechanizmami ochrony przed złośliwym oprogramowaniem”*

Zdecentralizowany prototyp sieci peer-to-peer (P2P) do wymiany plików, zaprojektowany w architekturze **Zero Trust** w oparciu o **.NET 11 (C#)**. System realizuje uwierzytelnianie kryptograficzne węzłów, odporność na ataki Sybil, weryfikację integralności transferu blokowego, trójwarstwową ochronę przed złośliwym oprogramowaniem (w tym integrację z demonem **ClamAV**) oraz rozproszony mechanizm reputacji przechodniej automatycznie izolujący agresorów.

---

## Kluczowe mechanizmy bezpieczeństwa

- **Tożsamość kryptograficzna i anty-Sybil:** każdy węzeł generuje parę kluczy **Ed25519** (BouncyCastle), wyznacza identyfikator `peer_id` oraz rozwiązuje zagadkę **Proof-of-Work (SHA-256)** o konfigurowalnej liczbie wiodących bitów zerowych (domyślnie `12`). Każda ramka protokołu TCP jest podpisywana i weryfikowana przed przetworzeniem.
- **Warstwa transportowa i topologia:** własny protokół binarnego ramkowania TCP (prefiks długości 4 B Big-Endian, limit ramki 1 MB), odkrywanie sąsiadów w modelu *gossip* (`PEER_LIST`), utrzymywanie połączeń (`HEARTBEAT`) oraz symetryczne rozwiązywanie kolizji jednoczesnych połączeń.
- **Integralność i odporność na *chunk poisoning*:** pliki są dzielone na bloki **256 KB**, opisywane manifestem ze skrótami SHA-256 każdego bloku oraz całego pliku. Pobierane dane trafiają wyłącznie do izolowanego katalogu `quarantine/` i dopiero po przejściu wszystkich etapów ochrony są przenoszone do `verified/`.
- **Trójwarstwowa detekcja złośliwego oprogramowania:**
  1. **Globalna czarna lista SHA-256** – odrzucanie ofert i pobierania przed transmisją ładunku oraz natychmiastowa kara dla nadawcy oferującego zablokowany plik.
  2. **Walidacja *Magic Bytes*** – wykrywanie podszywania się pod rozszerzenie (np. plik wykonywalny PE `MZ` zamaskowany jako `.pdf`).
  3. **Skanowanie antywirusowe** – strumieniowe skanowanie przez demona **ClamAV** (`zINSTREAM` TCP/3310) oraz lokalny skaner sygnaturowy (m.in. wektor testowy EICAR).
- **Propagacja ostrzeżeń i reputacja przechodnia:** wykrycie zagrożenia skutkuje usunięciem pliku z kwarantanny, wpisem na czarną listę i rozesłaniem podpisanego komunikatu `MALWARE_ALERT`. Moduł reputacji utrzymuje oceny $R(p) \in [-1, 1]$ z okresową synchronizacją `REPUTATION_SYNC`; przekroczenie progu $\theta_{\text{ban}} = -0{,}50$ powoduje natychmiastowe zerwanie połączenia TCP (`PEER_BANNED`) i odrzucanie kolejnych prób połączenia.

---

## Architektura rozwiązania

```mermaid
flowchart TB
    subgraph Core["src/p2p_core (Rdzeń Zero Trust)"]
        direction LR
        Crypto["crypto<br/>node_identity, proof_of_work,<br/>signature_verifier"]
        Proto["protocol<br/>frame_codec, message_envelope,<br/>message_type, payloads"]
        Net["network<br/>p2p_node_server,<br/>peer_connection"]
        Store["storage<br/>file_chunker, file_manifest,<br/>file_transfer_service, storage_manager"]
        Sec["security<br/>security_service, blacklist_store,<br/>magic_bytes_validator, clamav_scanner,<br/>local_signature_scanner"]
        Rep["reputation<br/>reputation_service,<br/>reputation_store, reputation_config"]
        Tel["telemetry<br/>experiment_logger (csv_event_logger)"]
    end

    Node["src/p2p_node<br/>Aplikacja węzła (CLI / Headless / Docker)"]
    Analytics["src/p2p_analytics<br/>Benchmarki, analiza logów CSV, ScottPlot"]
    Tests["tests/p2p_tests<br/>Testy xUnit v3 (17/17)"]
    ClamAV[("ClamAV Daemon<br/>TCP :3310 (zINSTREAM)")]

    Node --> Core
    Analytics --> Core
    Tests --> Core
    Sec -. "TCP zINSTREAM" .-> ClamAV