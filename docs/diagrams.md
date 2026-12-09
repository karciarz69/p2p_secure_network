# Diagramy architektury i protokołów P2P Zero Trust

## 1. Architektura warstwowa węzła P2P

```mermaid
flowchart TB
    subgraph App["Warstwa aplikacji (p2p_node)"]
        CLI["CLI / Tryb Headless / Auto"]
        Logger["csv_event_logger<br/>(telemetria CSV)"]
    end

    subgraph SecurityLayer["Warstwa ochrony i reputacji"]
        SecSvc["security_service"]
        RepSvc["reputation_service"]
        RepStore[("reputation_store<br/>R(p) w [-1, 1], ban <= -0.50")]
        BL[("blacklist_store<br/>Skróty SHA-256")]
        Magic["magic_bytes_validator"]
        LocalAV["local_signature_scanner"]
        ClamClient["clamav_scanner"]
    end

    subgraph TransferLayer["Warstwa transferu i danych"]
        FTS["file_transfer_service<br/>(bloki 256 KB, SHA-256)"]
        Storage["storage_manager"]
        Quarantine[("quarantine/")]
        Verified[("verified/")]
    end

    subgraph NetLayer["Warstwa sieciowa i kryptograficzna"]
        Server["p2p_node_server<br/>(TCP, Gossip, Heartbeat)"]
        Codec["frame_codec<br/>(4 B Big-Endian + JSON, max 1 MB)"]
        Crypto["node_identity + proof_of_work<br/>+ signature_verifier (Ed25519)"]
    end

    ClamDaemon[("ClamAV Daemon<br/>TCP :3310")]

    CLI --> SecSvc
    CLI --> FTS
    CLI --> Server
    SecSvc --> BL
    SecSvc --> Magic
    SecSvc --> LocalAV
    SecSvc --> ClamClient
    ClamClient -. "zINSTREAM" .-> ClamDaemon
    SecSvc --> FTS
    SecSvc --> Storage
    RepSvc --> RepStore
    RepSvc --> Server
    SecSvc -. "on_malware_detected /<br/>on_malware_alert_received" .-> RepSvc
    FTS -. "on_valid_chunk /<br/>on_corrupted_chunk /<br/>on_offer_blocked" .-> RepSvc
    FTS --> Storage
    Storage --> Quarantine
    Storage --> Verified
    FTS --> Server
    Server --> Codec
    Server --> Crypto
    SecSvc -. "zdarzenia" .-> Logger
    RepSvc -. "zdarzenia" .-> Logger
    FTS -. "zdarzenia" .-> Logger
```

---

## 2. Sekwencja uwierzytelniania połączenia (Handshake Zero Trust)

```mermaid
sequenceDiagram
    autonumber
    participant A as Węzeł A (inicjator)
    participant B as Węzeł B (serwer TCP)

    Note over A,B: Start węzłów: generowanie klucza Ed25519 + rozwiązanie PoW (SHA-256, d=12 bitów)

    A->>B: Połączenie TCP (TcpClient.ConnectAsync)
    A->>B: Ramka HELLO (public_key, listen_host:port, pow_nonce, podpis Ed25519)

    Note over B: 1. Weryfikacja podpisu Ed25519 i zgodności peer_id<br/>2. Sprawdzenie listy banów (is_peer_banned)<br/>3. Weryfikacja Proof-of-Work (d wiodących zer)

    alt Dowolna weryfikacja nieudana
        B--xA: Natychmiastowe zerwanie połączenia TCP<br/>(inkrementacja licznika odrzuceń)
    else Weryfikacja pozytywna
        B->>A: Ramka HELLO (public_key, listen_host:port, pow_nonce, podpis Ed25519)
        Note over A: Analogiczna weryfikacja Ed25519, banów i PoW
        Note over A,B: Symetryczne rozwiązywanie kolizji połączeń<br/>(register_connection)
        B->>A: PEER_LIST (odkrywanie sąsiadów - gossip)
        A->>B: PEER_LIST
        loop Co każdą ramkę w sesji
            A->>B: Dowolna ramka (FILE_OFFER / CHUNK_REQ / MALWARE_ALERT / ...)
            Note over B: Sprawdzenie is_peer_banned oraz podpisu Ed25519 ramki
        end
    end
```

---

## 3. Trójwarstwowy potok ochrony plików (Zero Trust Pipeline)

```mermaid
flowchart TD
    Start(["Odebranie oferty FILE_OFFER<br/>lub żądanie pobrania pliku"]) --> L1{"Warstwa 1:<br/>Czy SHA-256 jest na<br/>czarnej liście?"}

    L1 -- "TAK" --> BlockPre["BLOKADA PRZED POBRANIEM<br/>(BLOCKED_BLACKLIST)<br/>Brak transferu danych + kara dla nadawcy"]
    L1 -- "NIE" --> Download["Pobieranie bloków 256 KB<br/>(CHUNK_REQ / CHUNK_DATA)"]

    Download --> ChunkHash{"Weryfikacja SHA-256<br/>pojedynczego bloku"}
    ChunkHash -- "NIEZGODNY<br/>(chunk poisoning)" --> PenalizeChunk["Odrzucenie bloku<br/>Kara reputacyjna (-0,40)<br/>Próba pobrania od innego dostawcy"]
    PenalizeChunk --> Download

    ChunkHash -- "ZGODNY" --> RewardChunk["Nagroda reputacyjna (+0,05)"]
    RewardChunk --> AllChunks{"Czy pobrano wszystkie bloki<br/>i zgadza się SHA-256 pliku?"}
    AllChunks -- "NIE" --> Download
    AllChunks -- "TAK" --> Quarantine["Zapis pliku w katalogu<br/>quarantine/"]

    Quarantine --> L2{"Warstwa 2:<br/>Walidacja Magic Bytes<br/>(np. MZ jako .pdf)"}
    L2 -- "FAŁSZ" --> Threat["WYKRYTO ZAGROŻENIE<br/>Usunięcie pliku z quarantine/<br/>Wpis do blacklist_store"]

    L2 -- "PRAWDA" --> L3{"Warstwa 3:<br/>ClamAV (zINSTREAM)<br/>+ skaner sygnaturowy"}
    L3 -- "ZAINFEKOWANY" --> Threat
    L3 -- "BŁĄD (tryb --require-clamav)" --> FailClosed["Odrzucenie fail-closed (SCAN_ERROR)<br/>Usunięcie z quarantine/"]

    L3 -- "CZYSTY" --> Promote["Przeniesienie do verified/<br/>(status: CLEAN)"]

    Threat --> Alert["Kara bezpośrednia (-1,00) i ban<br/>Rozesłanie podpisanego MALWARE_ALERT"]
```

---

## 4. Propagacja `MALWARE_ALERT`, reputacja przechodnia i izolacja agresora

```mermaid
sequenceDiagram
    autonumber
    participant Evil as Agresor (node-evil-1)
    participant H1 as Węzeł uczciwy #1 (detektor)
    participant H2 as Węzeł uczciwy #2..N
    participant Evil2 as Agresor #2 (node-evil-2)

    Evil->>H1: FILE_OFFER (próbka malware, nieznany SHA-256)
    Evil->>H2: FILE_OFFER (próbka malware)
    H1->>Evil: CHUNK_REQ
    Evil->>H1: CHUNK_DATA (zapis w quarantine/)

    Note over H1: Wykrycie zagrożenia (ClamAV lub Magic Bytes)<br/>Usunięcie pliku + wpis SHA-256 na czarną listę<br/>Kara bezpośrednia: R(Evil) = -1,00 <= -0,50

    H1--xEvil: PEER_BANNED (natychmiastowe zerwanie TCP)
    H1->>H2: MALWARE_ALERT (file_sha256, suspect_peer_id, reason, podpis Ed25519)

    Note over H2: 1. Dodanie SHA-256 do lokalnej czarnej listy<br/>2. Retransmisja (relay) MALWARE_ALERT do pozostałych sąsiadów<br/>3. Aktualizacja reputacji przechodniej R(Evil) opinią -1,00<br/>4. Przekroczenie progu ban_threshold = -0,50

    H2--xEvil: PEER_BANNED (izolacja w całej sieci, bez pobierania ładunku)

    Note over Evil2,H2: Drugi atak: dystrybucja znanej próbki z czarnej listy
    Evil2->>H2: FILE_OFFER (SHA-256 obecny w blacklist_store)
    Note over H2: Natychmiastowa blokada oferty (OFFER_BLOCKED_BLACKLIST)<br/>Kara bezpośrednia: R(Evil2) = -1,00
    H2--xEvil2: PEER_BANNED w 0–1 ms (bez transferu żadnego bloku)
```