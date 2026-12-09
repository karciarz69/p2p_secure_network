# Raport wyników eksperymentalnych P2P Zero Trust

## 1. Koszt zagadki Proof-of-Work (SHA-256)
| Trudność [bity] | Średnia liczba prób | Średni czas [ms] |
| :---: | :---: | :---: |
| 8 | 247 | 0,13 |
| 10 | 1008 | 0,47 |
| 12 | 3166 | 1,48 |
| 14 | 11363 | 5,26 |
| 16 | 80015 | 37,94 |
| 18 | 313653 | 134,63 |
| 20 | 615497 | 264,13 |

## 2. Narzut wydajnościowy warstw ochrony (plik 2 MB)
| Etap | Średni czas [ms] |
| :--- | :---: |
| Indeksowanie SHA-256 | 37,17 |
| Transfer TCP + Ed25519 + SHA-256 | 163,46 |
| Walidacja Magic Bytes | 0,88 |
| Skaner sygnaturowy | 1,36 |
| Pełny potok Zero Trust | 165,69 |

## 3. Izolacja agresorów (scenariusze 10% / 20% / 30%)
| Udział agresorów | Agresorzy / Wszystkie | Średni czas izolacji [ms] | Pełna izolacja [ms] | Skuteczność izolacji [%] | Blokady przed pobraniem [%] | Fałszywe bany |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 10% | 1/10 | 22,4 | 22,9 | 100,0% | 88,9% | 0 |
| 20% | 2/10 | 9,4 | 12,5 | 100,0% | 87,5% | 0 |
| 30% | 3/10 | 70,8 | 76,4 | 100,0% | 85,7% | 0 |

## 4. Analiza logów z klastra Docker + ClamAV
- Liczba węzłów: **12** (uczciwe: 10, agresorzy: 2)
- Średni czas PoW (12 bitów) przy starcie kontenera: **1,26 ms**
- Wykrycia lokalne (ClamAV / MagicBytes): **2**
- Odebrane alerty `MALWARE_ALERT`: **18**
- Blokady przed pobraniem (czarna lista): **27**
- Łączna liczba banów `PEER_BANNED`: **20**

| Agresor | Pierwszy ban [ms] | Pełna izolacja [ms] | Liczba banujących węzłów |
| :--- | :---: | :---: | :---: |
| node-evil-1 | 57 | 4155 | 10 |
| node-evil-2 | 0 | 1 | 10 |
