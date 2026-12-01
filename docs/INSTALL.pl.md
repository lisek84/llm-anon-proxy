# Instalacja

[English](INSTALL.md) · **Polski**

Dwa sposoby uruchomienia: **Docker** (gotowiec, najlepszy na maszynie z Dockerem)
lub **natywnie** (tak działa WSL, bo Dockera tam nie ma). Wybierz jeden. Nic tutaj
nie uruchamia usługi publicznej — proxy nasłuchuje wyłącznie na `127.0.0.1`.

## Docker (gotowiec)

Na maszynie z Dockerem całe środowisko podnosi się jedną komendą, a cały stan
zapisywany jest obok pliku compose.

```bash
git clone https://github.com/lisek84/llm-anon-proxy.git ~/llm-anon-proxy && cd ~/llm-anon-proxy
cp dictionary.example.yaml dictionary.yaml     # potem uzupełnij SWOIMI wartościami

# Kontener działa jako DEDYKOWANY UID (991), celowo NIE Twój użytkownik — to ten
# osobny właściciel powstrzymuje agenta Claude Code (działającego jako Ty) od
# odczytu vaulta ORAZ słownika (zawiera Twoje prawdziwe wartości). NIE mapuj
# kontenera na $(id -u) — to znosi izolację.

# 1) Upewnij się, że 991 nie należy już do użytkownika agenta; jeśli tak — wybierz
#    inny wolny UID i użyj go wszędzie poniżej oraz jako ANONPROXY_UID/ANONPROXY_GID.
getent passwd 991    # BRAK wyniku = UID 991 jest wolny (obejmuje też LDAP/NSS)
id 991               # "no such user" to WŁAŚCIWY, oczekiwany wynik — 991 nieużywany.
                     #  (`id -u` pokazuje TWÓJ uid; musi być inny niż 991.)

# 2) Zabezpiecz słownik (oryginały) i utwórz katalog vaulta, oba jako 991.
#    Słownik edytuj potem przez:  sudo -e dictionary.yaml
sudo chown 991:991 dictionary.yaml && sudo chmod 600 dictionary.yaml
# WYMAGANE — nie pomijaj. ./data MUSI istnieć i należeć do 991 PRZED `docker compose
# up`. Inaczej Compose utworzy je jako root, proxy (UID 991) nie otworzy vaulta, a
# kontener wpadnie w restart-loop ("unable to open database file").
sudo install -d -o 991 -g 991 -m 0700 data
sudo chown -R 991:991 data        # jeśli data/ już istnieje, napraw też pliki w środku

# Docker gada z gniazdem roota, więc `docker` wymaga roota. Albo poprzedź każdą komendę
# docker przez sudo, albo dodaj się raz do grupy docker (odpowiednik roota, ok na
# własnej maszynie):  sudo usermod -aG docker $USER && newgrp docker
docker compose up -d                           # buduje + startuje proxy (słownik + regex)
```

Z lokalną warstwą LLM (pobiera model; domyślnie na **GPU NVIDIA**, wymaga NVIDIA
Container Toolkit):

```bash
ANONPROXY_LLM=true docker compose --profile llm up -d
# Brak GPU? dodaj override CPU:
# ANONPROXY_LLM=true docker compose -f docker-compose.yml -f docker-compose.cpu.yml --profile llm up -d
```

Następnie w konsoli roboczej:

```bash
./claude_anon          # lub: export ANTHROPIC_BASE_URL=http://127.0.0.1:8787 && claude
```

* Proxy publikowane jest wyłącznie na `127.0.0.1:8787`. Dashboard: `http://127.0.0.1:8787/ui`.
* **Ustawienia przez `.env`** (opcjonalnie): `cp .env.example .env`, potem odkomentuj
  dowolne `ANONPROXY_*` z tego manuala. `docker compose up -d` wstrzykuje cały plik do
  kontenera (patrz `env_file` w `docker-compose.yml`), więc nie jesteś ograniczony do
  kilku wstępnie podpiętych zmiennych i nie musisz niczego eksportować w linii poleceń.
  Twój `.env` jest w `.gitignore`; `.env.example` to szablon w repo.
* Stan (vault, klucz, logi rotacji + audytu) zapisywany jest do **`./data`** obok
  `docker-compose.yml`; słownik montowany jest tylko do odczytu z `./dictionary.yaml`.
* Podgląd logów z kontenera:
  `docker compose exec proxy python -m anonproxy.rotate` (oraz `… anonproxy.audit`).
* Pokaż prawdziwe wartości w dashboardzie: `ANONPROXY_UI_SHOW_ORIGINALS=true docker compose up -d`.
* Pokazuj każde trafienie przy każdym żądaniu (nie tylko przy pierwszym): `ANONPROXY_UI_VERBOSE=true docker compose up -d`.
* Zatrzymanie: `docker compose down` (dodaj `--profile llm`, jeśli uruchamiałeś warstwę LLM).
* Uwaga o izolacji: `./data` na hoście zawiera vault do deanonimizacji
  (`mappings.db`, `secret.key`). Kontener działa jako dedykowany UID (991), a
  katalog ma 0700 — więc agent Claude Code, działający jako *Twój* użytkownik, go
  nie odczyta. To działa tylko, jeśli tak zostawisz: nie rób `chown ./data` na
  siebie i nie ustawiaj `ANONPROXY_UID=$(id -u)`. Mocniejszą granicą jest
  uruchomienie proxy w **innej dystrybucji WSL / użytkowniku / hoście** niż Claude
  Code. Słownik (`./dictionary.yaml`) też zawiera Twoje prawdziwe wartości —
  trzymaj go nieczytelnym dla użytkownika agenta, jeśli to dla Ciebie istotne.
  Zobacz [THREAT-MODEL.pl.md](THREAT-MODEL.pl.md).

Reszta tej strony to ścieżka **natywna** (bez Dockera).

## 1. Proxy (natywnie)

```bash
git clone https://github.com/lisek84/llm-anon-proxy.git ~/llm-anon-proxy && cd ~/llm-anon-proxy
bash scripts/setup-proxy.sh        # venv + zależności + dictionary.yaml do edycji
```

Albo ręcznie:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp dictionary.example.yaml dictionary.yaml && chmod 600 dictionary.yaml
```

Potem uzupełnij `dictionary.yaml` — zobacz [USAGE.pl.md](USAGE.pl.md). Możesz
zasiać go z lokalnych plików:

```bash
python -m anonproxy.gendict auto                                         # przeskanuj maszynę
cat /etc/hosts | python -m anonproxy.gendict ips --merge dictionary.yaml  # albo wrzuć konkrety
# przejrzyj potem dictionary.yaml — wypisuje tylko identyfikatory, nigdy sekrety
```

Warstwy regex + słownik działają samodzielnie. Warstwa Ollama poniżej jest
potrzebna tylko do wyłapywania nazw *kontekstowych* (nagie nazwy hostów, nazwy
organizacji/osób w tekście).

## 2. Ollama (opcjonalna warstwa kontekstowa)

Domyślny model: **`qwen3.5:4b`** — w lokalnym benchmarku wyłapał każdą encję
kontekstową z zerem fałszywych trafień, przy medianie ~0,55 s na wywołanie na GPU
8 GB. Model 9 B był wolniejszy bez zysku.

### Wariant A — Docker

Jeśli wdrożyłeś przez Docker powyżej, po prostu dodaj profil LLM — Ollama działa
jako usługa, a proxy łączy się z nią automatycznie:

```bash
ANONPROXY_LLM=true docker compose --profile llm up -d          # GPU NVIDIA
```

Używa GPU NVIDIA (wymaga NVIDIA Container Toolkit). Brak GPU? dodaj plik override
CPU:

```bash
ANONPROXY_LLM=true docker compose -f docker-compose.yml -f docker-compose.cpu.yml --profile llm up -d
```

Zmień model przez `ANONPROXY_OLLAMA_MODEL=qwen3.5:9b`.

**Masz już Ollamę natywnie na hoście** (np. w WSL, z pobranym modelem)? Nie
uruchamiaj dołączonego kontenera — wejdź w sieć hosta, żeby proxy sięgnęło do
Ollamy hosta na `127.0.0.1:11434` (bez `--profile llm`):

```bash
ANONPROXY_LLM=true docker compose -f docker-compose.yml -f docker-compose.hostollama.yml up -d
```

(Zweryfikowane na WSL: warstwa LLM w kontenerze sięga loopback-owej Ollamy hosta;
proxy nadal słucha tylko na `127.0.0.1:8787`.)

### Wariant B — Natywnie (WSL / Linux, bez Dockera) — tak jest tutaj

Instaluje Ollamę jako usługę i pobiera model.

```bash
bash scripts/install-ollama-wsl.sh
```

* Używa oficjalnego instalatora (sam woła `sudo`).
* Działa z systemd lub bez; bez niego startuje `ollama serve` w tle
  (`/tmp/ollama.log`).
* `goose` (agent) **nie** jest wymagany — używany jest tylko zwykły model czatowy.

### Włącz warstwę w proxy

```bash
export ANONPROXY_LLM=true
export ANONPROXY_OLLAMA_MODEL=qwen3.5:4b     # opcjonalnie; to wartość domyślna
python -m anonproxy
```

Gdy warstwa jest włączona, a Ollama nieosiągalna, żądania są **blokowane**
(fail-closed) zamiast wysyłane połowicznie zanonimizowane. Ustaw
`ANONPROXY_LLM_FAIL_CLOSED=false`, by zamiast tego zejść do słownik+regex.

## 3. Odizoluj proxy od agenta (wymagane do realnego użycia)

Pliki proxy to kompletny oracle do deanonimizacji; agent Claude Code nie może móc
ich odczytać. Uruchom proxy jako **dedykowanego użytkownika** (albo w kontenerze /
dystrybucji WSL / na innym hoście). Pomocnik (najpierw przejrzyj; używa sudo, nic
nie uruchamia):

```bash
sudo bash scripts/setup-isolated-user.sh     # tworzy użytkownika 'anonproxy' w /opt/anonproxy
```

Potem wymuś to przy starcie:

```bash
export ANONPROXY_CLIENT_USER=$USER     # użytkownik uruchamiający Claude Code
export ANONPROXY_ISOLATION=enforce     # odmów startu, jeśli brak izolacji
```

Pełne uzasadnienie i słabsze/mocniejsze opcje: [THREAT-MODEL.pl.md](THREAT-MODEL.pl.md).

## Skieruj Claude Code na proxy

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
claude
```

## Użycie zdalne — szyfruj połączenie (TLS)

Proxy domyślnie serwuje **gołe HTTP**, co jest OK tylko na `127.0.0.1`. Jeśli
uruchamiasz je na jednej maszynie i kierujesz na nie inne hosty
(`ANTHROPIC_BASE_URL=…`), ruch — w tym Twoje prawdziwe dane w drodze powrotnej —
nie może iść po sieci nieszyfrowany. Trzy opcje:

**1. Wbudowany TLS self-signed** (najszybciej):

```bash
ANONPROXY_TLS=true ANONPROXY_HOST=0.0.0.0 ANONPROXY_TLS_SAN=proxy.mojlan \
  ANONPROXY_TOKEN=$(openssl rand -hex 24) python -m anonproxy
```

Generuje `data/tls-cert.pem` / `tls-key.pem` (reużywane po restarcie). Klienci
używają `https://`. Claude Code (Node) odrzuca niezaufany cert, więc na każdym
kliencie wskaż Node na ten cert:

```bash
export NODE_EXTRA_CA_CERTS=/ścieżka/do/tls-cert.pem
export ANTHROPIC_BASE_URL=https://proxy.mojlan:8787/<token>
claude
```

**2. Własny cert** (wewnętrzne CA lub Let's Encrypt): ustaw zamiast tego
`ANONPROXY_TLS_CERT` i `ANONPROXY_TLS_KEY` — wtedy klienci nie potrzebują
`NODE_EXTRA_CA_CERTS`. Do komercyjnego certu ani Let's Encrypt **nie** jest
potrzebne reverse proxy — wskaż te dwie zmienne na `fullchain.pem` / `privkey.pem`
i uvicorn serwuje TLS bezpośrednio. Uwaga: cert Let's Encrypt wygasa co ~90 dni,
a uvicorn czyta cert tylko przy starcie — **nie** przeładowuje go w locie. Dlatego
po `certbot renew` musisz zrestartować proxy (np. `--deploy-hook` certbota
uruchamiający `systemctl restart anonproxy` / `docker compose restart`), bo inaczej
serwowany cert się zestarzeje. Jeśli nie chcesz tego pilnować, użyj opcji 3.

**3. Terminacja TLS na reverse proxy** (zalecane produkcyjnie): uruchom to proxy
na loopbacku, a przed nim postaw nginx / haproxy / Caddy z prawdziwym
certyfikatem, przekazując do `127.0.0.1:8787`. Front proxy sam zajmuje się
odnawianiem certu i jego hot-reloadem. Przykład nginx:

```nginx
server {
    listen 443 ssl;
    server_name proxy.mojlan;
    ssl_certificate     /etc/letsencrypt/live/proxy.mojlan/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/proxy.mojlan/privkey.pem;
    location / { proxy_pass http://127.0.0.1:8787; proxy_buffering off; }
}
```

W każdym wariancie zdalnym ustaw też `ANONPROXY_TOKEN` (sekret w prefiksie ścieżki)
i regułę firewalla — proxy nie ma własnego uwierzytelniania per-użytkownik. I
pamiętaj, że zasada izolacji nadal obowiązuje: maszyna z proxy trzyma vault, więc
`data/` ma być nieczytelne dla kogokolwiek, kto mógłby sięgnąć też do plików
Claude Code.

## Weryfikacja

```bash
curl -s http://127.0.0.1:8787/health          # {"status":"ok"}
python -m pytest -q                            # 65 przechodzących
python scripts/dev/bench_llm.py qwen3.5:4b     # wynik warstwy LLM (wymaga Ollamy)
```
