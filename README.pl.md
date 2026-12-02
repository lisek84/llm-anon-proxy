# llm-anon-proxy

[English](README.md) · **Polski**

> Trzymaj swoje prywatne dane z dala od ruchu API Claude Code — zamień adresy IP,
> domeny, nazwy hostów i sekrety na odwracalne zamienniki, zanim żądanie opuści
> maszynę, i przywróć je w odpowiedzi.

Lokalne proxy, które stoi między Claude Code a API Anthropic i nie wypuszcza
Twoich danych na zewnątrz. Podmienia Twoje prywatne wartości (domeny, IP, nazwy
hostów, poświadczenia, tokeny…) na deterministyczne zamienniki **zanim** cokolwiek
opuści maszynę, a w odpowiedzi przywraca prawdziwe wartości — również wewnątrz
argumentów `tool_use` — więc komendy nadal działają na Twoich prawdziwych hostach.

```
ty / ssh / pliki ─► Claude Code ─► [to proxy] ─► api.anthropic.com
                                       │  example.com      → aqurel-vous.example
                                       │  185.12.34.56      → 198.18.x.x
                                       │  Sup3rS3cret!      → [CRED_XXXXXXXXXX]
                                       ▼
                        przywraca prawdziwe wartości w drodze powrotnej
```

To **warstwa redukująca ryzyko, a nie gwarancja**. Zaszyfrowanych bloków, danych
wyliczonych z wartości (hashe, base64) ani kontekstu („tabela wypłat twórców") nie
da się usunąć przez podmianę. Rób, co się da, i prowadź rejestr rotacji.

## ⚠️ Nie uruchamiaj proxy tam, gdzie działa Claude Code

Pliki proxy — `data/mappings.db` (pełna tablica oryginał↔zamiennik),
`dictionary.yaml` oraz `data/secret.key` — to kompletny oracle do deanonimizacji.
Jeśli agent Claude Code działa jako **ten sam użytkownik systemu**, po prostu
odczyta je swoimi narzędziami plikowymi i odwróci wszystko; żaden kod nie
powstrzyma czytelnika o tym samym UID. **Uruchamiaj proxy jako inny użytkownik
systemu / w kontenerze / w osobnej dystrybucji WSL / na innym hoście**, żeby
Claude Code sięgał do niego wyłącznie przez port. Preflight przy starcie tego
pilnuje — zobacz **[docs/THREAT-MODEL.pl.md](docs/THREAT-MODEL.pl.md)**.

```bash
export ANONPROXY_CLIENT_USER=<użytkownik-uruchamiający-claude-code>
export ANONPROXY_ISOLATION=enforce      # odmów startu, jeśli brak izolacji
```

## Dlaczego proxy, a nie hooki

Proxy widzi całe żądanie: Twój prompt, pełną historię wiadomości, wejścia
`tool_use` i wyniki narzędzi oraz prompt systemowy. Hooki nie są w stanie
przepisać tego wszystkiego. Tutaj wszystko jest anonimizowane w drodze tam i
przywracane w drodze z powrotem.

## Dokumentacja

* **[docs/INSTALL.pl.md](docs/INSTALL.pl.md)** — instalacja przez Docker (gotowiec) i natywna, plus warstwa Ollama.
* **[docs/USAGE.pl.md](docs/USAGE.pl.md)** — codzienny workflow, słownik, konteksty,
  rejestr rotacji, weryfikacja, rozwiązywanie problemów.
* **[docs/THREAT-MODEL.pl.md](docs/THREAT-MODEL.pl.md)** — dlaczego proxy musi być
  odizolowane od agenta, jak je wdrożyć i przed czym nie chroni.

## Instalacja

**Docker (gotowiec)** — na maszynie z Dockerem jedna komenda podnosi całe
środowisko i zapisuje cały stan obok pliku compose:

```bash
git clone https://github.com/lisek84/llm-anon-proxy.git ~/llm-anon-proxy && cd ~/llm-anon-proxy
cp dictionary.example.yaml dictionary.yaml   # uzupełnij SWOIMI wartościami

getent passwd 991                            # BRAK wyniku = UID 991 jest wolny (obejmuje LDAP/NSS)
id 991                                        # "no such user" to WŁAŚCIWY wynik — 991 nieużywany
sudo chown 991:991 dictionary.yaml && sudo chmod 600 dictionary.yaml  # oryginały, nieczytelne dla agenta

# WYMAGANE — utwórz ./data sam, własność UID 991, PRZED kolejnym krokiem. Jeśli
# pominiesz, `docker compose up` utworzy ./data jako root, proxy (UID 991) nie zapisze
# vaulta i kontener wpadnie w restart-loop z błędem "unable to open database file".
sudo install -d -o 991 -g 991 -m 0700 data   # katalog vaulta jako UID proxy, nie Ty
sudo chown -R 991:991 data                   # napraw też pliki już w środku

# Docker gada z gniazdem należącym do roota, więc te komendy wymagają roota. Albo
# poprzedź komendy docker przez sudo, albo dodaj się raz do grupy docker (to
# odpowiednik roota, ok na własnej maszynie):  sudo usermod -aG docker $USER && newgrp docker
docker compose up -d                         # proxy (słownik + regex); dodaj: --profile llm dla Ollamy
./claude_anon                                # w konsoli roboczej
```

**Natywnie** (tak działa WSL — bez Dockera):

```bash
cd ~/llm-anon-proxy
bash scripts/setup-proxy.sh                  # venv + zależności + dictionary.yaml
```

Uzupełnij `dictionary.yaml` — Twoje domeny, hosty, IP, nazwy użytkowników,
nazwy firm/marek, wrażliwe ścieżki. To pierwsza, deterministyczna warstwa;
wpisanie domeny rejestrowalnej pokrywa też jej subdomeny. Identyfikatory możesz
zasiać z lokalnych plików:

```bash
cat /etc/hosts | python -m anonproxy.gendict ips --merge dictionary.yaml  # pipe-friendly
python -m anonproxy.gendict auto                                          # przeskanuj maszynę
```

## Uruchomienie

```bash
# terminal 1 — uruchom proxy (tylko loopback)
./start_proxy.sh

# terminal 2 — odpal Claude Code przez proxy
./claude_anon
```

`claude_anon` odmawia startu, jeśli proxy jest nieosiągalne, więc nigdy nie
uruchomisz Claude Code na prawdziwym API przez przypadek. Ręczny odpowiednik:

```bash
python -m anonproxy                                   # terminal 1
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787 && claude   # terminal 2
```

Twoje poświadczenia API przechodzą wprost do Anthropic i nigdy nie są logowane.

## Warstwy wykrywania

1. **Słownik** — Twoje dokładne wartości (deterministyczne, najwyższy priorytet).
2. **Regex** — IP (v4/v6), CIDR, MAC, e-maile, domeny, polskie identyfikatory
   (PESEL/NIP/REGON, walidowane sumą kontrolną), klucze/tokeny API (AWS, GitHub,
   Stripe, Slack, GitLab, Google, JWT), klucze prywatne PEM, hashe crypt/htpasswd
   oraz sekrety w postaci przypisań (`password:`, `PGPASSWORD=`, `mysql -p…`,
   `define('DB_PASSWORD', …)`, `requirepass`, DSN `user:pass@host`, `Bearer …`).
3. **Lokalny LLM (opcjonalny, domyślnie wyłączony)** — kontekstowe nazwy hostów /
   organizacji / osób, których regex nie złapie. Korzysta z Twojej lokalnej
   Ollamy (Docker lub natywnie — zobacz [docs/INSTALL.pl.md](docs/INSTALL.pl.md)):

   ```bash
   export ANONPROXY_LLM=true
   export ANONPROXY_OLLAMA_MODEL=qwen3.5:4b
   ```

   Domyślny model `qwen3.5:4b`: w lokalnym benchmarku (`scripts/dev/bench_llm.py`)
   wyłapał każdą encję kontekstową z zerem fałszywych trafień, przy medianie
   ~0,55 s na wywołanie na GPU 8 GB. Nazwy narzędzi, protokoły, wersje i
   identyfikatory CVE są filtrowane deterministycznie, więc model ich nie psuje.
   Gdy warstwa jest włączona, a Ollama nieosiągalna, żądania są **blokowane**
   zamiast wysyłane połowicznie zanonimizowane (ustaw
   `ANONPROXY_LLM_FAIL_CLOSED=false`, by to zmienić).

## Zamienniki (surogaty)

Deterministyczne (HMAC z lokalnym sekretem w `data/secret.key`, `0600`) i wolne
od kolizji — vault gwarantuje mapę odwrotną 1:1, więc przywrócona komenda nigdy
nie trafi na zły host. Zachowany jest kształt: publiczne IP →
`198.18.0.0/15`, prywatne IP pozostają prywatne, domeny zachowują pod-etykiety,
tokeny zachowują rozpoznawalny prefiks i klasę długości.

## Podgląd tego, co złapane

```bash
python -m anonproxy.audit         # każda złapana wartość: oryginał -> zamiennik, typ, gdzie
python -m anonproxy.preview < .env  # test na sucho offline — co BY opuściło maszynę
python -m anonproxy.rotate        # wartości o kształcie sekretów do rotacji
```

Proxy loguje też każde żądanie na żywo (`anonymized N … (M new)` w stronę API,
`restored N` z powrotem). Szczegóły: [docs/USAGE.pl.md](docs/USAGE.pl.md).

### Dashboard na żywo

Otwórz **`http://127.0.0.1:8787/ui`** w przeglądarce obok okna Claude Code —
kolorowy, automatycznie odświeżający się strumień tego, co proxy łapie podczas
pracy: typ encji, źródło, oryginał → zamiennik oraz liczniki. Bez logowania.

Domyślnie dashboard **maskuje** oryginały (typ, zamaskowany podgląd i pełny
zamiennik), więc widok HTTP nie jest oraclem do deanonimizacji — ważne, gdy proxy
jest odizolowane od agenta. Aby pokazać prawdziwe wartości (tylko loopback; agent
mógłby je wtedy też odczytać): `ANONPROXY_UI_SHOW_ORIGINALS=true`. Całkowicie
wyłącz UI przez `ANONPROXY_UI=false`.

**Zabezpieczenie do użycia zdalnego.** Dashboard jest domyślnie otwarty i
nieszyfrowany (OK obok okna roboczego, na loopbacku). Jeśli wystawiasz proxy poza
loopback, schowaj je za TLS (`ANONPROXY_TLS=true`, tak jak API) i dodaj login:

```bash
python -m anonproxy.uiauth add alice     # pyta o hasło; teraz /ui wymaga logowania
python -m anonproxy.uiauth list
python -m anonproxy.uiauth disable       # usuń wszystkich → dashboard znów otwarty
```

Dodanie pierwszego użytkownika automatycznie włącza HTTP Basic auth (hasła
trzymane jako hashe w `data/ui-users.json`). Używaj razem z TLS — Basic auth po
gołym HTTP wysyła hasło odwracalnie.

### Panel ustawień (`/ui/settings`)

Link **⚙ settings** na dashboardzie otwiera panel do zmiany większości opcji
`ANONPROXY_*` bez edycji `.env` — warstwy detekcji, przełączniki lokalnego LLM,
blokady fail-closed, opcje dashboardu — oraz do zarządzania użytkownikami. Zmiany
zapisują się do `data/settings.json` (`0600`, obok vaulta) i **nadpisują `.env`**;
większość działa od następnego żądania, bez restartu. Skasowanie tego pliku =
powrót do czystej konfiguracji ze środowiska. Proxy, które nigdy nie dotknie
panelu, działa dokładnie jak wcześniej.

Dwa celowe ograniczenia, oba dla bezpieczeństwa:

* **Zapis ustawień wymaga zalogowanego admina.** Agent Claude Code dzieli port
  loopback, więc otwarty panel sterowania pozwoliłby *jemu* przekonfigurować proxy
  tak, by samo się pokonało. Pierwszego admina zakładasz na hoście proxy —
  `python -m anonproxy.uiauth add <nazwa>` — resztą zarządzasz już z panelu.
* **Magazyn, izolacja i `UI_SHOW_ORIGINALS` są tylko z env** i pokazane jako
  read-only z wyjaśnieniem dlaczego. Webowy przełącznik „pokaż prawdziwe wartości"
  mógłby zostać kliknięty przez agenta i zamienić dashboard w wyrocznię
  de-anonimizacji, więc zostaje decyzją środowiskową. Opcje sieci/TLS też są
  widoczne, ale nadal ustawiane przez `.env` (wiążą się raz, przy starcie).

## Rejestr rotacji

Każda napotkana wartość o kształcie sekretu jest dopisywana do
`data/rotate.log.jsonl` (`0600`, tylko typ + zamaskowany podgląd + SHA-256, nigdy
pełna wartość):

* `intercepted` — podmienione przed wysłaniem; zrotuj profilaktycznie.
* `leaked` — znalezione w bajtach faktycznie wysłanych do API; **te zrotuj**.

```bash
python -m anonproxy.rotate
```

Dziennik audytu `data/audit.log.jsonl` (`0600`) zawiera prawdziwe pary
`oryginał -> zamiennik` — jest wrażliwy i nigdy nie jest udostępniany przez HTTP.

## Pokazanie co naprawdę wychodzi (demo)

Żeby pokazać publiczności dosłowne bajty lecące do Anthropica, wstaw małe
**[proof-proxy](proof-proxy/)** między to proxy a API: ustaw na nie
`ANONPROXY_UPSTREAM`, a ono zrzuci każde przekazane żądanie (i odpowiedź) do pliku,
po czym przekaże dalej. Z naszym proxy z przodu te zrzuty zawierają tylko surogaty
— namacalny dowód, że prawdziwe wartości nigdy nie opuściły maszyny. Zobacz
[proof-proxy/README.md](proof-proxy/README.md).

## Izolacja per klient

Ustaw `ANONPROXY_CONTEXT=client-x`, aby trzymać mapowania każdego projektu osobno
(to samo IP mapuje się na różne zamienniki w różnych kontekstach).

## Czyszczenie / rotacja vaulta

Mapowania są trwałe (ten sam oryginał → ten sam zamiennik w obrębie kontekstu).
Czyść je **między sesjami, nigdy w trakcie**:

```bash
python -m anonproxy.reset                 # zapomnij wszystkie mapowania (ten sam klucz)
python -m anonproxy.reset --context acme  # zapomnij tylko jeden kontekst
python -m anonproxy.reset --new-key       # też rotacja klucza → wszystkie nowe zamienniki
python -m anonproxy.reset --all --yes     # mapowania + klucz + logi, bez pytania
```

Zapomnienie przy tym samym kluczu odtwarza identyczne zamienniki (to sprzątanie);
`--new-key` to prawdziwa rotacja. `start_proxy.sh` może zrobić to przy starcie:

```bash
ANONPROXY_RESET=1       ./start_proxy.sh   # zapomnij mapowania
ANONPROXY_RESET=new-key ./start_proxy.sh   # zapomnij mapowania + rotacja klucza
ANONPROXY_RESET=all     ./start_proxy.sh   # mapowania + klucz + logi
```

Szczegóły i konsekwencje: [docs/USAGE.pl.md](docs/USAGE.pl.md).

## Konfiguracja (zmienne środowiskowe)

| Zmienna | Domyślnie | Znaczenie |
|---|---|---|
| `ANONPROXY_HOST` / `ANONPROXY_PORT` | `127.0.0.1` / `8787` | adres nasłuchu |
| `ANONPROXY_UPSTREAM` | `https://api.anthropic.com` | prawdziwe API |
| `ANONPROXY_CONTEXT` | `default` | identyfikator izolacji mapowań |
| `ANONPROXY_DICT` | `dictionary.yaml` | Twoje wartości |
| `ANONPROXY_SUBDOMAIN_POLICY` | `preserve` | `preserve` nazwy subdomen albo `mask` (ukryj) |
| `ANONPROXY_DETECT_PL_ID` | `true` | wykrywaj PESEL/NIP/REGON po sumie kontrolnej |
| `ANONPROXY_DETECT_PL_ID_BARE` | `false` | łap też gołe NIP (10)/REGON (9) (~9% FP) |
| `ANONPROXY_LLM` | `false` | włącz warstwę Ollama |
| `ANONPROXY_OLLAMA_MODEL` | `qwen3.5:4b` | id modelu |
| `ANONPROXY_DATA_DIR` | `./data` | baza, klucz, logi rotacji + audytu |
| `ANONPROXY_AUDIT` | `true` | zapisuj dziennik `oryginał -> zamiennik` |
| `ANONPROXY_ISOLATION` | `warn` | `warn` / `enforce` / `off` (zobacz THREAT-MODEL) |
| `ANONPROXY_CLIENT_USER` | _(nieustawione)_ | użytkownik OS uruchamiający Claude Code (preflight sprawdza, że nie czyta vaulta) |
| `ANONPROXY_CLIENT_UID` / `_GIDS` | _(nieustawione)_ | numeryczna tożsamość dla preflight w kontenerze (`id -u` / `id -G`) |
| `ANONPROXY_UI` | `true` | udostępnij dashboard na `/ui` |
| `ANONPROXY_UI_SHOW_ORIGINALS` | `false` | pokaż prawdziwe wartości w dashboardzie |
| `ANONPROXY_UI_VERBOSE` | `false` | pokazuj złapane wartości przy każdym żądaniu (raz na wartość), nie tylko za pierwszym razem — gadatliwe, ale widać że działa |
| `ANONPROXY_INJECT_HINT` | `false` | dokleja do promptu systemowego notkę, by model traktował identyfikatory wyglądające jak placeholdery jak prawdziwe i nie spekulował o anonimizacji |
| `ANONPROXY_RESET` | _(nieustawione)_ | tylko `start_proxy.sh`: `1` zapomnij mapowania · `new-key` też rotacja klucza · `all` + logi |
| `ANONPROXY_BLOCK_UNSCANNABLE` | `false` | blokuj (503) żądania z blokami image/binarny document zamiast je przekazywać |
| `ANONPROXY_BLOCK_UNKNOWN` | `false` | blokuj (403) endpointy inne niż `/v1/messages[/count_tokens]` |
| `ANONPROXY_BLOCK_MCP` | `false` | blokuj (503) żądania z `mcp_servers` (url+token zdalnego MCP nie da się anonimizować) |
| `ANONPROXY_TOKEN` | _(nieustawione)_ | wymagaj sekretu (nagłówek X-Anonproxy-Token lub ścieżka `…:8787/<token>`); poza loopbackiem |
| `ANONPROXY_TLS` | `false` | serwuj HTTPS z auto-generowanym certem self-signed (katalog danych) |
| `ANONPROXY_TLS_CERT` / `ANONPROXY_TLS_KEY` | _(nieustawione)_ | serwuj HTTPS z własnym certem/kluczem |
| `ANONPROXY_TLS_SAN` | _(nieustawione)_ | dodatkowe nazwy hostów/IP do certu self-signed (po przecinku) |

## Ograniczenia

* Tylko podmiana. Dla wartości **zadeklarowanych** łapie też ich typowe kodowania
  (base64/base32/hex/URL/JSON `\uXXXX`) i jest normalizowane unikodowo (NFC/NFD),
  więc np. użytkownik `Łukasz` jest pokryty jawnie i w kodowaniach. Nie usunie
  szyfrowania, kompresji ani dowolnych kodowań wartości niezadeklarowanych.
* Kontekst nadal może Cię zidentyfikować (ścieżki, nazwy schematów, układ usług).
* Lokalne transkrypty w `~/.claude/projects/*.jsonl` nadal zawierają prawdziwe
  wartości; proxy stoi za nimi. Chroń je lub czyść osobno.
* Streaming przywraca wartości na granicach białych znaków; zamiennik nigdy nie
  jest dzielony.

## Testy

```bash
python -m pytest -q
```

Pokrywają obiegi tam-i-z-powrotem, wcześniej przeciekające wzorce sekretów,
wolne od kolizji i stabilne po restarcie zamienniki, listę dozwolonych,
wychodzący skan wycieków oraz pełny obieg przez proxy (żądanie zanonimizowane,
strumieniowa odpowiedź przywrócona) wobec atrapy upstreamu — bez sieci.

## Inspiracje

Projekt powstał po przeglądzie `zeroc00I/DontFeedTheAI` (MIT). Pomysły na regex
oraz zasada blokowania przy niedostępnym LLM pochodzą stamtąd; wolny od kolizji,
deterministyczny vault, pokrycie pełnej historii + `tool_use`, prawdziwe
przywracanie strumieniowe, nasłuch tylko na loopbacku i rejestr rotacji są już
własnym wkładem tego projektu.

## Licencja

MIT — zobacz [LICENSE](LICENSE).
