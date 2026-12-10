# SecurityRedact – Notepad++ Plugin

Schwärzt API-Keys, Tokens, Passwörter und sicherheitsrelevante Daten
direkt in Notepad++ – auf Knopfdruck, mit Undo-Support.

---

## Projektstruktur

    SecurityRedact/
    ├── src/
    │   ├── SecurityRedact.cpp       ← DLL-Einstiegspunkt (DllMain + NPP-Exports)
    │   ├── PluginDefinition.h       ← Plugin-Name, Befehlsanzahl, Deklarationen
    │   ├── PluginDefinition.cpp     ← Menü, Dialoge, Anbindung an Scintilla
    │   ├── Redactor.h / .cpp        ← Muster und Schwärzung (ohne Windows-Abhängigkeit)
    │   ├── PluginInterface.h        ← Offizielle NPP-Strukturen (FuncItem etc.)
    │   ├── Notepad_plus_msgs.h      ← Offizielle NPP-Messages
    │   ├── Scintilla.h              ← Offizielle Scintilla-API
    │   ├── Sci_Position.h           ← Scintilla-Position-Typen
    │   └── menuCmdID.h              ← NPP-Menü-Kommando-IDs
    ├── tests/
    │   └── redactor_test.cpp        ← Tests mit synthetischen Werten
    ├── CMakeLists.txt               ← Build für CI (DLL nur unter Windows) und Tests
    └── vs.proj/
        └── SecurityRedact.vcxproj  ← Visual Studio 2022 Projektdatei


---

## Build-Anleitung

### Voraussetzungen
- **Visual Studio 2022** (Community-Edition reicht)
  https://visualstudio.microsoft.com/de/downloads/
  → Workload: „Desktopentwicklung mit C++" auswählen

### Schritte

1. `vs.proj\SecurityRedact.vcxproj` in Visual Studio öffnen

2. Konfiguration wählen:
   - **Release | x64**  → für normale 64-bit Notepad++-Installation  ← empfohlen
   - **Release | Win32** → nur für ältere 32-bit Notepad++-Version

3. **Build → Build Solution** (F7)

4. Der PostBuild-Schritt kopiert die DLL automatisch nach:
       C:\Program Files\Notepad++\plugins\SecurityRedact\SecurityRedact.dll
   
   Falls der Schritt wegen fehlender Rechte scheitert:
   Visual Studio als Administrator starten (Rechtsklick → Als Administrator ausführen)

5. Notepad++ neu starten → Menü **Plugins → SecurityRedact** erscheint


---

## Installation (manuell, ohne Build)

Falls du eine fertig kompilierte DLL hast:

    C:\Program Files\Notepad++\plugins\SecurityRedact\SecurityRedact.dll

Wichtig: Der Unterordner muss exakt so heißen wie die DLL (ohne .dll).

Danach:
- Rechtsklick auf die DLL → Eigenschaften → „Zulassen" (Unblock) aktivieren
- Notepad++ neu starten


---

## Benutzung

| Aktion | Weg |
|---|---|
| Gesamtes Dokument schwärzen | Plugins → SecurityRedact → Dokument schwärzen |
| | oder **Ctrl+Shift+R** |
| Nur Auswahl schwärzen | Plugins → SecurityRedact → Auswahl schwärzen |
| | oder **Ctrl+Shift+E** |

Der Plugin zeigt vor dem Ändern eine Vorschau der Funde und fragt zur Bestätigung.
Alle Änderungen sind per **Strg+Z** rückgängig machbar.


---

## Erkannte Muster

| Kategorie | Beispiele |
|---|---|
| Cloud | AWS (AKIA…, Secret Key), Azure (Account Key, SAS), Google (AIza…, GOCSPX-…, ya29.…) |
| KI-Dienste | Anthropic (sk-ant-…), OpenAI (sk-proj-…, sk-…) |
| Code und Pakete | GitHub (ghp_…, github_pat_…), GitLab (glpat-…), npm, PyPI, Docker Hub |
| Betrieb | Atlassian (ATATT…), Portainer (ptr_…), healthchecks.io-Ping-URL, Heroku |
| Kommunikation | Telegram (Bot-Token, chat_id), Slack, Twilio, SendGrid, Mailgun |
| Zahlung | Stripe (sk_/pk_live/test) |
| Schlüssel | JWT (u. a. Home Assistant), PEM-Private-Keys (auch OpenSSH, PGP), PuTTY (.ppk), WireGuard |
| Passwort-Hashes | htpasswd/Traefik ($apr1$, $2y$, auch $$ in Compose) |
| Zugangsdaten im Kontext | user:pass@ in URLs (https, smb, ftp, DB), Authorization-Header, Bearer, X-Api-Key, curl -u |
| Personen-/Finanzdaten | IBAN (mit Prüfziffer), WordPress-Anwendungspasswörter |
| Generisch | password=, token=, api_key=, secret=, JSON-Schlüssel, .env-Variablen (…_TOKEN, …_SECRET, …) |

Bewusst nicht geschwärzt: Zertifikate und öffentliche Schlüssel, Git-SHAs, UUIDs ohne Kontext,
Verweise wie `${DB_PASSWORD}` oder `${{ secrets.X }}`.

Bekannte Grenzen: Tokens ohne festes Präfix (z. B. Hetzner, Lexware) werden nur im Kontext erkannt
(Header, Schlüsselname, Umgebungsvariable). Freitext-Passwörter ohne Schlüsselwort bleiben stehen.
Die Vorschau im Bestätigungsdialog zeigt die ersten sechs Zeichen jedes Funds.


---

## Tests und CI

    cmake -S . -B build -DSECURITYREDACT_WERROR=ON
    cmake --build build
    ctest --test-dir build --output-on-failure

GitHub Actions (`.github/workflows/securityredact.yml`) prüft bei jedem Push und PR:
clang-format für die neuen Dateien, Tests mit GCC und Sanitizern, Tests und DLL-Build mit MSVC x64.
Die DLL liegt als Artefakt am Lauf. Ein Tag `securityredact-vX.Y.Z` legt ein Release mit DLL und
SHA-256-Prüfsumme an.

`bin64/SecurityRedact.dll` ist ein älterer Stand (1.0) und wird nicht mehr aktualisiert.
Aktuelle DLLs kommen aus den Releases.


---

## Quellen / Referenzen

- Notepad++ Plugin Template: https://github.com/npp-plugins/plugintemplate
- Offizielle Plugin-Dokumentation: https://npp-user-manual.org/docs/plugins/
- Scintilla API: https://www.scintilla.org/ScintillaDoc.html
- Plugin Communication: https://npp-user-manual.org/docs/plugin-communication/
