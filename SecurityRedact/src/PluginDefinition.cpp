//
// SecurityRedact – PluginDefinition.cpp
// Plugin-Logik: Menü, Dialoge, Anbindung an Scintilla (Muster: Redactor.cpp)
//
#include "PluginDefinition.h"
#include "menuCmdID.h"
#include "Redactor.h"
#include <string>
#include <vector>
#include <algorithm>

// ── Plugin-Daten (extern, werden in SecurityRedact.cpp deklariert) ─────────────
FuncItem funcItem[nbFunc];
NppData  nppData;

// ── Shortcut-Definitionen ─────────────────────────────────────────────────────
static ShortcutKey sk_all = { true, false, true, 'R' };  // Ctrl+Shift+R
static ShortcutKey sk_sel = { true, false, true, 'E' };  // Ctrl+Shift+E

// Muster und Schwärzung liegen in Redactor.cpp (ohne Windows-Abhängigkeit, getestet).
using redact::Finding;
using redact::redactText;

// ── Helper: UTF-8 → UTF-16 für MessageBoxW ───────────────────────────────────
// Musternamen und Vorschauen sind UTF-8; byteweises Aufweiten verstümmelt Umlaute.
static std::wstring toWide(const std::string& utf8)
{
    if (utf8.empty()) return std::wstring();
    int len = ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), (int)utf8.size(), nullptr, 0);
    if (len <= 0) return std::wstring(utf8.begin(), utf8.end());
    std::wstring out((size_t)len, L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), (int)utf8.size(), out.data(), len);
    return out;
}

// ── Helper: aktuelles Scintilla-Handle ───────────────────────────────────────
static HWND currentScintilla()
{
    int which = 0;
    ::SendMessage(nppData._nppHandle, NPPM_GETCURRENTSCINTILLA, 0, (LPARAM)&which);
    return which == 0 ? nppData._scintillaMainHandle
                      : nppData._scintillaSecondHandle;
}

// ── Bestätigungs-Dialog ───────────────────────────────────────────────────────
static bool askConfirmation(const std::vector<Finding>& findings, bool selOnly)
{
    std::wstring msg = selOnly
        ? L"Gefundene Einträge in der Auswahl:\n\n"
        : L"Gefundene Einträge im Dokument:\n\n";

    size_t show = std::min(findings.size(), (size_t)18);
    for (size_t i = 0; i < show; ++i) {
        std::wstring wName = toWide(findings[i].typeName);
        std::wstring wPrev = toWide(findings[i].preview);
        msg += L"  \u25ba [" + wName + L"]   " + wPrev + L"\n";
    }
    if (findings.size() > show)
        msg += L"\n  \u2026 und " + std::to_wstring(findings.size() - show) + L" weitere Eintr\u00e4ge\n";

    msg += L"\n\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\n";
    msg += L"Gesamt: " + std::to_wstring(findings.size()) + L" Fund/Funde\n\n";
    msg += L"Alle Werte durch [REDACTED] ersetzen?";

    int res = ::MessageBoxW(nppData._nppHandle, msg.c_str(),
                            L"SecurityRedact \u2013 Best\u00e4tigung",
                            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
    return res == IDYES;
}

// ── Fertig-Meldung ────────────────────────────────────────────────────────────
static void showDone(size_t count)
{
    std::wstring msg = L"Fertig! " + std::to_wstring(count)
        + L" Eintrag/Eintr\u00e4ge wurden durch [REDACTED] ersetzt.\n\n"
          L"R\u00fckg\u00e4ngig: Strg+Z";
    ::MessageBoxW(nppData._nppHandle, msg.c_str(),
                  L"SecurityRedact \u2013 Abgeschlossen",
                  MB_OK | MB_ICONINFORMATION);
}

// ============================================================================
// STEP 4: Menü-Funktionen
// ============================================================================

// ── Gesamtes Dokument schwärzen ───────────────────────────────────────────────
void cmd_RedactDocument()
{
    HWND sci = currentScintilla();

    LRESULT docLen = ::SendMessage(sci, SCI_GETLENGTH, 0, 0);
    if (docLen == 0) {
        ::MessageBoxW(nppData._nppHandle, L"Das Dokument ist leer.",
                      L"SecurityRedact", MB_OK | MB_ICONINFORMATION);
        return;
    }

    std::string buf(docLen + 1, '\0');
    ::SendMessage(sci, SCI_GETTEXT, docLen + 1, (LPARAM)buf.data());
    buf.resize((size_t)docLen);

    std::vector<Finding> findings;
    std::string redacted = redactText(buf, findings);

    if (findings.empty()) {
        ::MessageBoxW(nppData._nppHandle,
                      L"Keine sicherheitsrelevanten Eintr\u00e4ge gefunden.\n\n"
                      L"Das Dokument wurde nicht ver\u00e4ndert.",
                      L"SecurityRedact \u2013 Kein Fund",
                      MB_OK | MB_ICONINFORMATION);
        return;
    }

    if (!askConfirmation(findings, false)) return;

    ::SendMessage(sci, SCI_BEGINUNDOACTION, 0, 0);
    ::SendMessage(sci, SCI_SETTEXT, 0, (LPARAM)redacted.c_str());
    ::SendMessage(sci, SCI_ENDUNDOACTION, 0, 0);

    showDone(findings.size());
}

// ── Nur Auswahl schwärzen ─────────────────────────────────────────────────────
void cmd_RedactSelection()
{
    HWND sci = currentScintilla();

    LRESULT selLen = ::SendMessage(sci, SCI_GETSELTEXT, 0, 0);
    if (selLen <= 1) {
        ::MessageBoxW(nppData._nppHandle,
                      L"Keine Auswahl vorhanden.\nBitte zuerst Text markieren.",
                      L"SecurityRedact", MB_OK | MB_ICONWARNING);
        return;
    }

    std::string sel(selLen, '\0');
    ::SendMessage(sci, SCI_GETSELTEXT, 0, (LPARAM)sel.data());
    sel.resize((size_t)(selLen - 1));   // Null-Terminator entfernen

    std::vector<Finding> findings;
    std::string redacted = redactText(sel, findings);

    if (findings.empty()) {
        ::MessageBoxW(nppData._nppHandle,
                      L"Keine sicherheitsrelevanten Eintr\u00e4ge in der Auswahl.",
                      L"SecurityRedact \u2013 Kein Fund",
                      MB_OK | MB_ICONINFORMATION);
        return;
    }

    if (!askConfirmation(findings, true)) return;

    ::SendMessage(sci, SCI_BEGINUNDOACTION, 0, 0);
    ::SendMessage(sci, SCI_REPLACESEL, 0, (LPARAM)redacted.c_str());
    ::SendMessage(sci, SCI_ENDUNDOACTION, 0, 0);

    showDone(findings.size());
}

// ── Trennlinie (leere Funktion) ───────────────────────────────────────────────
void cmd_MenuSeparator() {}

// ── Über-Dialog ───────────────────────────────────────────────────────────────
void cmd_About()
{
    ::MessageBoxW(nppData._nppHandle,
        L"SecurityRedact v1.1\n"
        L"\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\n"
        L"Schwärzt Keys, Tokens, Passwörter und\n"
        L"sicherheitsrelevante Daten in Notepad++.\n\n"
        L"Erkannte Typen (Auswahl):\n"
        L"  \u2022 AWS, Azure, Google (API, OAuth)\n"
        L"  \u2022 GitHub, GitLab, npm, PyPI, Docker Hub\n"
        L"  \u2022 Anthropic, OpenAI, Atlassian, Portainer\n"
        L"  \u2022 Telegram (Bot-Token, Chat-ID), Slack, Twilio\n"
        L"  \u2022 Stripe, SendGrid, Mailgun, healthchecks.io\n"
        L"  \u2022 JWT, PEM/PuTTY-Schl\u00fcssel, htpasswd-Hashes\n"
        L"  \u2022 Zugangsdaten in URLs, Headern, curl -u\n"
        L"  \u2022 IBAN, WordPress-Anwendungspassw\u00f6rter\n"
        L"  \u2022 password=, token=, secret=, .env-Variablen\n\n"
        L"Shortcuts:\n"
        L"  Ctrl+Shift+R  \u2192  Dokument schwärzen\n"
        L"  Ctrl+Shift+E  \u2192  Auswahl schwärzen\n\n"
        L"Alle \u00c4nderungen sind per Strg+Z r\u00fckg\u00e4ngig.\n\n"
        L"\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\n"
        L"Autor:   Markus Weigl\n"
        L"GitHub:  github.com/trackstick/Plugins-Apps",
        L"\u00dcber SecurityRedact",
        MB_OK | MB_ICONINFORMATION);
}

// ============================================================================
// Lifecycle-Funktionen (werden von SecurityRedact.cpp aufgerufen)
// ============================================================================

void pluginInit(HANDLE /*hModule*/) {}

void pluginCleanUp()
{
    // Shortcut-Objekte wurden als statische Variablen angelegt, kein free() nötig
}

void commandMenuInit()
{
    //-- STEP 3: Menü-Einträge registrieren --
    setCommand(0, TEXT("Dokument schw\u00e4rzen  [Ctrl+Shift+R]"), cmd_RedactDocument,  &sk_all);
    setCommand(1, TEXT("Auswahl schw\u00e4rzen   [Ctrl+Shift+E]"), cmd_RedactSelection, &sk_sel);
    setCommand(2, TEXT("---"),                                    cmd_MenuSeparator,   nullptr);
    setCommand(3, TEXT("\u00dcber SecurityRedact"),               cmd_About,           nullptr);
}

void commandMenuCleanUp() {}

// ── Hilfsfunktion setCommand ──────────────────────────────────────────────────
bool setCommand(size_t index, TCHAR* cmdName, PFUNCPLUGINCMD pFunc,
                ShortcutKey* sk, bool check0nInit)
{
    if (index >= (size_t)nbFunc || !pFunc) return false;
    lstrcpy(funcItem[index]._itemName, cmdName);
    funcItem[index]._pFunc       = pFunc;
    funcItem[index]._init2Check  = check0nInit;
    funcItem[index]._pShKey      = sk;
    return true;
}
