// Markus Weigl, Handbreit Softwarelösungen, Berlin 2026
//
// SecurityRedact – Erkennungs- und Schwärzungslogik.

#include "Redactor.h"

#include <algorithm>
#include <cctype>
#include <regex>

namespace redact {
namespace {

enum class Case { kIgnore, kMatch };

using Validator = bool (*)(const std::string&);

// Ein Muster: Anzeigename, Regex (ECMAScript), Gruppe mit dem Geheimwert
// (0 = ganzer Treffer), Groß-/Kleinschreibung und optionale Zusatzprüfung.
struct PatternDef {
    const char* name;
    const char* pattern;
    int valueGroup;
    Case caseMode;
    Validator validate;
};

bool hasUpperLowerDigit(const std::string& value) {
    bool upper = false;
    bool lower = false;
    bool digit = false;
    for (unsigned char c : value) {
        upper = upper || std::isupper(c) != 0;
        lower = lower || std::islower(c) != 0;
        digit = digit || std::isdigit(c) != 0;
    }
    return upper && lower && digit;
}

bool ibanValidator(const std::string& value) { return isValidIban(value); }

// Reihenfolge ist Absicht: erst Dienste mit festem Präfix, dann Kontexte
// (URL, Header, Kommandozeile), dann allgemeine Schlüssel=Wert-Muster.
// Was ein früheres Muster schon geschwärzt hat, meldet kein späteres erneut.
//
// std::regex (ECMAScript) kennt kein Lookbehind; Wortgrenzen laufen über \b.
// Muster mit )" im Text brauchen den Raw-String-Begrenzer R"re(...)re".
const PatternDef kPatternDefs[] = {
    // ── Cloud-Provider ──────────────────────────────────────────────────────
    {"AWS Access Key ID", R"((AKIA[0-9A-Z]{16}))", 0, Case::kIgnore, nullptr},
    {"AWS Secret Access Key", R"((?:aws[_\-]?secret[_\-]?(?:access[_\-]?)?key\s*[=:]\s*["']?)([A-Za-z0-9/+=]{40}))", 1,
     Case::kIgnore, nullptr},
    {"Azure Storage Account Key", R"((?:AccountKey|storageaccountkey)\s*[=:]\s*([A-Za-z0-9+/=]{60,}))", 1,
     Case::kIgnore, nullptr},
    {"Azure SAS Token", R"((?:sig=)([A-Za-z0-9%+/=]{20,}))", 1, Case::kIgnore, nullptr},
    {"Google API Key", R"((AIza[0-9A-Za-z\-_]{35}))", 0, Case::kIgnore, nullptr},
    // Google OAuth: Client-Secret (Cloud-Konsole), Access- und Refresh-Token.
    {"Google OAuth Client Secret", R"(GOCSPX-[A-Za-z0-9_\-]{20,})", 0, Case::kMatch, nullptr},
    {"Google OAuth Token", R"(\bya29\.[A-Za-z0-9_\-]{20,}|\b1//0[A-Za-z0-9_\-]{30,})", 0, Case::kMatch, nullptr},

    // ── KI-Dienste ──────────────────────────────────────────────────────────
    {"Anthropic API Key", R"(sk-ant-[A-Za-z0-9_\-]{20,})", 0, Case::kMatch, nullptr},
    {"OpenAI API Key", R"(sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|[A-Za-z0-9]{48}(?![A-Za-z0-9])))", 0,
     Case::kMatch, nullptr},

    // ── Versionskontrolle, CI, Pakete ───────────────────────────────────────
    {"GitHub Token", R"((gh[pousr]_[A-Za-z0-9]{36,}))", 0, Case::kIgnore, nullptr},
    {"GitHub Fine-grained Token", R"(github_pat_[A-Za-z0-9_]{50,})", 0, Case::kMatch, nullptr},
    {"GitLab Token (glpat)", R"((glpat-[A-Za-z0-9\-_]{20,}))", 0, Case::kIgnore, nullptr},
    {"npm Token", R"(\bnpm_[A-Za-z0-9]{36}\b)", 0, Case::kMatch, nullptr},
    {"PyPI Token", R"(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{30,})", 0, Case::kMatch, nullptr},
    {"Docker Hub Token", R"(dckr_pat_[A-Za-z0-9_\-]{20,})", 0, Case::kMatch, nullptr},

    // ── Plattform und Betrieb ───────────────────────────────────────────────
    {"Atlassian API Token", R"(AT(?:ATT|CTT)[A-Za-z0-9_\-=]{20,})", 0, Case::kMatch, nullptr},
    {"Portainer API Key", R"(ptr_[A-Za-z0-9+/=]{30,})", 0, Case::kMatch, nullptr},
    // Die UUID bzw. der Ping-Key in der URL genügt, um Checks auszulösen.
    {"healthchecks.io Ping-URL",
     R"(hc-ping\.com/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[A-Za-z0-9_\-]{22}))",
     1, Case::kMatch, nullptr},
    {"Heroku API Key",
     R"((?:heroku[_\-\s]?(?:api[_\-\s]?)?key\s*[=:]\s*["']?)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}))",
     1, Case::kIgnore, nullptr},

    // ── Kommunikation ───────────────────────────────────────────────────────
    // Telegram: "<Bot-ID>:<35 Zeichen>", in URLs als ".../bot<Token>/...".
    {"Telegram Bot Token", R"((?:\bbot|\b)(\d{8,10}:[A-Za-z0-9_\-]{35})(?![A-Za-z0-9_\-]))", 1, Case::kMatch, nullptr},
    // Die Chat-ID adressiert eine Person bzw. Gruppe; personenbezogen.
    {"Telegram Chat-ID", R"(\bchat_id["']?\s*[=:]\s*["']?(-?\d{5,}))", 1, Case::kMatch, nullptr},
    {"Slack Token", R"((xox[baprs]-[0-9A-Za-z\-]{10,}))", 0, Case::kIgnore, nullptr},
    {"Twilio Account SID", R"((AC[a-f0-9]{32}))", 0, Case::kIgnore, nullptr},
    {"Twilio Auth Token", R"((?:twilio[_\-\s]?(?:auth[_\-\s]?)?token\s*[=:]\s*["']?)([a-f0-9]{32}))", 1, Case::kIgnore,
     nullptr},

    // ── Payment & E-Mail ────────────────────────────────────────────────────
    {"Stripe Secret Key", R"((sk_(?:live|test)_[0-9A-Za-z]{24,}))", 0, Case::kIgnore, nullptr},
    {"Stripe Publishable Key", R"((pk_(?:live|test)_[0-9A-Za-z]{24,}))", 0, Case::kIgnore, nullptr},
    {"SendGrid API Key", R"((SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}))", 0, Case::kIgnore, nullptr},
    {"Mailgun API Key", R"((key-[0-9a-f]{32}))", 0, Case::kIgnore, nullptr},

    // ── Kryptografie ────────────────────────────────────────────────────────
    // PEM-Blöcke erledigt redactPemBlocks() ohne Regex (siehe unten).
    {"JWT Token", R"((eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_.+/=]*))", 0, Case::kIgnore, nullptr},
    {"PuTTY Private Key", R"(Private-Lines:[ \t]*\d+[ \t]*\r?\n((?:[A-Za-z0-9+/=]+\r?\n?)+))", 1, Case::kMatch,
     nullptr},
    {"WireGuard Preshared Key", R"(PresharedKey\s*=\s*([A-Za-z0-9+/]{43}=))", 1, Case::kMatch, nullptr},
    // Passwort-Hashes aus htpasswd/Traefik-Labels; in Compose-Dateien mit $$.
    {"Passwort-Hash (htpasswd)", R"(\$\$?(?:2[aby]|apr1|5|6)\$\$?[./A-Za-z0-9$]{20,})", 0, Case::kMatch, nullptr},

    // ── Zugangsdaten in URLs, Headern und Kommandozeilen ────────────────────
    {"DB Connection String Password",
     R"((?:jdbc:|mysql:|postgresql:|mongodb(?:\+srv)?:|redis://)(?:[^:@\s]+):([^@\s]+)@)", 1, Case::kIgnore, nullptr},
    {"URL-Zugangsdaten", R"(\b[A-Za-z][A-Za-z0-9+.\-]*://[^\s:/@"'<>]+:([^\s@/"'<>]+)@)", 1, Case::kIgnore, nullptr},
    {"Authorization-Header",
     R"(\bAuthorization["']?\s*[:=]\s*["']?(?:Bearer|Basic|Token|Bot|ApiKey)\s+([A-Za-z0-9\-_.~+/=:]{8,}))", 1,
     Case::kIgnore, nullptr},
    {"Bearer Token", R"(\bBearer\s+([A-Za-z0-9\-_.~+/=]{20,}))", 1, Case::kIgnore, nullptr},
    {"API-Key-Header",
     R"(\b(?:X-Api-Key|X-SN-ApiKey|X-Auth-Token|X-Access-Token|PRIVATE-TOKEN|apikey|api-key)["']?\s*:\s*["']?([A-Za-z0-9\-_.~+/=]{8,}))",
     1, Case::kIgnore, nullptr},
    {"curl-Zugangsdaten", R"((?:^|\s)(?:-u|--user)\s+["']?[^\s:"']+:([^\s"']+))", 1, Case::kMatch, nullptr},

    // ── Personen- und Finanzdaten ───────────────────────────────────────────
    {"IBAN", R"(\b([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)\b)", 1, Case::kMatch, ibanValidator},
    // WordPress-Anwendungspasswort: 6 Vierergruppen. Gemischte Zeichenarten
    // als Pflicht, damit gewöhnliche Sätze aus Vier-Buchstaben-Wörtern nicht treffen.
    {"WordPress-Anwendungspasswort", R"(\b([A-Za-z0-9]{4}(?: [A-Za-z0-9]{4}){5})\b)", 1, Case::kMatch,
     hasUpperLowerDigit},

    // ── Generische Schlüssel=Wert-Muster ────────────────────────────────────
    // ["']? hinter dem Schlüssel erfasst auch JSON ("password": "...").
    // Zuerst die gequoteten Varianten, damit Werte mit Leerzeichen ganz verschwinden.
    {"Password (quoted)",
     R"re((?:\b|_)(?:password|passwd|passphrase|pwd|pass)["']?\s*[=:]\s*"(?!\$[{(])([^"\r\n]{4,})")re", 1,
     Case::kIgnore, nullptr},
    {"Password (single-quoted)",
     R"((?:\b|_)(?:password|passwd|passphrase|pwd|pass)["']?\s*[=:]\s*'(?!\$[{(])([^'\r\n]{4,})')", 1, Case::kIgnore,
     nullptr},
    // (?:\b|_) statt nur \b: trifft POSTGRES_PASSWORD, aber nicht "bypass".
    // ${VAR} bzw. $(cmd) sind Verweise, keine Werte.
    {"Password", R"((?:\b|_)(?:password|passwd|passphrase|pwd|pass)["']?\s*[=:]\s*["']?(?!\$[{(])([^\s"',;\r\n]{4,}))",
     1, Case::kIgnore, nullptr},
    {"API Key",
     R"((?:api[_\-]?key|apikey|api[_\-]?secret|app[_\-]?(?:key|secret))["']?\s*[=:]\s*["']?([A-Za-z0-9\-_.+/=]{12,}))",
     1, Case::kIgnore, nullptr},
    {"Secret Key", R"((?:secret[_\-]?key|secretkey|client[_\-]?secret)["']?\s*[=:]\s*["']?([A-Za-z0-9\-_.+/=]{8,}))", 1,
     Case::kIgnore, nullptr},
    {"Encryption Key", R"((?:encryption[_\-]?key|encrypt[_\-]?key)["']?\s*[=:]\s*["']?([^\s"'\r\n]{8,})["']?)", 1,
     Case::kIgnore, nullptr},
    {"Token",
     R"((?:token|access[_\-]?token|auth[_\-]?token|bearer[_\-]?token|refresh[_\-]?token|id[_\-]?token)["']?\s*[=:]\s*["']?([A-Za-z0-9\-_.+/=]{8,}))",
     1, Case::kIgnore, nullptr},
    {"Private Key", R"((?:private[_\-]?key|priv[_\-]?key)["']?\s*[=:]\s*["']?([A-Za-z0-9\-_.+/=]{8,}))", 1,
     Case::kIgnore, nullptr},
    {"Secret (quoted value)", R"re((?:^|\s)secret\s*:\s*"([^"]{4,})")re", 1, Case::kIgnore, nullptr},
    {"Secret (single-quoted value)", R"((?:^|\s)secret\s*:\s*'([^']{4,})')", 1, Case::kIgnore, nullptr},
    // Umgebungsvariablen (.env, Compose, Actions): nur GROSSBUCHSTABEN-Namen,
    // damit "token: string" in Code nicht trifft. ${...}-Verweise sind keine Werte.
    {"Umgebungsvariable",
     R"(\b[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PASS|PWD|API_?KEY|PRIVATE_?KEY|CREDENTIALS?)\b["']?\s*[=:]\s*["']?(?!\$)([^\s"'#,;]{6,}))",
     1, Case::kMatch, nullptr},
    {"Generic Secret (high-entropy)", R"((?:secret|credential|auth)\s*[=:"']\s*["']?([A-Za-z0-9+/=]{32,}))", 1,
     Case::kIgnore, nullptr},
};

struct CompiledPattern {
    std::string name;
    std::regex rx;
    int valueGroup;
    Validator validate;
};

// Einmal kompiliert; ungültige Muster fallen heraus, der Test prüft die Anzahl.
const std::vector<CompiledPattern>& compiledPatterns() {
    static const std::vector<CompiledPattern> patterns = [] {
        std::vector<CompiledPattern> out;
        for (const auto& def : kPatternDefs) {
            auto flags = std::regex::ECMAScript;
            if (def.caseMode == Case::kIgnore) {
                flags |= std::regex::icase;
            }
            try {
                out.push_back({def.name, std::regex(def.pattern, flags), def.valueGroup, def.validate});
            } catch (const std::regex_error&) {
                // Plugin soll trotz eines kaputten Musters laufen; der Test schlägt an.
            }
        }
        return out;
    }();
    return patterns;
}

std::string maskedPreview(const std::string& value) {
    const size_t shown = std::min<size_t>(value.size(), 6);
    return value.substr(0, shown) + std::string(std::min<size_t>(value.size() - shown, 6), '*');
}

bool alreadyRedacted(const std::string& value) { return value.find(kRedactedTag) != std::string::npos; }

// PEM-Blöcke ohne Regex: std::regex arbeitet unter MSVC rekursiv und kann bei
// mehreren KB langen Blöcken den Stack sprengen.
std::string redactPemBlocks(const std::string& text, std::vector<Finding>& findings) {
    static const std::string kBegin = "-----BEGIN ";
    static const std::string kDashes = "-----";
    std::string result;
    size_t pos = 0;
    while (true) {
        const size_t begin = text.find(kBegin, pos);
        if (begin == std::string::npos) {
            break;
        }
        const size_t labelStart = begin + kBegin.size();
        const size_t labelEnd = text.find(kDashes, labelStart);
        const size_t lineEnd = text.find('\n', labelStart);
        if (labelEnd == std::string::npos || (lineEnd != std::string::npos && labelEnd > lineEnd)) {
            result.append(text, pos, labelStart - pos);
            pos = labelStart;
            continue;
        }
        const std::string label = text.substr(labelStart, labelEnd - labelStart);
        // Nur private Schlüssel; Zertifikate und öffentliche Schlüssel sind kein Geheimnis.
        if (label.find("PRIVATE KEY") == std::string::npos) {
            result.append(text, pos, labelEnd - pos);
            pos = labelEnd;
            continue;
        }
        const std::string endMarker = "-----END " + label + kDashes;
        size_t blockEnd = text.find(endMarker, labelEnd);
        if (blockEnd != std::string::npos) {
            blockEnd += endMarker.size();
        } else {
            // Abgeschnittener Block: bis zur nächsten Leerzeile bzw. Textende schwärzen.
            blockEnd = text.find("\n\n", labelEnd);
            if (blockEnd == std::string::npos) {
                blockEnd = text.size();
            }
        }
        result.append(text, pos, begin - pos);
        result += kRedactedTag;
        findings.push_back({"PEM Private Key", "-----BEGIN " + label + "-----"});
        pos = blockEnd;
    }
    result.append(text, pos, std::string::npos);
    return result;
}

}  // namespace

bool isValidIban(const std::string& candidate) {
    std::string iban;
    for (unsigned char c : candidate) {
        if (c != ' ') {
            iban.push_back(static_cast<char>(std::toupper(c)));
        }
    }
    if (iban.size() < 15 || iban.size() > 34) {
        return false;
    }
    if (!std::isalpha(static_cast<unsigned char>(iban[0])) || !std::isalpha(static_cast<unsigned char>(iban[1])) ||
        !std::isdigit(static_cast<unsigned char>(iban[2])) || !std::isdigit(static_cast<unsigned char>(iban[3]))) {
        return false;
    }
    // ISO 13616: die ersten vier Zeichen ans Ende, Buchstaben als 10..35, Rest mod 97 == 1.
    const std::string rearranged = iban.substr(4) + iban.substr(0, 4);
    int remainder = 0;
    for (unsigned char c : rearranged) {
        if (std::isdigit(c)) {
            remainder = (remainder * 10 + (c - '0')) % 97;
        } else if (std::isupper(c)) {
            remainder = (remainder * 100 + (c - 'A' + 10)) % 97;
        } else {
            return false;
        }
    }
    return remainder == 1;
}

std::vector<std::string> patternNames() {
    std::vector<std::string> names{"PEM Private Key"};
    for (const auto& p : compiledPatterns()) {
        names.push_back(p.name);
    }
    return names;
}

size_t definedPatternCount() { return 1 + sizeof(kPatternDefs) / sizeof(kPatternDefs[0]); }

std::string redactText(const std::string& input, std::vector<Finding>& findings) {
    std::string text = redactPemBlocks(input, findings);

    for (const auto& cp : compiledPatterns()) {
        std::string result;
        result.reserve(text.size());
        size_t lastEnd = 0;

        for (auto it = std::sregex_iterator(text.cbegin(), text.cend(), cp.rx); it != std::sregex_iterator(); ++it) {
            const std::smatch& m = *it;
            const int g = cp.valueGroup;
            const std::string value = m.str(g);
            const auto matchPos = static_cast<size_t>(m.position());
            const auto matchLen = static_cast<size_t>(m.length());

            result.append(text, lastEnd, matchPos - lastEnd);
            lastEnd = matchPos + matchLen;

            // Leere Gruppe, schon geschwärzt oder Zusatzprüfung negativ: unverändert lassen.
            if (!m[g].matched || value.empty() || alreadyRedacted(value) || (cp.validate && !cp.validate(value))) {
                result.append(text, matchPos, matchLen);
                continue;
            }

            findings.push_back({cp.name, maskedPreview(value)});
            const auto valueStart = static_cast<size_t>(m.position(g)) - matchPos;
            const std::string full = m.str();
            result += full.substr(0, valueStart);
            result += kRedactedTag;
            result += full.substr(valueStart + value.size());
        }
        result.append(text, lastEnd, std::string::npos);
        text = std::move(result);
    }
    return text;
}

}  // namespace redact
