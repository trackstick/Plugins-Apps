// Markus Weigl, Handbreit Softwarelösungen, Berlin 2026
//
// Tests für die Erkennungslogik. Alle Werte sind synthetisch.
// Token werden zur Laufzeit zusammengesetzt, damit keine tokenähnlichen
// Literale im Repo stehen (Secret Scanning, Push Protection).

#include "Redactor.h"

#include <cstdio>
#include <functional>
#include <string>
#include <vector>

namespace {

int g_failures = 0;
int g_checks = 0;

void check(bool ok, const std::string& what) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::printf("FEHLER: %s\n", what.c_str());
    }
}

// Deterministische Zeichenfolge aus Groß-, Kleinbuchstaben und Ziffern.
std::string chars(size_t n, size_t offset = 0) {
    static const std::string kAlphabet = "aB3dE5gH7jK9mN1pQ2sT4vW6yZ8cF0hL";
    std::string out;
    for (size_t i = 0; i < n; ++i) {
        out.push_back(kAlphabet[(i + offset) % kAlphabet.size()]);
    }
    return out;
}

struct Result {
    std::string text;
    std::vector<redact::Finding> findings;
};

Result run(const std::string& input) {
    Result r;
    r.text = redact::redactText(input, r.findings);
    return r;
}

bool hasType(const Result& r, const std::string& type) {
    for (const auto& f : r.findings) {
        if (f.typeName == type) {
            return true;
        }
    }
    return false;
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

// Erwartet: Typ erkannt, Geheimwert weg, Platzhalter da.
void expectRedacted(const std::string& label, const std::string& input, const std::string& secret,
                    const std::string& type) {
    const Result r = run(input);
    check(hasType(r, type), label + ": Typ '" + type + "' erwartet");
    check(!contains(r.text, secret), label + ": Geheimwert noch im Text: " + r.text);
    check(contains(r.text, redact::kRedactedTag), label + ": kein Platzhalter");
}

void expectUntouched(const std::string& label, const std::string& input) {
    const Result r = run(input);
    std::string types;
    for (const auto& f : r.findings) {
        types += f.typeName + "; ";
    }
    check(r.findings.empty(), label + ": unerwartete Funde: " + types);
    check(r.text == input, label + ": Text verändert: " + r.text);
}

void testTelegramCcuScript() {
    const std::string token = std::string("2401234567") + ":" + "AA" + chars(33);
    const std::string chatId = "123456789";
    const std::string input = "string url=\"\\\"https://api.telegram.org/bot" + token +
                              "/sendMessage?chat_id=" + chatId +
                              "&text=Bad: 15 min offen\\\"\";\n"
                              "system.Exec(\"wget --no-check-certificate -q -O - \"#url, &stdout, &stderr);";
    const Result r = run(input);
    check(hasType(r, "Telegram Bot Token"), "Telegram: Bot-Token erkannt");
    check(hasType(r, "Telegram Chat-ID"), "Telegram: Chat-ID erkannt");
    check(!contains(r.text, token) && !contains(r.text, chatId), "Telegram: Werte entfernt");
    check(contains(r.text, "/bot[REDACTED]/sendMessage?chat_id=[REDACTED]&text=Bad: 15 min offen"),
          "Telegram: Rest der URL bleibt lesbar: " + r.text);
    check(contains(r.text, "system.Exec("), "Telegram: Skript bleibt erhalten");
}

void testServiceTokens() {
    const std::string anthropic = std::string("sk-") + "ant-api03-" + chars(90);
    expectRedacted("Anthropic", "ANTHROPIC_KEY=" + anthropic, anthropic, "Anthropic API Key");

    const std::string openai = std::string("sk-") + "proj-" + chars(40);
    expectRedacted("OpenAI", "key: " + openai, openai, "OpenAI API Key");

    const std::string ghFine = std::string("github_") + "pat_" + chars(22) + "_" + chars(59, 3);
    expectRedacted("GitHub fine-grained", "COCKPIT_GH_TOKEN " + ghFine, ghFine, "GitHub Fine-grained Token");

    const std::string ghClassic = std::string("gh") + "p_" + chars(36);
    expectRedacted("GitHub klassisch", "git remote add x https://" + ghClassic + "@github.com/x/y", ghClassic,
                   "GitHub Token");

    const std::string atlassian = std::string("ATA") + "TT3x" + chars(180);
    expectRedacted("Atlassian", "atlassian " + atlassian, atlassian, "Atlassian API Token");

    const std::string portainer = std::string("ptr_") + chars(44);
    expectRedacted("Portainer", "-H 'X-API-Key: " + portainer + "'", portainer, "Portainer API Key");

    const std::string gSecret = std::string("GOC") + "SPX-" + chars(28);
    expectRedacted("Google Client Secret", "\"client_secret\":\"" + gSecret + "\"", gSecret,
                   "Google OAuth Client Secret");

    const std::string gAccess = std::string("ya29") + "." + chars(60);
    expectRedacted("Google Access Token", "access " + gAccess, gAccess, "Google OAuth Token");

    const std::string npm = std::string("npm") + "_" + chars(36);
    expectRedacted("npm", "//registry.npmjs.org/:_authToken " + npm, npm, "npm Token");

    const std::string pypi = std::string("pypi-") + "AgEIcHlwaS5vcmc" + chars(60);
    expectRedacted("PyPI", "password " + pypi, pypi, "PyPI Token");

    const std::string docker = std::string("dckr") + "_pat_" + chars(27);
    expectRedacted("Docker Hub", "docker login -p " + docker, docker, "Docker Hub Token");

    const std::string aws = std::string("AK") + "IA" + "ABCDEFGHIJKLMNOP";
    expectRedacted("AWS", "aws " + aws, aws, "AWS Access Key ID");

    const std::string jwt = std::string("eyJ") + chars(20) + ".eyJ" + chars(30) + "." + chars(43);
    expectRedacted("JWT (Home Assistant)", "ha_token " + jwt, jwt, "JWT Token");
}

void testHeadersUrlsAndCommandLines() {
    const std::string hetzner = chars(64, 5);
    expectRedacted("Hetzner Bearer",
                   "curl -H \"Authorization: Bearer " + hetzner + "\" https://api.hetzner.cloud/v1/servers", hetzner,
                   "Authorization-Header");

    const std::string lexware = chars(40, 7);
    expectRedacted("Bearer ohne Header-Name", "headers = {'x': 'Bearer " + lexware + "'}", lexware, "Bearer Token");

    const std::string apiKey = chars(32, 9);
    expectRedacted("X-Api-Key", "X-Api-Key: " + apiKey, apiKey, "API-Key-Header");

    expectRedacted("healthchecks.io", "curl -fsS https://hc-ping.com/3f2a1b4c-0d9e-4f6a-8b7c-1234567890ab",
                   "3f2a1b4c-0d9e-4f6a-8b7c-1234567890ab", "healthchecks.io Ping-URL");

    expectRedacted("SMB-URL", "smb://markus:Geheim!2026@nas.local/backup", "Geheim!2026", "URL-Zugangsdaten");
    expectRedacted("Postgres-URL", "DATABASE_URL=postgresql://app:pg-Pa55w0rd@db:5432/app", "pg-Pa55w0rd",
                   "DB Connection String Password");

    expectRedacted("curl -u", "curl -u admin:Pa55word http://ccu3/api", "Pa55word", "curl-Zugangsdaten");

    const std::string hash = std::string("$$apr1$$") + "abcdEFGH" + "$$" + chars(22);
    expectRedacted("Traefik Basic-Auth", "- traefik.http.middlewares.auth.basicauth.users=admin:" + hash, hash,
                   "Passwort-Hash (htpasswd)");
}

void testKeyValueAndEnv() {
    const std::string hcloud = chars(64, 11);
    expectRedacted("Env HCLOUD_TOKEN", "HCLOUD_TOKEN=" + hcloud, hcloud, "Token");
    expectRedacted("Env SESSION_SECRET", "SESSION_SECRET=s3cr3t-value", "s3cr3t-value", "Umgebungsvariable");
    expectRedacted("Env POSTGRES_PASSWORD", "POSTGRES_PASSWORD=Kl4ppst0ck", "Kl4ppst0ck", "Password");

    const Result json = run("{\"user\": \"x\", \"password\": \"correct horse battery\"}");
    check(hasType(json, "Password (quoted)"), "JSON-Passwort erkannt");
    check(!contains(json.text, "horse") && !contains(json.text, "battery"), "JSON-Passwort ganz entfernt");

    const std::string wgKey = chars(43, 2) + "=";
    expectRedacted("WireGuard PrivateKey", "[Interface]\nPrivateKey = " + wgKey + "\n", wgKey, "Private Key");
    const std::string wgPsk = chars(43, 4) + "=";
    expectRedacted("WireGuard PresharedKey", "PresharedKey = " + wgPsk, wgPsk, "WireGuard Preshared Key");
}

void testPersonalAndFinancial() {
    expectRedacted("IBAN mit Leerzeichen", "Empfänger: Max, IBAN DE89 3704 0044 0532 0130 00, Betrag 12,50",
                   "3704 0044 0532", "IBAN");
    expectRedacted("IBAN kompakt", "GB82WEST12345698765432", "GB82WEST12345698765432", "IBAN");
    expectUntouched("IBAN falsche Prüfziffer", "DE89 3704 0044 0532 0130 01");

    check(redact::isValidIban("DE89 3704 0044 0532 0130 00"), "isValidIban: gültige DE-IBAN");
    check(redact::isValidIban("gb82 west 1234 5698 7654 32"), "isValidIban: Kleinschreibung");
    check(!redact::isValidIban("DE00 3704 0044 0532 0130 00"), "isValidIban: falsche Prüfziffer");
    check(!redact::isValidIban("DE89"), "isValidIban: zu kurz");

    expectRedacted("WordPress-Anwendungspasswort", "app password: Ab3d Ef4h Ij5l Mn6p Qr7t Uv8x", "Ef4h Ij5l Mn6p",
                   "WordPress-Anwendungspasswort");
}

void testKeys() {
    std::string body;
    for (int i = 0; i < 30; ++i) {
        body += chars(70, static_cast<size_t>(i)) + "\n";
    }
    const std::string pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + body + "-----END OPENSSH PRIVATE KEY-----";
    const Result r = run("vorher\n" + pem + "\nnachher");
    check(hasType(r, "PEM Private Key"), "PEM erkannt");
    check(r.text == "vorher\n[REDACTED]\nnachher", "PEM vollständig ersetzt: " + r.text);

    const Result cut = run("-----BEGIN RSA PRIVATE KEY-----\n" + chars(64) + "\n" + chars(64, 1) + "\n\nweiter");
    check(hasType(cut, "PEM Private Key"), "abgeschnittener PEM erkannt");
    check(!contains(cut.text, chars(64, 1)) && contains(cut.text, "weiter"), "abgeschnittener PEM: " + cut.text);

    const std::string ppkLine = chars(64, 6);
    expectRedacted("PuTTY", "PuTTY-User-Key-File-3: ssh-ed25519\nPrivate-Lines: 1\n" + ppkLine + "\nPrivate-MAC: 00",
                   ppkLine, "PuTTY Private Key");
}

void testNoFalsePositives() {
    expectUntouched("TypeScript-Typ", "const token: string = getToken();");
    expectUntouched("bypass", "bypass: true");
    expectUntouched("Env-Verweis", "POSTGRES_PASSWORD=${DB_PASSWORD}");
    expectUntouched("Actions-Secret-Verweis", "GH_TOKEN: ${{ secrets.GH_TOKEN }}");
    expectUntouched("Git-SHA", "commit 3f2a1b4c0d9e4f6a8b7c1234567890abcdef1234");
    expectUntouched("UUID allein", "id 3f2a1b4c-0d9e-4f6a-8b7c-1234567890ab");
    expectUntouched("Prosa Bearer", "He was the bearer of bad news.");
    expectUntouched("Prosa Vier-Buchstaben-Wörter", "this will make that very good");
    expectUntouched("URL ohne Zugangsdaten", "https://example.com/path?x=1");
    expectUntouched("Uhrzeit", "Treffen 12:30:00 im Parkeck");
    expectUntouched("Zertifikat", "-----BEGIN CERTIFICATE-----\n" + chars(64) + "\n-----END CERTIFICATE-----");
}

void testIdempotentAndComplete() {
    const std::string input = "HCLOUD_TOKEN=" + chars(64) + "\nurl=https://u:pw-123456@h/\nDE89 3704 0044 0532 0130 00";
    const Result first = run(input);
    check(first.findings.size() == 3, "drei Funde im Sammeltext, gefunden: " + std::to_string(first.findings.size()));
    const Result second = run(first.text);
    check(second.findings.empty(), "zweiter Durchlauf meldet nichts mehr");
    check(second.text == first.text, "zweiter Durchlauf ändert nichts");

    check(redact::patternNames().size() == redact::definedPatternCount(), "alle Muster kompilieren");
}

}  // namespace

int main() {
    const std::vector<std::function<void()>> tests = {
        testTelegramCcuScript,    testServiceTokens, testHeadersUrlsAndCommandLines, testKeyValueAndEnv,
        testPersonalAndFinancial, testKeys,          testNoFalsePositives,           testIdempotentAndComplete,
    };
    for (const auto& t : tests) {
        t();
    }
    std::printf("%d Prüfungen, %d Fehler\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
