// Markus Weigl, Handbreit Softwarelösungen, Berlin 2026
//
// SecurityRedact – Erkennungs- und Schwärzungslogik.
// Bewusst ohne Windows-Abhängigkeiten, damit sie unter Linux und Windows
// gleichermaßen getestet werden kann.
#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace redact {

/// Platzhalter, der jeden erkannten Geheimwert ersetzt.
inline constexpr const char* kRedactedTag = "[REDACTED]";

/// Ein erkannter Geheimwert: Typ und eine gekürzte, maskierte Vorschau.
struct Finding {
    std::string typeName;
    std::string preview;
};

/// Ersetzt alle erkannten Geheimwerte in `input` durch kRedactedTag.
///
/// Gefundene Werte werden an `findings` angehängt. Bereits geschwärzte
/// Stellen werden nicht erneut gemeldet, ein zweiter Durchlauf über das
/// Ergebnis liefert also keine Funde mehr.
std::string redactText(const std::string& input, std::vector<Finding>& findings);

/// Namen aller aktiven Muster, in Prüfreihenfolge (für Doku und Tests).
std::vector<std::string> patternNames();

/// Anzahl der definierten Muster. Weicht patternNames().size() davon ab,
/// ließ sich ein Muster nicht kompilieren.
size_t definedPatternCount();

/// Prüft eine IBAN per Modulo-97-Verfahren (ISO 13616). Leerzeichen sind erlaubt.
bool isValidIban(const std::string& candidate);

}  // namespace redact
