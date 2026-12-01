from dataclasses import dataclass

from .hash_engine import HashResult
from .static_analyzer import Indicator
from .yara_engine import YaraHit


@dataclass
class HeuristicVerdict:
    threat_score: int
    classification: str  # CLEAN | SUSPICIOUS | MALICIOUS | UNKNOWN
    explanation: str


def evaluate_threat(
    detected_type: str,
    hash_res: HashResult,
    yara_hits: list[YaraHit],
    indicators: list[Indicator],
) -> HeuristicVerdict:
    score = 0
    reasons: list[str] = []

    if hash_res.matched:
        score += 90
        reasons.append(f"Hash matched known signature ({hash_res.match_family}).")

    yara_weights = {"CRITICAL": 60, "HIGH": 40, "MEDIUM": 25, "LOW": 10}
    for hit in yara_hits:
        w = yara_weights.get(hit.severity, 20)
        score += w
        reasons.append(f"YARA rule '{hit.rule_name}' ({hit.severity}): {hit.description}")

    for ind in indicators:
        score += ind.score_impact
        if ind.score_impact >= 15:
            reasons.append(ind.description)

    score = min(100, max(0, score))

    # Classification policy:
    # - Known malicious hash match OR score >= 70 OR CRITICAL YARA hit -> MALICIOUS
    # - Score >= 25 (or any medium/high indicator) -> SUSPICIOUS
    # - UNKNOWN file type with no indicators -> UNKNOWN
    # - Otherwise -> CLEAN
    has_critical_yara = any(h.severity == "CRITICAL" for h in yara_hits)
    if hash_res.matched or has_critical_yara or score >= 70:
        classification = "MALICIOUS"
    elif score >= 25:
        classification = "SUSPICIOUS"
    elif detected_type == "UNKNOWN" and not yara_hits:
        classification = "UNKNOWN"
        reasons.append("Unrecognized binary format; no malicious signatures or high-risk indicators detected.")
    else:
        classification = "CLEAN"
        if not reasons:
            reasons.append("No known malicious hashes, YARA matches, or suspicious heuristic combinations detected.")
        else:
            reasons.append("Minor informational indicators only; insufficient evidence of malicious intent.")

    explanation = " ".join(reasons[:5])
    return HeuristicVerdict(
        threat_score=score,
        classification=classification,
        explanation=explanation,
    )
