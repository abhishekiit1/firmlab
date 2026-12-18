"""Turn inspection results into a 0-100 risk score with reasons."""

# The maximum is exactly 100: protections 55, functions 30, exposure 15.
MISSING_NX = 20
MISSING_CANARY = 15
MISSING_PIE = 10
NO_RELRO = 10
PARTIAL_RELRO = 5
ACCEPTS_CONNECTIONS = 15
FUNCTION_POINTS = {
    "gets": 20,
    "system": 10, "popen": 10,
    "strcpy": 8, "strcat": 8,
    "sprintf": 6, "vsprintf": 6,
}
FUNCTION_CAP = 30

HIGH = 60
MEDIUM = 35


def score_binary(info: dict) -> dict:
    """Return the score, its level, and every reason with its points."""
    protections = info["protections"]
    reasons = []
    # "is False" matters: None means unknown, which should not add points.
    if protections["nx"] is False:
        reasons.append(("Asks for an executable stack (no NX)", MISSING_NX))
    if protections["canary"] is False:
        reasons.append(("No stack canary found", MISSING_CANARY))
    if protections["pie"] is False:
        reasons.append(("Loads at a fixed address (no PIE)", MISSING_PIE))
    if protections["relro"] == "none":
        reasons.append(("No RELRO", NO_RELRO))
    elif protections["relro"] == "partial":
        reasons.append(("Only partial RELRO", PARTIAL_RELRO))

    functions = info["risky_functions"]
    if functions:
        total = sum(FUNCTION_POINTS[name] for name in functions)
        text = f"Imports {', '.join(functions)}"
        if total > FUNCTION_CAP:
            text += f" ({total} points, limited to {FUNCTION_CAP})"
        reasons.append((text, min(total, FUNCTION_CAP)))
    if info["accepts_connections"]:
        reasons.append(("Can accept incoming connections", ACCEPTS_CONNECTIONS))

    score = sum(points for _, points in reasons)
    level = "high" if score >= HIGH else "medium" if score >= MEDIUM else "low"
    return {
        "score": score,
        "level": level,
        "reasons": [{"text": text, "points": points} for text, points in reasons],
    }


def summarize(files: list[dict]) -> dict:
    """Count risk levels and the share of files with each protection."""
    def share(name: str, wanted=True) -> dict:
        known = [item["protections"][name] for item in files
                 if item["protections"][name] is not None]
        count = known.count(wanted)
        percent = round(100 * count / len(known)) if known else None
        # Never round 390 of 391 up to "100%", or 1 of 391 down to "0%".
        if 0 < count < len(known):
            percent = min(max(percent, 1), 99)
        return {"count": count, "known": len(known), "percent": percent}

    return {
        "total": len(files),
        "levels": {level: sum(item["level"] == level for item in files)
                   for level in ("high", "medium", "low")},
        "protections": {
            "nx": share("nx"),
            "canary": share("canary"),
            "pie": share("pie"),
            "relro": share("relro", "full"),
        },
    }
