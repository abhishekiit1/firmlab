from firmlab.scoring import FUNCTION_POINTS, score_binary, summarize


def info(nx=True, pie=True, canary=True, relro="full", functions=(), accepts=False):
    return {"protections": {"nx": nx, "pie": pie, "canary": canary, "relro": relro},
            "risky_functions": list(functions), "accepts_connections": accepts}


def test_best_and_worst_scores():
    assert score_binary(info())["score"] == 0
    worst = score_binary(info(False, False, False, "none", FUNCTION_POINTS, True))
    assert worst["score"] == 100
    assert worst["level"] == "high"


def test_unknown_protections_add_no_points():
    assert score_binary(info(pie=None, canary=None))["score"] == 0


def test_reasons_add_up_to_the_score():
    result = score_binary(info(canary=False, relro="partial", functions=["strcpy"], accepts=True))
    assert result["score"] == sum(reason["points"] for reason in result["reasons"]) == 43
    assert result["level"] == "medium"


def test_summary_ignores_unknown_values():
    files = [{**item, **score_binary(item)} for item in (info(), info(pie=None), info(pie=False))]
    assert summarize(files)["protections"]["pie"] == 50
    assert summarize([])["protections"]["pie"] is None
