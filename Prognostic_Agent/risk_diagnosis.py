"""Human-readable security assessment from completed deterministic results only.

No scoring, evidence collection, new transitions, providers or response actions.
The report deliberately uses counts and supplied rule text, not raw event text
or user/host identifiers. It fits the existing explanation.summary field.
"""

HEADINGS = ("Assessment", "Why this score", "Observed findings", "Possible progression",
            "Uncertainty and limits", "What to verify")
STARTING_LABELS = {"T1059.001": "PowerShell execution", "T1078": "valid-account activity",
                   "T1003.001": "LSASS credential-access activity", "T1110": "authentication attempts"}


def _number(value):
    return f"{value:.2f}".rstrip("0").rstrip(".")


def build_risk_diagnosis(response, caveats):
    """Describe existing values; never derive a new score or severity category."""
    status = response["status"]
    score = response.get("risk_score")
    impact = response.get("impact_assessment") or {}
    contributions = impact.get("factor_contributions") or {}
    parts = [("behavioral assessment", contributions.get("analyst_behavior")),
             ("asset impact", contributions.get("technical_impact"))]
    if status == "abstained":
        assessment = "No supported path forecast. "
        assessment += ("No combined risk score is available." if score is None else
                       f"Retained impact-only assessment: {_number(score)}/100; this is not a forecast score.")
    else:
        assessment = ("Not scored: a combined assessment is unavailable." if score is None else
                      f"Contextual risk assessment: {_number(score)}/100.")
        assessment += " Assessment status: " + status + "."
        assessment += " This score is not a probability of future compromise."
    why = "; ".join(f"{name} contributes {_number(value)} points" if value is not None else
                    f"{name} contribution is unknown" for name, value in parts) + "."
    if all(value is not None for _, value in parts):
        why += " These are the recorded weighted contributions, already including asset impact once."
        cap = impact.get("benign_risk_cap")
        if cap is None and score is not None:
            why += f" Recorded calculation: {_number(parts[0][1])} + {_number(parts[1][1])} = {_number(score)}."
        if cap is not None and score is not None:
            why += f" The Analyst-benign cap is {_number(cap)}."
    else:
        why += " Missing contributions are not treated as zero or safe."
    why += " Asset impact uses the highest documented criticality among fresh asset records; the ranking index is not part of this score."
    references = response.get("evidence_references") or []
    path = response.get("predicted_path") if status != "abstained" else None
    usable = (response.get("diagnostics") or {}).get("usable_events")
    observed = f"{len(references)} supplied evidence records"
    observed += f", {usable} usable for transition analysis." if usable is not None else "; freshness coverage is unavailable."
    radius = response.get("blast_radius") or {}
    if radius.get("observed_count") is not None:
        observed += f" {radius['observed_count']} entities appear in the alert; their presence does not confirm compromise."
    if path:
        technique=path['starting_technique']
        label=STARTING_LABELS.get(technique,technique)
        observed += f" Analyst-supplied starting technique: {label} ({technique})."
    if path:
        steps = path.get("steps") or []
        sequence = [path["starting_technique"]] + [f"{step.get('name', step['technique_id'])} ({step['technique_id']})" for step in steps]
        progression = "If the activity is malicious and the prerequisites continue to hold, the selected hypothesis is " + " -> ".join(sequence) + ". "
        progression += " ".join(dict.fromkeys(step["rationale"] for step in steps if step.get("rationale")))
        horizon = (response.get("time_horizon") or {}).get("hours")
        if horizon is not None:
            progression += f" The {_number(horizon)}-hour window is the assessment horizon, not a predicted attack arrival time."
        if radius.get("potential_count") is not None:
            progression += f" {radius['potential_count']} additional entities are possibly reachable, not compromised."
        if radius.get("unknown_relationship_entities"):
            progression += " Reachability is incomplete; an empty potential list does not establish containment."
    else:
        progression = "No supported progression is selected. " + response.get("reason_detail", "The required evidence or prerequisites are unavailable.")
        progression += " This does not establish that the incident is safe."
    limits = response.get("reason_detail", "")
    if response.get("numeric_assessment_status"):
        limits += " Numeric assessment: " + response["numeric_assessment_status"] + "."
    codes = sorted({issue["code"] for issue in response.get("issues", []) if issue.get("code")})
    if codes:
        limits += " Recorded limitations: " + ", ".join(codes) + "."
    rejected = (response.get("diagnostics") or {}).get("rejected_transitions") or []
    guards = sorted({reason for item in rejected for reason in item.get("reasons", []) if "unresolved" in reason})
    if guards:
        limits += " Unresolved prerequisites on rejected candidates: " + ", ".join(guards) + "."
    if any(code.startswith("llm_") for code in codes):
        limits += " Optional explanation issues do not change the numeric assessment."
    limits += " " + " ".join(caveats)
    checks = "Verify the source evidence and whether the activity was authorized. Confirm current account privileges, asset criticality and host protections."
    if guards or radius.get("unknown_relationship_entities"):
        checks += " Resolve missing inventory, reachability or prerequisite evidence before relying on the path."
    checks += " Review response options through the existing human approval process; this assessment executes no action."
    values = (assessment, why, observed, progression, limits, checks)
    return "\n\n".join(f"{heading}: {text}" for heading, text in zip(HEADINGS, values))
