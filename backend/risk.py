
"""Explainable risk policy for the file scanner."""

RULES = {
    "email_address": ("Email address matches", 5, 30),
    "contact_list": ("Contact records with names and email addresses", 40, 40),
    "possible_secret": ("Possible secret matches", 80, 100),
    "uncertain_secret": ("Credential-like value under an ambiguous label", 40, 40),

    "personal_delivery_records": (
        "Named delivery records with phone numbers and addresses", 60, 60
    ),
    "payroll_bank_records": (
        "Named payroll records with salary and bank details", 60, 60
    ),

    # Credit/debit card detection
    "credit_debit_card": (
        "Credit/debit card numbers detected", 60, 100
    ),

    # CHANGED: Confidential information now triggers a warning.
    "company_confidential_information": (
        "Company confidential information detected", 60, 60
    ),
}

# Email list detection thresholds
EMAIL_LIST_COUNT = 5
LARGE_EMAIL_LIST_COUNT = 100

INCIDENT_LEVELS = ("High", "Critical")


def transfer_action(score):
    """Determine the recommended action based on risk score."""

    if score >= 80:
        return "block"

    if score >= 60:
        return "warn"

    return "allow"


def assess(findings, *, legacy=False):
    """Calculate risk score and explain the reasons."""

    reasons = []

    has_contact_list = any(
        finding["category"] == "contact_list"
        for finding in findings
    )

    for finding in findings:
        category = finding["category"]
        count = finding["count"]

        # Handle distinct email addresses separately.
        if category == "distinct_email_address":
            points = min(count * 5, 20)

            if count >= LARGE_EMAIL_LIST_COUNT:
                points = 60
            elif count >= EMAIL_LIST_COUNT:
                points = 40

            reasons.append({
                "label": "Distinct email addresses",
                "count": count,
                "points": points
            })
            continue

        # Ignore unknown categories and duplicate email findings
        # when a contact list has already been identified.
        if category not in RULES or (
            category == "email_address" and has_contact_list
        ):
            continue

        label, weight, cap = RULES[category]

        # Preserve legacy scoring behaviour.
        if legacy:
            weight = {
                "email_address": 10,
                "possible_secret": 60
            }.get(category, weight)

        points = min(count * weight, cap)

        reasons.append({
            "label": label,
            "count": count,
            "points": points
        })

    # Keep the total risk score within 0–100.
    score = min(
        sum(reason["points"] for reason in reasons),
        100
    )

    # Determine risk level.
    level = (
    "Low" if score <= 30
    else "Medium" if score < 80
    else "High" if score < 100
    else "Critical"
)

    return {
        "score": score,
        "level": level,
        "reasons": reasons
    }
