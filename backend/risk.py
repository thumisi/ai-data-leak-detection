"""Explainable risk policy for the file scanner."""


RULES = {
    "email_address": ("Email address matches", 5, 30),
    "contact_list": ("Contact records with names and email addresses", 40, 40),
    "possible_secret": ("Possible secret matches", 60, 100),
    "uncertain_secret": ("Credential-like value under an ambiguous label", 40, 40),
    "personal_delivery_records": (
        "Named delivery records with phone numbers and addresses", 40, 40
    ),
    "payroll_bank_records": (
        "Named payroll records with salary and bank details", 60, 60
    ),

    # Additional sensitive data categories
    "credit_debit_card": (
        "Credit/debit card numbers detected", 60, 100
    ),
    "company_confidential_information": (
        "Company confidential information indicators detected", 30, 60
    ),
}

EMAIL_WARN_COUNT = 5
EMAIL_BLOCK_COUNT = 100

TRANSFER_ACTIONS = {"Low": "allow", "Medium": "warn", "High": "block", "Critical": "block"}
INCIDENT_LEVELS = ("High", "Critical")


def assess(findings, *, legacy=False):
    reasons = []
    has_contact_list = any(finding["category"] == "contact_list" for finding in findings)
    for finding in findings:
        category = finding["category"]
        count = finding["count"]
        if category == "distinct_email_address":
            points = min(count * 5, 20)
            if count >= EMAIL_BLOCK_COUNT:
                points = 60
            elif count >= EMAIL_WARN_COUNT:
                points = 40
            reasons.append({"label": "Distinct email addresses", "count": count, "points": points})
            continue
        if category not in RULES or (category == "email_address" and has_contact_list):
            continue
        label, weight, cap = RULES[category]
        if category == "email_address"  and legacy:
            weight = 10
        points = min(count * weight, cap)
        reasons.append({"label": label, "count": count, "points": points})

    score = min(sum(reason["points"] for reason in reasons), 100)
    level = "Low" if score <= 30 else "Medium" if score < 60 else "High" if score <= 80 else "Critical"
    return {"score": score, "level": level, "reasons": reasons}
