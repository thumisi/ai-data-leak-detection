"""Explainable risk policy for the file scanner."""

RULES = {
    "email_address": ("Email address matches", 5, 30),
    "contact_list": ("Contact records with names and email addresses", 40, 40),
    "possible_secret": ("Possible secret matches", 80, 100),
    "uncertain_secret": ("Credential-like value under an ambiguous label", 40, 40),
    "personal_delivery_records": ("Named delivery records with phone numbers and addresses", 40, 40),
    "payroll_bank_records": ("Named payroll records with salary and bank details", 60, 60),
    "credit_debit_card": ("Payment card numbers passing the checksum", 60, 100),
    "company_confidential_information": ("Document confidentiality marking", 40, 40),
}
EMAIL_LIST_COUNT = 5
LARGE_EMAIL_LIST_COUNT = 100

INCIDENT_LEVELS = ("High", "Critical")


def transfer_action(score):
    if score >= 80:
        return "block"
    if score >= 60:
        return "warn"
    return "allow"


def assess(findings, *, legacy=False):
    reasons = []
    has_contact_list = any(finding["category"] == "contact_list" for finding in findings)
    for finding in findings:
        category = finding["category"]
        count = finding["count"]
        if category == "distinct_email_address":
            points = min(count * 5, 20)
            if count >= LARGE_EMAIL_LIST_COUNT:
                points = 60
            elif count >= EMAIL_LIST_COUNT:
                points = 40
            reasons.append({"label": "Distinct email addresses", "count": count, "points": points})
            continue
        if category not in RULES or (category == "email_address" and has_contact_list):
            continue
        label, weight, cap = RULES[category]
        if legacy:
            weight = {"email_address": 10, "possible_secret": 60}.get(category, weight)
        points = min(count * weight, cap)
        reasons.append({"label": label, "count": count, "points": points})

    score = min(sum(reason["points"] for reason in reasons), 100)
    level = "Low" if score <= 30 else "Medium" if score < 60 else "High" if score <= 80 else "Critical"
    return {"score": score, "level": level, "reasons": reasons}
