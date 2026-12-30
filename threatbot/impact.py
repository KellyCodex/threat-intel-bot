"""The risk to the business, built from what the stack file says about each system.

These describe what could happen, not legal or financial conclusions, and never ask
the reader to do anything.
A blank column is reported as "not recorded", never filled in with a guess.
"""
import re

# Amounts checked December 30, 2026. Check them again each January.
# IBM Cost of a Data Breach: 2026 report for the averages, 2025 report for the cost per record
US_BREACH = "$11.5 million"
PER_RECORD = "$160"
# California Civil Code 1798.150, dollars per person: (first day in force, lowest, highest)
CALIFORNIA = [("2027-01-01", 114, 855), ("2025-01-01", 107, 799)]

# Kind of information -> words that suggest it
KINDS = {
    "health": r"patient|health|medical|clinical|phi|insurance claims?",
    "cards": r"cards?|pci|cardholder",
    "personal": r"customers?|clients?|patient|personal|pii|names?|address(es)?|ssn|social security|emails?|users?",
    "employee": r"employees?|staff|payroll|hr|personnel",
    "defense": r"defen[sc]e|military|cui|controlled unclassified|itar|export.controlled",
    "contract": r"contracts?|partners?|vendors?|suppliers?|confidential",
    "secret": r"source code|trade secrets?|designs?|intellectual property|ip",
    "money": r"payments?|billing|invoices?|bank(ing)?|financial|revenue|payroll|cards?|insurance claims?",
}
CUSTOMER = re.compile(r"\b(customers?|clients?|patients?|members?|shoppers?|guests?|subscribers?)\b", re.I)


def holds_nothing(item):
    return bool(re.match(r"\s*(none|no|n/a)\b", item["data"], re.I))


def kinds(item):
    if holds_nothing(item):
        return set()
    return {k for k, pattern in KINDS.items() if re.search(rf"\b({pattern})\b", item["data"], re.I)}


def affects_customers(item):
    """True, False, or None when the stack file doesn't say."""
    text = " ".join([item["used_for"], item["if_down"], "" if holds_nothing(item) else item["data"]])
    if CUSTOMER.search(text):
        return True
    return False if item["data"].strip() and item["if_down"].strip() else None


def join(names):
    names = list(names)
    return " and ".join([", ".join(names[:-1]), names[-1]] if len(names) > 1 else names)


def which(names, total):
    """Names up to two systems. Beyond that a count reads faster, and the table has the names."""
    names = list(names)
    if len(names) <= 2:
        return join(names)
    return "all of these systems" if len(names) == total else f"{len(names)} of these systems"


def at_risk(items):
    """What the business stands to lose, for the headline: 'customer service, personal information and our reputation'."""
    found = {k for i in items for k in kinds(i)}
    out = ["customer service"] if any(affects_customers(i) for i in items) else []
    names = [("defense", "defense information"), ("health", "health information"), ("cards", "payment card data"),
             ("personal", "personal information"), ("employee", "employee information"), ("money", "financial information"),
             ("secret", "trade secrets")]
    info = next((name for k, name in names if k in found), None)
    if not info and any(i["data"].strip() and not holds_nothing(i) for i in items):
        info = "internal information"
    out += [info] if info else []
    return join([*(out or ["business operations"]), "our reputation"])


def millions(n):
    return f"${n / 1e6:.1f} million"


def california(day):
    """Lowest and highest damages per person on this date."""
    return next(((lo, hi) for start, lo, hi in CALIFORNIA if day >= start), CALIFORNIA[-1][1:])


def fines(items, day):
    """Returns [(rule, possible cost, reporting deadline)] for the kinds of information on these systems.

    These are the limits set by law, with the condition attached. They aren't an estimate for one event.
    """
    found = {k for i in items for k in kinds(i)}
    low, high = california(day)
    rows = []
    if "defense" in found:
        rows.append(("Defense contracts (DFARS, CMMC)",
                     "Three times the government's loss, plus $14,308 to $28,619 per claim, if we misstated our security "
                     "(False Claims Act). Contracts could also be lost", "72 hours, to the Defense Department"))
    if "health" in found:
        rows.append(("Health information (HIPAA)", "$145 to $2,190,294 per violation, depending on fault",
                     "60 days, to patients and regulators"))
    if "cards" in found:
        rows.append(("Payment cards (PCI DSS)", "Set by our bank and the card brands. We could also lose the right to take cards",
                     "Right away, to our bank"))
    if "personal" in found:
        rows.append(("California residents (CCPA)",
                     f"${low} to ${high} per person if data such as Social Security numbers was stolen unencrypted because of weak "
                     f"security. That's {millions(low * 10000)} to {millions(high * 10000)} for every 10,000 people",
                     "30 days, to the people affected"))
        rows.append(("European residents (GDPR)", "Up to \u20ac20 million or 4% of yearly worldwide revenue, whichever is higher",
                     "72 hours, to the regulator"))
    if "contract" in found:
        rows.append(("Partner contracts", "Set by each contract's confidentiality terms", "Set by each contract"))
    return rows


def by_team(items, day):
    """Returns [(business area, risk)] for the urgent systems."""
    found = {k for i in items for k in kinds(i)}
    total = len(items)
    everything = which([i["asset"] for i in items], total)
    holding = [i["asset"] for i in items if i["data"].strip() and not holds_nothing(i)]
    blank = [i["asset"] for i in items if not i["data"].strip()]
    yes = [i["asset"] for i in items if affects_customers(i)]
    unsure = [i["asset"] for i in items if affects_customers(i) is None]

    brand = "News of a breach could bring press coverage and cost us trust with customers, partners and investors."
    if yes:
        brand += f" Customers would notice an outage of {which(yes, total)} directly."

    legal = []
    if holding:
        legal.append(f"Information is at risk on {which(holding, total)}. If it was taken, we could face lawsuits, fines and "
                     "a duty to notify the people affected.")
    if "personal" in found:
        low, high = california(day)
        legal.append(f"In California, damages can run from ${low} to ${high} per person. Page 2 has the details.")
    if "secret" in found:
        legal.append("Stolen source code or designs could weaken our trade secret protection.")
    if blank:
        legal.append(f"We don't have a record of what information is on {which(blank, total)}.")
    if not legal:
        legal.append("No sensitive information is recorded on these systems, but they could lead to others that hold it.")

    finance = (f"The average US breach costs {US_BREACH} (IBM, 2026) in investigation, downtime, legal work and lost business. "
               "That's an industry average, not our estimate.")
    if found & {"personal", "health"}:
        finance += f" The global average per customer record is {PER_RECORD} (IBM, 2025)."
    money = [i["asset"] for i in items if "money" in kinds(i)]
    if money:
        finance += f" Payment or billing information is on {which(money, total)}, so fraud is a risk too."

    customers = []
    if yes:
        customers.append(f"Customers could be affected through {which(yes, total)}. Renewals and new deals could slow while "
                         "customers ask about our security.")
    if unsure:
        customers.append(f"We don't have a record of whether customers depend on {which(unsure, total)}.")

    teams = [("Corporate and Brand", brand), ("Legal", " ".join(legal)), ("Finance", finance),
             ("Operations", f"We may have to take {everything} offline to contain or repair {'it' if total == 1 else 'them'}, "
                            "which means lost work time and missed deadlines."),
             ("Sales and Customer Success",
              " ".join(customers) or "No customer impact is recorded for these systems.")]
    staff = [i["asset"] for i in items if "employee" in kinds(i)]
    if staff:
        teams.append(("HR", f"Employee information is on {which(staff, total)}. If it was taken, we'd have to tell staff, "
                            "and they could face identity theft."))
    return teams
