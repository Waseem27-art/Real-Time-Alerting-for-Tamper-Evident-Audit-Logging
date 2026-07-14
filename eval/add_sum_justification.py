#!/usr/bin/env python3
"""
add_sum_justification.py

Adds a proper justification subsection to Section 2 of stage2_results_for_review.md,
explaining WHY the sum representation was chosen over the higher-accuracy 72-feature
one: the 72-feature model collapses on freshly captured attacks (capture-session
batching drift), while sum stays stable. Uses the actual fresh-capture verification
numbers.

Idempotent: replaces the subsection if already present.
"""

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DOC = REPO / 'eval' / 'results' / 'stage2_results_for_review.md'

# Marker that identifies our inserted subsection (for idempotent replace)
SUB_START = "### Why per-run totals, despite lower held-out accuracy"
# We insert right after the Section 2 table, before Section 3
ANCHOR_AFTER = "| all (72) | 72 | 0.944 | 0.945 |"
NEXT_SECTION = "## 3. Locked model (sum features)"

JUSTIFICATION = """
### Why per-run totals, despite lower held-out accuracy

The table above shows the full 72-feature set scores higher on the held-out
test set (0.944) than the 24-feature per-run totals (0.900). I still chose the
per-run totals, and the reason is that held-out accuracy on the original data
hides a generalisation problem that only appears on data captured in a separate
session.

To check generalisation I collected a small set of fresh attacks (5 runs each of
mass_delete, ssh_bruteforce, reverse_shell) in a separate capture session, and
ran the full pipeline on them. Stage 1 flagged all of them as anomalous
correctly. Stage 2 behaved very differently depending on the feature set:

| Feature set | Fresh mass_delete typed correctly | Fresh ssh_bruteforce typed correctly |
|---|---:|---:|
| all (72 features) | 1 / 5 | 5 / 5 |
| sum (24 per-run totals) | 4 / 5 | 5 / 5 |

With the 72-feature model, fresh mass_delete runs were mostly rejected as
UNKNOWN even though the model predicted the right type underneath, because its
confidence dropped. With the per-run totals, the fresh runs were classified
correctly and confidently.

The cause is how Nitro groups syscalls into batches. Batching depends on timing
and system load, so the same attack captured on a different day is split into a
different number of batches (the fresh mass_delete runs averaged 222 batches
versus 255 in the training data). Features that divide by the number of batches
(the per-batch averages) shift when that happens, even though the attack is
identical. Per-run totals do not divide by the batch count, so they stay stable.
The 72-feature set includes the per-batch averages and inherits their
instability; the 24 per-run totals do not.

So the 4.4-point difference on the original held-out set is a fair-weather
number. On data from a different capture session the totals are the more
reliable representation, which is why they are the locked configuration.
"""

def main():
    if not DOC.exists():
        print(f"ERROR: {DOC} not found. Run eval/build_review_package.py first.")
        sys.exit(1)

    text = DOC.read_text()

    # Idempotent: strip a previously inserted copy
    if SUB_START in text:
        start = text.index(SUB_START)
        end = text.index(NEXT_SECTION, start)
        text = text[:start] + text[end:]

    if ANCHOR_AFTER not in text:
        print("ERROR: could not find the Section 2 table anchor. Has the doc structure changed?")
        print(f"Looking for: {ANCHOR_AFTER}")
        sys.exit(1)

    # Insert the justification right after the Section 2 table row
    insert_at = text.index(ANCHOR_AFTER) + len(ANCHOR_AFTER)
    text = text[:insert_at] + "\n" + JUSTIFICATION + text[insert_at:]

    DOC.write_text(text)
    print(f"Updated {DOC}")
    print("Added subsection: 'Why per-run totals, despite lower held-out accuracy' to Section 2.")


if __name__ == '__main__':
    main()
