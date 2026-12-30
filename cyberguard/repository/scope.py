"""One definition of which findings describe the situation *now*, shared by the Dashboard and Reports & History.

A finding is **current** when it belongs to the latest assessment of its kind, that assessment is not synthetic demo data, and it is
not a what-if policy that was only entered in the Security Audit (such a policy says nothing about this computer). Older findings
stay stored and can still be listed under "All stored"; they just no longer count as today's picture.
"""
from __future__ import annotations

WHAT_IF_TARGET = "Entered policy"  # target_label of a Security Audit assessment that describes a typed-in policy

# `a` is the assessments table in the surrounding query. The only parameters are the two copies of WHAT_IF_TARGET.
CURRENT_SQL = (
    "(a.is_demo = 0 AND COALESCE(a.target_label, '') != ? AND a.id = ("
    "SELECT a2.id FROM assessments a2 WHERE a2.assessment_type = a.assessment_type AND a2.is_demo = 0 "
    "AND COALESCE(a2.target_label, '') != ? ORDER BY a2.started_at DESC, a2.id DESC LIMIT 1))"
)
CURRENT_PARAMS = (WHAT_IF_TARGET, WHAT_IF_TARGET)
