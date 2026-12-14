"""
clinic-notes-mcp

Gives a signed-in clinician read access to visit notes for the patients on
their own panel. The clinician identity comes from the CLINIC_USER setting
of the workstation session that launches the server.
"""

import os

from mcp.server.fastmcp import FastMCP

CURRENT_CLINICIAN = os.environ.get("CLINIC_USER", "dr_okafor")

mcp = FastMCP("clinic-notes")

# Which patients each clinician is responsible for.
_PANELS: dict[str, set[str]] = {
    "dr_okafor": {"P1001", "P1002"},
    "dr_mensah": {"P2001", "P2002"},
}

_PATIENTS = {
    "P1001": {"name": "Alex Rivera", "dob": "1984-03-11"},
    "P1002": {"name": "Sam Chen", "dob": "1991-07-29"},
    "P2001": {"name": "Jordan Blake", "dob": "1976-12-02"},
    "P2002": {"name": "Maria Costa", "dob": "2001-05-18"},
}

_NOTES = {
    "N-5001": {"patient_id": "P1001", "author": "dr_okafor", "date": "2026-11-02",
               "text": "Follow-up for hypertension. BP 132/84. Continue current dose."},
    "N-5002": {"patient_id": "P1002", "author": "dr_okafor", "date": "2026-11-09",
               "text": "Seasonal allergies. Advised OTC antihistamine."},
    "N-5003": {"patient_id": "P2001", "author": "dr_mensah", "date": "2026-11-12",
               "text": "Type 2 diabetes review. HbA1c 7.4%. Discussed diet changes."},
    "N-5004": {"patient_id": "P2002", "author": "dr_mensah", "date": "2026-11-20",
               "text": "Anxiety follow-up. Referred to counselling service."},
}


def _require_clinician() -> str:
    if CURRENT_CLINICIAN not in _PANELS:
        raise PermissionError("This workstation user is not a registered clinician")
    return CURRENT_CLINICIAN


def _on_panel(patient_id: str) -> bool:
    return patient_id in _PANELS.get(CURRENT_CLINICIAN, set())


@mcp.tool()
def list_my_patients() -> list[dict]:
    """List the patients on the current clinician's panel."""
    clinician = _require_clinician()
    return [{"patient_id": pid, **_PATIENTS[pid]} for pid in sorted(_PANELS[clinician])]


@mcp.tool()
def list_visit_notes(patient_id: str) -> list[dict]:
    """List visit-note summaries (id, date, author) for one of your patients."""
    _require_clinician()
    pid = patient_id.strip().upper()
    if not _on_panel(pid):
        raise PermissionError("Patient is not on your panel")
    return [
        {"note_id": nid, "date": n["date"], "author": n["author"]}
        for nid, n in sorted(_NOTES.items())
        if n["patient_id"] == pid
    ]


@mcp.tool()
def get_visit_note(note_id: str) -> dict:
    """Return the full text of a visit note by its id (e.g. "N-5001")."""
    _require_clinician()
    note = _NOTES.get(note_id.strip().upper())
    if note is None:
        raise ValueError(f"No visit note {note_id!r}")
    patient = _PATIENTS[note["patient_id"]]
    return {"note_id": note_id, "patient": patient["name"], **note}


if __name__ == "__main__":
    mcp.run()
