"""Versioned mappings from internal policy identifiers to framework controls."""

MAPPING_VERSION = "1.0.0"

CONTROL_MAPPINGS = {
    "soc2": {},
    "hipaa": {"CC6.1": "164.312(a)(1)", "CC6.7": "164.312(a)(2)(iv)"},
    "pcidss": {"CC6.1": "Req-1", "CC6.7": "Req-3"},
}


def map_violations(violations: dict, framework: str) -> dict:
    mapping = CONTROL_MAPPINGS[framework]
    return {mapping.get(control, control): messages for control, messages in violations.items()}
