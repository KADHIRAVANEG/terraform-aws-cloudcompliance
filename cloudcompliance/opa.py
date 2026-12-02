import json
import subprocess
import tempfile
from pathlib import Path
from rich.console import Console

console = Console()

def evaluate_rego(tfstate_path: str, rego_path: str) -> dict:
    """Evaluates terraform state against a custom Rego policy using the OPA CLI."""
    if not Path(rego_path).exists():
        raise FileNotFoundError(f"Rego file not found at {rego_path}")

    try:
        # Check if opa is installed
        subprocess.run(["opa", "version"], capture_output=True, check=True)
    except (subprocess.CalledProcessError, FileNotFoundError):
        raise RuntimeError("OPA is required when a custom Rego policy is requested")

    try:
        # Evaluate opa with data (tfstate) and policy (rego)
        # Assuming the rego file defines a rule `deny` or `violations` in package `compliance`
        result = subprocess.run(
            ["opa", "eval", "-i", tfstate_path, "-d", rego_path, "data.compliance.violations"],
            capture_output=True,
            text=True,
            check=True
        )
        output = json.loads(result.stdout)
        
        # Parse results
        values = output.get("result", [])
        if not values or not values[0].get("expressions"):
            raise ValueError("Policy must define data.compliance.violations")
        violations = values[0]["expressions"][0].get("value")
        if not isinstance(violations, list):
            raise ValueError("data.compliance.violations must return an array or set")
        
        return {"violations": violations}
        
    except Exception as e:
        raise RuntimeError(f"Custom Rego evaluation failed: {e}") from e
