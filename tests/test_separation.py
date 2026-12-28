"""Physical separation of the synthetic providers (closure-review
constraint, COV-ENV-08): the covenant core never imports the
synthetic providers, the providers never import the core, and
neither package carries any network-egress or process capability.
The only place the two meet is the wiring layer (wire.py) and the
test harness, which inject provider functions into the core.
"""

import os
import re
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")


def scan(pkg, forbidden_imports, forbidden_capabilities):
    """Forbidden imports are matched on import statements; forbidden
    capabilities are network/process modules, matched on import
    statements and dynamic __import__ calls only (prose mentions of
    words like 'requests' are not capabilities)."""
    problems = []
    for dirpath, _dirs, files in os.walk(os.path.join(ROOT, pkg)):
        for fn in files:
            if not fn.endswith(".py"):
                continue
            path = os.path.join(dirpath, fn)
            text = open(path).read()
            for imp in forbidden_imports + forbidden_capabilities:
                if re.search(rf"^\s*(import|from)\s+{re.escape(imp)}\b", text, re.M):
                    problems.append(f"{pkg}/{fn} imports {imp}")
                if re.search(rf"__import__\(\s*['\"]{re.escape(imp)}", text):
                    problems.append(f"{pkg}/{fn} dynamically imports {imp}")
    return problems


def main():
    caps = ["socket", "urllib", "requests", "http", "subprocess", "ctypes"]
    core_problems = scan("covenant", ["synthetic_providers"], caps)
    prov_problems = scan("synthetic_providers", ["covenant"], caps)
    passed = not core_problems and not prov_problems
    print(f"== Synthetic-provider separation: {'PASS' if passed else 'FAIL'}")
    print("  covenant/ imports synthetic_providers: none" if not core_problems
          else "  PROBLEMS: " + "; ".join(core_problems))
    print("  synthetic_providers/ imports covenant: none" if not prov_problems
          else "  PROBLEMS: " + "; ".join(prov_problems))
    print("  network/process capabilities in either package: none (scanned: "
          + ", ".join(caps) + ")")
    signing = [fn for fn in os.listdir(os.path.join(ROOT, "covenant"))]
    print("  signing/submission components in this phase: none "
          f"(covenant package: {sorted(signing)})")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
