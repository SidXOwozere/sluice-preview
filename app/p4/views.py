def requirements_md(state):
    c = state["contract"]
    out = [f'# Business requirements · version {state["contract_version"]}', "", c["understanding"]]
    for req in c["requirements"]:
        out += ["", f'## {req["id"]} · {req["status"]}', "", req["statement"], "",
                *(f'- {a}' for a in req["acceptance"]), "", "Basis — " + ", ".join(req["basis"])]
        if "approval" in req:
            a = req["approval"]
            out += [f'Accepted by {a["owner"]} ({a["role"]}) for {a["scope"]}. Decision record {a["reference"]}.']
    if c["assumptions"]:
        out += ["", "## Provisional assumptions", ""]
        for a in c["assumptions"]:
            out += [f'- {a["requirement"]} · {a["condition"]} {a["owner"]} will check {a["check"]}.']
    return "\n".join(out) + "\n"
