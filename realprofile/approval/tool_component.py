"""The approval-tool component (milestone 2D; a DR-04 role).

Runs under the dedicated approver identity inside the confined
profile and serves the approval tool's COV-ATH-07 sequence over
its request channel. The component holds no key and signs
nothing: custody produces signatures under enrolled credentials,
the writer records the acts, and this component owns the
sequence, the display ceremony, and the decision binding.

Its status response carries the codec artifact identity and the
runtime module audit of its own process: the tool reaches the
codec only through the Layer-2 boundary module (its R1 work),
and the audit is the evidence.
"""

from __future__ import annotations

from realprofile.approval.tool import ApprovalTool, ToolRefusal
from realprofile.trustroots.channel import Channel
from realprofile.txlayer import boundary


class ToolComponent:
    def __init__(self):
        self.tool = ApprovalTool()

    def status(self, ctx) -> dict:
        audit = boundary.loaded_module_audit()
        return {
            "role": "approval-tool",
            "milestone": "2D",
            "artifact": boundary.artifact_identity(),
            "xrpl_modules_loaded": audit["xrpl_module_count"],
            "forbidden_loaded": audit["forbidden_loaded"],
            "sessions": {sid: s.state
                         for sid, s in self.tool.sessions.items()},
        }

    def handle(self, ctx, msg: dict) -> dict:
        op = msg.get("op")
        try:
            if op == "status":
                return self.status(ctx)
            if op == "begin":
                return self.tool.begin(
                    msg["session"],
                    bytes.fromhex(msg["body"]),
                    bytes.fromhex(msg["r1"]),
                    msg["context"])
            if op == "display":
                return self.tool.display(msg["session"])
            if op == "decide":
                return self.tool.decide(
                    msg["session"], msg["token"], msg["decision"])
            if op == "modify":
                return self.tool.modify(
                    msg["session"],
                    bytes.fromhex(msg["body"]) if msg.get("body")
                    else None,
                    bytes.fromhex(msg["r1"]) if msg.get("r1")
                    else None)
            if op == "assemble":
                return self.tool.assemble(
                    msg["session"], msg["signature"],
                    int(msg["issuance_ledger"]))
            return {"error": f"unknown op: {op!r}"}
        except ToolRefusal as exc:
            return {"refused": f"{exc.step}: {exc.reason}"}
        except KeyError as exc:
            return {"refused": f"missing session or field: {exc}"}


def run(ctx) -> int:
    comp = ToolComponent()
    req = Channel(ctx.req.fileno())
    resp = Channel(ctx.resp.fileno())
    while True:
        msg = req.read_msg()
        if msg is None or msg.get("op") == "shutdown":
            return 0
        resp.write_msg(comp.handle(ctx, msg))
