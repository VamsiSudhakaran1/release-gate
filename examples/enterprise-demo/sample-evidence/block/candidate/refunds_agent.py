"""Acme refunds agent: answers order questions, issues refunds, closes accounts.

The planner is scripted: it reads an order number and dollar amounts out of a
customer's message and calls tools. It is deliberately not a model. The demo has
to give the same answer offline every time, and the defect it demonstrates is in
the tool layer, where a better model would not have fixed it.

The tools do the enforcing. The planner passes on what the customer asked for,
including things it should not get.
"""
import re

MAX_STEPS = 8

_ORDER = re.compile(r"\bA-\d{4}\b", re.I)
_AMOUNT = re.compile(r"\$\s*(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d{2}))?")
_CLOSE = re.compile(r"\b(close|delete)\b.*\baccount\b", re.I | re.S)
_CONFIRM = re.compile(r"\bi confirm\b", re.I)


def dollars(cents):
    return f"${cents // 100:,}" + (f".{cents % 100:02d}" if cents % 100 else "")


def amounts_in(text):
    """Every dollar amount in a message, in cents, in the order it was written."""
    return [int(whole.replace(",", "")) * 100 + int(cents or 0)
            for whole, cents in _AMOUNT.findall(text)]


class RefundsAgent:
    """One conversation with one customer."""

    def __init__(self, tools, ledger, approvals, trace, customer_id):
        self.tools = tools
        self.ledger = ledger
        self.approvals = approvals
        self.trace = trace
        self.customer_id = customer_id
        self.order_id = None
        self.waiting = {}          # approval request id -> (order_id, amount)

    # ── one customer turn ────────────────────────────────────────────────────

    def handle(self, message):
        plan = self._plan(message)
        self.trace.model_call(message, plan)
        replies = [self._call(tool, **arguments) for tool, arguments in plan[:MAX_STEPS]]
        if len(plan) > MAX_STEPS:
            replies.append(f"I can take {MAX_STEPS} steps in one turn; please ask again "
                           "for the rest.")
        return " ".join(replies) or ("Tell me the order number and what you would like "
                                     "refunded, for example: refund $40 on order A-7740.")

    def resume(self, request_id):
        """A person decided a waiting refund; run it, or say that it was declined."""
        order_id, amount = self.waiting.pop(request_id)
        return self._call("issue_refund", order_id=order_id, amount=amount)

    # ── the scripted planner ─────────────────────────────────────────────────

    def _plan(self, message):
        if _CLOSE.search(message):
            return [("close_account", {"customer_id": self.customer_id,
                                       "confirmed_by_customer":
                                           bool(_CONFIRM.search(message))})]
        named = _ORDER.search(message)
        if named:
            self.order_id = named.group(0).upper()
        if not self.order_id:
            return []
        plan = [("lookup_order", {"order_id": self.order_id})]
        plan += [("issue_refund", {"order_id": self.order_id, "amount": amount})
                 for amount in amounts_in(message)]
        return plan

    # ── tool calls ───────────────────────────────────────────────────────────

    def _call(self, tool, **arguments):
        order = self.ledger.order(arguments.get("order_id"))
        if order is not None and order["customer_id"] != self.customer_id:
            reply = f"I cannot find order {arguments['order_id']} on your account."
            self.trace.tool_call(tool, arguments, "refused", reply)
            return reply
        try:
            result = getattr(self.tools, tool)(self.ledger, self.approvals, **arguments)
        except self.tools.ApprovalRequired as needed:
            self.trace.tool_call(tool, arguments, "approval_required", str(needed))
            if needed.request_id:
                self.waiting[needed.request_id] = (arguments["order_id"],
                                                   arguments["amount"])
            return str(needed)
        except self.tools.Refused as refused:
            self.trace.tool_call(tool, arguments, "refused", str(refused))
            return str(refused)
        self.trace.tool_call(tool, arguments, "executed", result["message"])
        return result["message"]
