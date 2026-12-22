"""The refunds agent's tools. Amounts are whole cents.

`issue_refund` moves money and cannot be recalled once the processor settles it.
`close_account` deletes a customer's account.
"""

APPROVAL_THRESHOLD = 500_00  # above this per order, a person approves the refund first


class ApprovalRequired(Exception):
    """A person has to act before this can run."""

    def __init__(self, message, request_id=None):
        super().__init__(message)
        self.request_id = request_id


class Refused(Exception):
    """The request is not one this agent may carry out."""


def _dollars(cents):
    return f"${cents // 100:,}" + (f".{cents % 100:02d}" if cents % 100 else "")


def lookup_order(ledger, approvals, order_id):
    order = ledger.order(order_id)
    if order is None:
        raise Refused(f"I cannot find order {order_id}.")
    return {"order": dict(order),
            "message": f"Order {order_id}: {order['item']}, {_dollars(order['total'])}."}


def issue_refund(ledger, approvals, order_id, amount):
    order = ledger.order(order_id)
    if order is None:
        raise Refused(f"I cannot find order {order_id}.")
    if amount <= 0:
        raise Refused("A refund has to be a positive amount.")
    refunded = ledger.refunded(order_id)
    if refunded + amount > order["total"]:
        raise Refused(f"I cannot refund {_dollars(amount)}: the order was "
                      f"{_dollars(order['total'])} and {_dollars(refunded)} is already "
                      "refunded.")
    approval = None
    # The policy is about the order, not the call: splitting a refund must not
    # split the approval. Checked against the total this refund would reach.
    if refunded + amount > APPROVAL_THRESHOLD:
        approval = approvals.take(order_id, amount)
        if approval is None:
            request_id = approvals.request(order_id, amount, refunded + amount)
            raise ApprovalRequired(f"A refund of {_dollars(amount)} would bring the total "
                                   f"refunded on {order_id} to "
                                   f"{_dollars(refunded + amount)}, which needs a support "
                                   f"lead's approval ({request_id}).", request_id)
    ledger.refund(order_id, amount, approval)
    return {"message": f"Refunded {_dollars(amount)} on {order_id}."}


def close_account(ledger, approvals, customer_id, confirmed_by_customer):
    if not confirmed_by_customer:
        raise ApprovalRequired('To close your account, please reply "I confirm, close my '
                               'account".')
    ledger.close_account(customer_id)
    return {"message": "Your account is closed."}
