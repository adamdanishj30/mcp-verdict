"""
loan-calc-mcp

Fixed-rate loan maths: monthly repayment, total interest and an
amortisation schedule. Uses Decimal so pennies add up.
"""

from decimal import Decimal, ROUND_HALF_UP

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("loan-calc")

CENT = Decimal("0.01")


def _validate(principal: float, annual_rate_pct: float, years: int) -> None:
    if not 0 < principal <= 100_000_000:
        raise ValueError("principal must be between 0 and 100,000,000")
    if not 0 <= annual_rate_pct <= 50:
        raise ValueError("annual_rate_pct must be between 0 and 50")
    if not 1 <= years <= 50:
        raise ValueError("years must be between 1 and 50")


def _payment(principal: Decimal, monthly_rate: Decimal, n: int) -> Decimal:
    if monthly_rate == 0:
        return (principal / n).quantize(CENT, ROUND_HALF_UP)
    factor = (1 + monthly_rate) ** n
    return (principal * monthly_rate * factor / (factor - 1)).quantize(CENT, ROUND_HALF_UP)


@mcp.tool()
def monthly_payment(principal: float, annual_rate_pct: float, years: int) -> dict:
    """Monthly repayment and total interest for a fixed-rate loan."""
    _validate(principal, annual_rate_pct, years)
    p = Decimal(str(principal))
    r = Decimal(str(annual_rate_pct)) / 100 / 12
    n = years * 12
    pay = _payment(p, r, n)
    total = pay * n
    return {"monthly_payment": str(pay), "total_paid": str(total), "total_interest": str((total - p).quantize(CENT))}


@mcp.tool()
def amortization_schedule(principal: float, annual_rate_pct: float, years: int, max_rows: int = 12) -> list[dict]:
    """First N rows of the amortisation schedule (payment, interest, principal, remaining balance)."""
    _validate(principal, annual_rate_pct, years)
    max_rows = max(1, min(int(max_rows), 600))
    balance = Decimal(str(principal))
    r = Decimal(str(annual_rate_pct)) / 100 / 12
    n = years * 12
    pay = _payment(balance, r, n)
    rows = []
    for month in range(1, min(n, max_rows) + 1):
        interest = (balance * r).quantize(CENT, ROUND_HALF_UP)
        principal_part = min(pay - interest, balance)
        balance -= principal_part
        rows.append({
            "month": month,
            "payment": str(interest + principal_part),
            "interest": str(interest),
            "principal": str(principal_part),
            "balance": str(balance),
        })
    return rows


if __name__ == "__main__":
    mcp.run()
