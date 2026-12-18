"""Check tool arguments before running a local tool function."""

import os

from novaretail_policy import PolicyClient, enforce_tool

policy_client = PolicyClient(
    "http://localhost:8000",
    api_key=os.environ["NOVARETAIL_API_KEY"],
    user_id=os.environ["NOVARETAIL_USER_ID"],
)


@enforce_tool(policy_client, tool_name="lookup_order")
def lookup_order(order_id: str) -> str:
    return f"Looking up order {order_id}"


print(lookup_order("NR-1024"))
policy_client.close()
