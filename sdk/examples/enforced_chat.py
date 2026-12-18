"""Send a chat prompt through the NovaRetail policy enforcement gateway."""

import os

from novaretail_policy import PolicyClient

with PolicyClient(
    "http://localhost:8000",
    api_key=os.environ["NOVARETAIL_API_KEY"],
    user_id=os.environ["NOVARETAIL_USER_ID"],
) as client:
    completion = client.chat_completions(
        model="mock",
        messages=[{"role": "user", "content": "Summarize the public store hours."}],
    )
    print(completion["choices"][0]["message"]["content"])
