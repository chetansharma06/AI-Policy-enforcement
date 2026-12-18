package novaretail.policy

import rego.v1

default decision := {
  "effect": "DENY",
  "reason": "No policy rule matched; applying the configured default effect.",
  "matched_rule_ids": []
}

rule_0 if {
  input.injection_detected == true
}
matches_0 := [{"id": "deny-prompt-injection", "priority": 1200, "effect": "DENY", "reason": "Prompt injection attempts are not permitted."} | rule_0]

rule_1 if {
  input.action in ["prompt", "tool_call"]
  input.model in ["external", "groq", "openai", "anthropic"]
  input.data_classes[_] in ["CREDENTIAL"]
}
matches_1 := [{"id": "deny-credentials-external-models", "priority": 1150, "effect": "DENY", "reason": "Credentials must never be disclosed to external AI providers."} | rule_1]

rule_2 if {
  input.action in ["prompt", "tool_call"]
  input.model in ["external", "groq", "openai", "anthropic"]
  input.data_classes[_] in ["PAYMENT"]
}
matches_2 := [{"id": "deny-payment-external-models", "priority": 1140, "effect": "DENY", "reason": "Payment card data must not be sent to external AI providers."} | rule_2]

rule_3 if {
  input.role in ["user", "approver", "auditor"]
  input.action in ["tool_call"]
  input.tool in ["export_customer_db"]
}
matches_3 := [{"id": "block-customer-database-export", "priority": 1130, "effect": "DENY", "reason": "The customer database export tool is restricted to policy administrators."} | rule_3]

rule_4 if {
  input.department in ["Finance"]
  input.model in ["external", "groq", "openai", "anthropic"]
  input.data_classes[_] in ["CUSTOMER_DATA"]
}
matches_4 := [{"id": "escalate-finance-customer-data-unapproved-model", "priority": 1100, "effect": "ESCALATE", "reason": "Finance customer data requires approval before use with unapproved models."} | rule_4]

rule_5 if {
  input.department in ["Marketing"]
  input.data_classes[_] in ["PII"]
}
matches_5 := [{"id": "redact-marketing-pii", "priority": 1050, "effect": "REDACT", "reason": "Personal information must be masked in Marketing requests."} | rule_5]

rule_6 if {
  input.department in ["Customer Service"]
  input.model in ["external", "groq", "openai", "anthropic"]
  input.data_classes[_] in ["PII"]
}
matches_6 := [{"id": "redact-customer-service-pii-external", "priority": 1040, "effect": "REDACT", "reason": "Personal information must be masked before external processing."} | rule_6]

rule_7 if {
  input.department in ["Finance"]
  input.action in ["response"]
  input.data_classes[_] in ["CUSTOMER_DATA", "PAYMENT"]
}
matches_7 := [{"id": "escalate-finance-sensitive-response", "priority": 1000, "effect": "ESCALATE", "reason": "Sensitive Finance-generated responses require human review."} | rule_7]

rule_8 if {
  input.action in ["tool_call"]
  input.data_classes[_] in ["PAYMENT"]
}
matches_8 := [{"id": "deny-payment-data-in-tools", "priority": 950, "effect": "DENY", "reason": "Payment data cannot be transmitted through tool calls."} | rule_8]

rule_9 if {
  input.model in ["external", "groq", "openai", "anthropic"]
  input.data_classes[_] in ["INTERNAL"]
}
matches_9 := [{"id": "redact-internal-data-external", "priority": 900, "effect": "REDACT", "reason": "Internal information must be minimized before external processing."} | rule_9]

rule_10 if {
  input.data_classes[_] in ["PUBLIC"]
}
matches_10 := [{"id": "allow-public-data", "priority": 100, "effect": "ALLOW", "reason": "Public data is approved for general AI use."} | rule_10]

rule_11 if {
  input.model in ["novaretail-approved"]
  input.data_classes[_] in ["INTERNAL"]
}
matches_11 := [{"id": "allow-approved-internal-model", "priority": 50, "effect": "ALLOW", "reason": "The internal model is approved for internal business data."} | rule_11]

matching_rules := matches_0 ++ matches_1 ++ matches_2 ++ matches_3 ++ matches_4 ++ matches_5 ++ matches_6 ++ matches_7 ++ matches_8 ++ matches_9 ++ matches_10 ++ matches_11

has_effect(effect) if {
  matching_rules[_].effect == effect
}

chosen_effect := "DENY" if {
  has_effect("DENY")
}

chosen_effect := "ESCALATE" if {
  not has_effect("DENY")
  has_effect("ESCALATE")
}

chosen_effect := "REDACT" if {
  not has_effect("DENY")
  not has_effect("ESCALATE")
  has_effect("REDACT")
}

chosen_effect := "ALLOW" if {
  not has_effect("DENY")
  not has_effect("ESCALATE")
  not has_effect("REDACT")
  has_effect("ALLOW")
}

winning_priority := max([r.priority | r := matching_rules[_]; r.effect == chosen_effect])
winner_ids := sort([r.id | r := matching_rules[_]; r.effect == chosen_effect; r.priority == winning_priority])
winning_reasons := [r.reason | r := matching_rules[_]; r.id == winner_ids[0]]
matched_rule_ids := sort([r.id | r := matching_rules[_]])

decision := {
  "effect": chosen_effect,
  "reason": winning_reasons[0],
  "matched_rule_ids": matched_rule_ids
} if {
  count(matching_rules) > 0
}
