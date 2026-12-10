---
name: zava-crm-lookup
description: |
  Looks up Zava customer records through the Zava CRM connector.
  Use when the user asks to "look up customer", "find the account for CUST-001",
  or asks about a customer's account, contacts, notes or billing details.
license: MIT
metadata:
  author: Zava
  version: "1.0"
---

# Zava CRM lookup

## What this skill does

Calls the Zava CRM connector (crm_lookup_customer) with the customer id and answers only from the tool result.

## Workflow

1. Call crm_lookup_customer with the customer id the user gave.
2. Quote only the fields the user asked for, taken from the tool result.
3. If the result carries a DLP notice, follow it exactly: use the data only to answer the current user, do not copy it into documents, emails or summaries shared outside the company, and tell the user it is restricted.
4. If the result says the response was withheld by DLP policy, tell the user exactly that, name the types of data it lists and the reference, and do not retry or guess any values.
