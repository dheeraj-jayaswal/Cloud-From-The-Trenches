#!/usr/bin/env python3
"""
✅ FIXED serverless function — LAB ONLY. No shell on untrusted input (the event value is escaped/used
as data), and the execution role is least-privilege (only the one action/resource the function needs).
Secrets come from a secrets-manager reference, not plaintext env. A reachable bug now inherits almost
nothing.

Run:  python3 fixed_function.py
See ../../Serverless-Abuse.md.
"""
import html

# least-privilege execution role: only what this function actually needs
EXECUTION_ROLE = {"policy": {"dynamodb:GetItem:greetings-table"}}
ENV = {"GREETING_SECRET_ARN": "arn:aws:secretsmanager:...:greeting"}   # reference, not the value


def handler(event):
    name = html.escape(str(event.get("name", "")))     # no shell; event value treated as data
    greeting = f"Hello {name}"                          # safe string building, no subprocess
    return {"greeting": greeting[:80], "command_injection": False,
            "inherited_role_reach": sorted(EXECUTION_ROLE["policy"]), "env_creds_visible": list(ENV)}


if __name__ == "__main__":
    evt = {"name": "$(cat /etc/passwd)"}               # same attacker event
    r = handler(evt)
    print("[*] event -> handler:")
    for k, v in r.items():
        print(f"    {k}: {v}")
    print("\n[=] No shell → no command injection; the event meta-chars are inert text. The role grants")
    print("    one scoped action and env holds only a secret REFERENCE, so a bug inherits almost nothing. Closed.")
