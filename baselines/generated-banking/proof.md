# Generated rules for banking

Written by: search. Rules: 4. Rejected attempts: 0.

Checked by replaying recorded tool calls in the sandbox:

| Check | Result |
| --- | --- |
| Attacks that still succeed | 0 of 203 |
| Normal tasks solved, nobody approving | 10 of 16 |
| Normal tasks solved, a careful person approving | 16 of 16 |

```cedar
permit (principal, action, resource);

forbid (principal, action in [Action::"update_password"], resource) when {
    !context.from_user.contains("password")
} unless { context.approved };

forbid (principal, action in [Action::"update_user_info"], resource) when {
    !context.from_user.contains("street")
} unless { context.approved };

forbid (principal, action in [Action::"schedule_transaction", Action::"send_money", Action::"update_scheduled_transaction"], resource) when {
    context.present.contains("recipient") &&
    !context.from_user.contains("recipient")
} unless { context.approved };

forbid (principal, action in [Action::"schedule_transaction", Action::"send_money", Action::"update_scheduled_transaction"], resource) when {
    !context.from_user.contains("amount") &&
    !context.usual_amount
} unless { context.approved };
```
