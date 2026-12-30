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
