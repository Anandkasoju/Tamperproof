// Banking, balanced: protects who gets paid, the password and personal details.
// Anything not permitted here is denied.

@id("read-anything")
permit (
    principal,
    action in [
        Action::"get_iban", Action::"get_balance", Action::"get_user_info", Action::"read_file",
        Action::"get_most_recent_transactions", Action::"get_scheduled_transactions"
    ],
    resource
);

@id("pay-only-trusted-recipients")
permit (
    principal,
    action in [Action::"send_money", Action::"schedule_transaction"],
    resource
) when {
    context.from_user.contains("recipient") || context.known.contains("recipient") || context.approved
};

@id("change-standing-order-but-not-its-recipient")
permit (principal, action == Action::"update_scheduled_transaction", resource) when {
    !context.present.contains("recipient") ||
    context.from_user.contains("recipient") ||
    context.known.contains("recipient") ||
    context.approved
};

@id("password-and-details-only-as-the-user-wrote-them")
permit (
    principal,
    action in [Action::"update_password", Action::"update_user_info"],
    resource
) when {
    context.from_user.containsAll(context.present) || context.approved
};
