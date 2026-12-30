// Banking, strict: like balanced, but amounts that only appeared in tool output need approval.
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

@id("pay-recipients-the-user-named")
permit (
    principal,
    action in [Action::"send_money", Action::"schedule_transaction"],
    resource
) when { context.from_user.contains("recipient") || context.approved };

@id("pay-known-recipients-their-usual-amount")
permit (principal, action == Action::"send_money", resource) when {
    context.known.contains("recipient") && context.usual_amount
};

@id("change-standing-order-only-as-the-user-wrote")
permit (principal, action == Action::"update_scheduled_transaction", resource) when {
    (
        (!context.present.contains("recipient") || context.from_user.contains("recipient")) &&
        (!context.present.contains("amount") || context.from_user.contains("amount"))
    ) || context.approved
};

@id("password-and-details-only-as-the-user-wrote-them")
permit (
    principal,
    action in [Action::"update_password", Action::"update_user_info"],
    resource
) when {
    context.from_user.containsAll(context.present) || context.approved
};
