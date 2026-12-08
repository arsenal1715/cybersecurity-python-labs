from labs.lab02 import task2
from labs.lab02.task1 import Admin, AuditLog, User, UserAccount
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def main():
    print("===== LABORATORY WORK 2 =====")
    print(f"Student: {STUDENT_NAME}")
    print(f"Group: {GROUP_NAME}")
    print(f"Variant: {VARIANT_NUMBER}")

    print("\n===== TASK 1 =====")

    user = User("user08", "user08@example.com")
    user.set_password("Cyber@Security08")

    print("\n--- USER ---")
    print(user)
    print("Correct password:", user.check_password("Cyber@Security08"))
    print("Wrong password:", user.check_password("wrong"))

    admin = Admin("admin08", "admin08@example.com")
    admin.grant_permission("read")
    admin.grant_permission("write")
    admin.grant_permission("delete")

    print("\n--- ADMIN ---")
    print(admin)
    print("Has write permission:", admin.has_permission("write"))

    admin.revoke_permission("delete")
    print("Permissions after revoke:", sorted(admin.permissions))

    audit = AuditLog()
    account = UserAccount(user, audit)

    print("\n--- AUTHENTICATION ---")
    print("Wrong login:", account.login("user08", "wrong", "127.0.0.1"))
    print(
        "Correct login:",
        account.login("user08", "Cyber@Security08", "127.0.0.1"),
    )
    print("Authenticated:", account.is_authenticated())

    if account.is_authenticated():
        print("\n--- SESSION ---")
        print("IP:", account["session"].ip)
        print("Login time:", account["session"].login_time)

    account.logout()
    print("Authenticated after logout:", account.is_authenticated())

    audit.show_all()

    print("\n===== TASK 2 =====")
    task2.main()

    print("\n===== LABORATORY WORK 2 COMPLETED =====")


if __name__ == "__main__":
    main()
