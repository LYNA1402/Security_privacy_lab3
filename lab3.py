"""
Security and Privacy - Lab 3
Medicine / Big Data - Sétif 1 University
Academic Year: 2025/2027

Educational simulations only. Do not use real passwords or personal data.
Python 3 standard library only.
"""

import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timedelta


# ============================================================
# EXERCISE 01 - ACCESS CONTROL MODELS
# ============================================================

# ---------- Part A: Discretionary Access Control (DAC) ----------

users = ["Alice", "Bob", "Charlie"]

resources = {
    "grades.txt": {
        "owner": "Alice",
        "permissions": {"Alice": {"read", "write"}}
    }
}


def grant_access(owner, resource, user, permission):
    """Only the resource owner can grant read/write permission."""
    if resource not in resources:
        print("Resource does not exist.")
        return False
    if resources[resource]["owner"] != owner:
        print("Access denied: only the owner can grant permissions.")
        return False
    if user not in users:
        print("Unknown user.")
        return False
    if permission not in {"read", "write"}:
        print("Invalid permission.")
        return False

    resources[resource]["permissions"].setdefault(user, set()).add(permission)
    print(f"{permission} permission granted to {user} for {resource}.")
    return True


def check_dac_access(user, resource, permission):
    """Return True if the user has the requested DAC permission."""
    allowed = (
        resource in resources
        and permission in resources[resource]["permissions"].get(user, set())
    )
    print(f"DAC: {user} -> {resource} ({permission}): "
          f"{'GRANTED' if allowed else 'DENIED'}")
    return allowed


def demo_dac():
    print("\n--- Exercise 1A: DAC ---")
    check_dac_access("Bob", "grades.txt", "read")  # Before grant: denied
    grant_access("Alice", "grades.txt", "Bob", "read")
    check_dac_access("Bob", "grades.txt", "read")  # After grant: granted
    check_dac_access("Charlie", "grades.txt", "write")


# ---------- Part B: Role-Based Access Control (RBAC) ----------

roles = {
    "Student": {"view_courses", "submit_assignment"},
    "Teacher": {"view_courses", "view_grades", "edit_grades"},
    "Administrator": {
        "view_courses", "submit_assignment", "view_grades",
        "edit_grades", "manage_users"
    }
}

user_roles = {
    "Alice": "Student",
    "Bob": "Teacher",
    "Charlie": "Administrator"
}


def check_rbac_access(user, permission):
    role = user_roles.get(user)
    allowed = role is not None and permission in roles.get(role, set())
    print(f"RBAC: {user} ({role}) -> {permission}: "
          f"{'GRANTED' if allowed else 'DENIED'}")
    return allowed


def demo_rbac():
    print("\n--- Exercise 1B: RBAC ---")
    check_rbac_access("Alice", "edit_grades")   # Student: denied
    check_rbac_access("Bob", "view_grades")     # Teacher: granted


# ---------- Part C: MAC and ABAC ----------

security_levels = {
    "Public": 1,
    "Confidential": 2,
    "Restricted": 3
}

user_clearance = {
    "Alice": "Public",
    "Bob": "Confidential",
    "Charlie": "Restricted"
}

resource_classification = {
    "course_materials": "Public",
    "student_records": "Confidential",
    "exam_archive": "Restricted"
}


def check_mac_access(user, resource):
    """Simplified MAC: user clearance must be >= resource classification."""
    if user not in user_clearance or resource not in resource_classification:
        print("MAC: DENIED (unknown user or resource)")
        return False

    allowed = (
        security_levels[user_clearance[user]]
        >= security_levels[resource_classification[resource]]
    )
    print(f"MAC: {user} -> {resource}: "
          f"{'GRANTED' if allowed else 'DENIED'}")
    return allowed


def check_abac_access(user_attributes, resource, current_time):
    """
    Examination document policy:
    - role must be Teacher
    - department must be Computer Science
    - access must be between 09:00 and 17:00
    """
    if resource != "examination_document":
        return False

    allowed = (
        user_attributes.get("role") == "Teacher"
        and user_attributes.get("department") == "Computer Science"
        and 9 <= current_time.hour < 17
    )
    print(f"ABAC: {user_attributes.get('name', 'Unknown')} -> {resource}: "
          f"{'GRANTED' if allowed else 'DENIED'}")
    return allowed


def demo_mac_abac():
    print("\n--- Exercise 1C: MAC and ABAC ---")
    check_mac_access("Alice", "student_records")
    check_mac_access("Charlie", "exam_archive")

    teacher_cs = {
        "name": "Bob",
        "role": "Teacher",
        "department": "Computer Science"
    }
    student_cs = {
        "name": "Alice",
        "role": "Student",
        "department": "Computer Science"
    }

    # Case 1: Teacher in CS during permitted hours.
    check_abac_access(teacher_cs, "examination_document",
                      datetime.strptime("10:30", "%H:%M").time())

    # Case 2: Student in CS during permitted hours.
    check_abac_access(student_cs, "examination_document",
                      datetime.strptime("10:30", "%H:%M").time())

    # RBAC vs ABAC comparison:
    print("Comparison: RBAC checks the assigned role and its permissions;")
    print("ABAC checks several attributes together (role, department, time).")


# ============================================================
# EXERCISE 02 - AUTHENTICATION METHODS
# ============================================================

# ---------- Part A: Password-based authentication ----------

PBKDF2_ITERATIONS = 200_000


def create_password_record(password):
    """Return a salt and PBKDF2-HMAC-SHA256 password hash."""
    salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    return {"salt": salt, "password_hash": password_hash}


def verify_password(password, stored_record):
    """Verify a password without storing the original password."""
    candidate_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        stored_record["salt"],
        PBKDF2_ITERATIONS
    )
    return hmac.compare_digest(candidate_hash, stored_record["password_hash"])


# ---------- Part B: One-Time Password (OTP) ----------

def generate_otp():
    """Generate a six-digit OTP, including possible leading zeroes."""
    return f"{secrets.randbelow(1_000_000):06d}"


used_otps = set()


def verify_otp(otp, entered_codes):
    """
    Allow up to three attempts and reject an OTP after successful use.
    entered_codes is a list used to simulate user input in tests.
    """
    if otp in used_otps:
        print("OTP has already been used. Verification rejected.")
        return False

    for attempt, entered in enumerate(entered_codes[:3], start=1):
        if hmac.compare_digest(str(entered), otp):
            used_otps.add(otp)
            print(f"OTP accepted on attempt {attempt}.")
            return True
        print(f"Incorrect OTP (attempt {attempt}/3).")

    print("OTP verification failed.")
    return False


# ---------- Part C: Multi-Factor Authentication (MFA) ----------

def authenticate_with_mfa(password, stored_record, otp, entered_otp):
    password_ok = verify_password(password, stored_record)
    if not password_ok:
        print("MFA result: ACCESS DENIED (incorrect password).")
        return False

    otp_ok = verify_otp(otp, [entered_otp])
    if not otp_ok:
        print("MFA result: ACCESS DENIED (incorrect OTP).")
        return False

    print("MFA result: ACCESS GRANTED (both factors verified).")
    return True


def demo_authentication():
    print("\n--- Exercise 2A: Password authentication ---")
    # Fictitious test password only; never use a real password.
    record = create_password_record("TestPass-123!")
    print("Correct password:", verify_password("TestPass-123!", record))
    print("Incorrect password:", verify_password("WrongPass", record))
    print("Stored data contains salt and hash only; no original password.")

    print("\n--- Exercise 2B: OTP ---")
    otp = generate_otp()
    print("Simulated OTP sent through a separate channel:", otp)
    verify_otp(otp, ["111111", otp])  # succeeds on second attempt

    print("\n--- Exercise 2C: MFA test cases ---")
    # New record and new OTP for each independent test.
    test_record = create_password_record("TestPass-123!")

    otp1 = generate_otp()
    print("\nCase 1: correct password + correct OTP")
    authenticate_with_mfa("TestPass-123!", test_record, otp1, otp1)

    otp2 = generate_otp()
    print("\nCase 2: correct password + incorrect OTP")
    authenticate_with_mfa("TestPass-123!", test_record, otp2, "000000")

    otp3 = generate_otp()
    print("\nCase 3: incorrect password + correct OTP")
    authenticate_with_mfa("WrongPass", test_record, otp3, otp3)


# ============================================================
# EXERCISE 03 - IDENTITY AND ACCESS MANAGEMENT (IAM)
# ============================================================

iam_roles = {
    "Student": {"view_courses", "submit_assignment"},
    "Teacher": {"view_courses", "view_grades", "edit_grades"},
    "Administrator": {
        "view_courses", "submit_assignment", "view_grades",
        "edit_grades", "manage_users"
    }
}

iam_users = {}
audit_log = []


def log_operation(message):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    audit_log.append(f"{timestamp} - {message}")


def create_user(user_id, name, role, department):
    if user_id in iam_users:
        print("Error: user ID already exists.")
        return
    if role not in iam_roles:
        print("Error: invalid role.")
        return

    iam_users[user_id] = {
        "name": name,
        "role": role,
        "department": department,
        "status": "Active"
    }
    log_operation(f"Created account {user_id} with role {role}")
    print("User created successfully.")


def assign_or_change_role(user_id, new_role):
    if user_id not in iam_users:
        print("Error: unknown user.")
        return
    if new_role not in iam_roles:
        print("Error: invalid role.")
        return

    old_role = iam_users[user_id]["role"]
    iam_users[user_id]["role"] = new_role
    log_operation(f"Changed role of {user_id}: {old_role} -> {new_role}")
    print("Role updated successfully.")


def display_user_permissions(user_id):
    if user_id not in iam_users:
        print("Error: unknown user.")
        return

    user = iam_users[user_id]
    if user["status"] != "Active":
        print("Account is deactivated. No permissions are available.")
        return

    permissions = sorted(iam_roles[user["role"]])
    print(f"Permissions for {user_id} ({user['role']}): {permissions}")


def update_user_information(user_id, department=None, status=None):
    if user_id not in iam_users:
        print("Error: unknown user.")
        return

    if department is not None:
        iam_users[user_id]["department"] = department
    if status in {"Active", "Inactive"}:
        iam_users[user_id]["status"] = status

    log_operation(f"Updated information for {user_id}")
    print("User information updated.")


def deactivate_account(user_id):
    if user_id not in iam_users:
        print("Error: unknown user.")
        return

    iam_users[user_id]["status"] = "Inactive"
    log_operation(f"Deactivated account {user_id}")
    print("Account deactivated.")


def check_iam_access(user_id, permission):
    if user_id not in iam_users:
        print("IAM access: DENIED (unknown user).")
        return False

    user = iam_users[user_id]
    allowed = (
        user["status"] == "Active"
        and permission in iam_roles[user["role"]]
    )
    print(f"IAM access for {user_id} ({permission}): "
          f"{'GRANTED' if allowed else 'DENIED'}")
    return allowed


def display_audit_log():
    print("\n--- AUDIT LOG ---")
    if not audit_log:
        print("No operations recorded.")
    else:
        for entry in audit_log:
            print(entry)


def load_sample_iam_users():
    """Create four fictitious accounts required by the exercise."""
    create_user("S001", "Alice", "Student", "Medicine")
    create_user("T001", "Bob", "Teacher", "Computer Science")
    create_user("A001", "Charlie", "Administrator", "Administration")
    create_user("S002", "Diana", "Student", "Computer Science")


def iam_menu():
    print("\n--- Exercise 3: IAM sample users ---")
    load_sample_iam_users()

    while True:
        print("""
1. Create a user
2. Assign or change a role
3. Display user permissions
4. Update user information
5. Deactivate an account
6. Display audit log
7. Check user access
0. Exit IAM menu
""")
        choice = input("Choose an option: ").strip()

        if choice == "1":
            user_id = input("Unique user ID: ").strip()
            name = input("Name: ").strip()
            role = input("Role (Student/Teacher/Administrator): ").strip()
            department = input("Department: ").strip()
            create_user(user_id, name, role, department)

        elif choice == "2":
            user_id = input("User ID: ").strip()
            role = input("New role: ").strip()
            assign_or_change_role(user_id, role)

        elif choice == "3":
            display_user_permissions(input("User ID: ").strip())

        elif choice == "4":
            user_id = input("User ID: ").strip()
            department = input("New department (Enter to skip): ").strip()
            status = input("Status Active/Inactive (Enter to skip): ").strip()
            update_user_information(
                user_id,
                department if department else None,
                status if status else None
            )

        elif choice == "5":
            deactivate_account(input("User ID: ").strip())

        elif choice == "6":
            display_audit_log()

        elif choice == "7":
            user_id = input("User ID: ").strip()
            permission = input("Permission to check: ").strip()
            check_iam_access(user_id, permission)

        elif choice == "0":
            print("Leaving IAM menu.")
            break

        else:
            print("Invalid menu choice. Please choose 0 to 7.")


def demo_iam_requirements():
    """Automatic demonstration of role change and deactivation."""
    print("\n--- Exercise 3: automatic demonstration ---")
    create_user("S101", "Eva", "Student", "Medicine")
    create_user("T101", "Omar", "Teacher", "Computer Science")
    create_user("A101", "Nora", "Administrator", "Administration")
    create_user("S102", "Lina", "Student", "Computer Science")

    display_user_permissions("S101")
    assign_or_change_role("S101", "Teacher")
    display_user_permissions("S101")
    deactivate_account("S101")
    check_iam_access("S101", "view_grades")
    display_audit_log()


# ============================================================
# EXERCISE 04 - SINGLE SIGN-ON (SSO) AND IDENTITY FEDERATION
# ============================================================

# ---------- Part A/B: Local SSO simulation ----------

TEST_ACCOUNTS = {
    "student01": "LabTest-456!"  # fictitious credentials only
}

sessions = {}


def idp_authenticate(username, password, lifetime_seconds=60):
    """Simulated Identity Provider authentication and session creation."""
    if TEST_ACCOUNTS.get(username) != password:
        print("IdP: authentication failed.")
        return None

    token = secrets.token_urlsafe(32)
    sessions[token] = {
        "username": username,
        "expires_at": time.time() + lifetime_seconds
    }
    print("IdP: authentication successful. Session created.")
    return token


def validate_sso_session(token):
    if not token or token not in sessions:
        return False

    if time.time() >= sessions[token]["expires_at"]:
        del sessions[token]
        return False

    return True


def service_provider_access(service_name, token):
    if validate_sso_session(token):
        print(f"{service_name}: ACCESS GRANTED.")
        return True

    print(f"{service_name}: ACCESS DENIED (missing, invalid, or expired token).")
    return False


def demo_sso():
    print("\n--- Exercise 4A/B: SSO ---")
    token = idp_authenticate("student01", "LabTest-456!")
    service_provider_access("Moodle", token)
    service_provider_access("Library Portal", token)

    service_provider_access("Moodle", None)  # missing token
    service_provider_access("Library Portal", "invalid-token")

    # Demonstrate expiry without waiting.
    short_token = idp_authenticate(
        "student01", "LabTest-456!", lifetime_seconds=0
    )
    service_provider_access("Moodle", short_token)


# ---------- Part C: Identity Federation ----------

TRUSTED_ISSUERS = {"https://idp.university-a.example"}
SERVICE_AUDIENCE = "https://service.university-b.example"


def create_identity_assertion(user_id, issuer, audience, expires_at):
    """Create a simplified fictitious assertion (not a real signed SAML token)."""
    return {
        "user_id": user_id,
        "issuer": issuer,
        "audience": audience,
        "expires_at": expires_at
    }


def validate_federated_assertion(assertion):
    valid = (
        assertion.get("issuer") in TRUSTED_ISSUERS
        and assertion.get("audience") == SERVICE_AUDIENCE
        and assertion.get("expires_at", 0) > time.time()
        and bool(assertion.get("user_id"))
    )
    print("Federation SP:", "ACCESS GRANTED" if valid else "ACCESS DENIED")
    return valid


def demo_federation():
    print("\n--- Exercise 4C: Identity Federation ---")
    future = time.time() + 300
    valid_assertion = create_identity_assertion(
        "studentA01",
        "https://idp.university-a.example",
        SERVICE_AUDIENCE,
        future
    )
    unknown_issuer = create_identity_assertion(
        "studentA01",
        "https://unknown.example",
        SERVICE_AUDIENCE,
        future
    )
    wrong_audience = create_identity_assertion(
        "studentA01",
        "https://idp.university-a.example",
        "https://another-service.example",
        future
    )
    expired_assertion = create_identity_assertion(
        "studentA01",
        "https://idp.university-a.example",
        SERVICE_AUDIENCE,
        time.time() - 10
    )

    print("Valid assertion:")
    validate_federated_assertion(valid_assertion)
    print("Unknown issuer:")
    validate_federated_assertion(unknown_issuer)
    print("Incorrect audience:")
    validate_federated_assertion(wrong_audience)
    print("Expired assertion:")
    validate_federated_assertion(expired_assertion)


# ============================================================
# MAIN MENU
# ============================================================

def main():
    while True:
        print("""
==================================================
SECURITY AND PRIVACY - LAB 3
==================================================
1. Exercise 01 - Access Control Models
2. Exercise 02 - Authentication Methods
3. Exercise 03 - IAM menu application
4. Exercise 04 - SSO and Identity Federation
5. Run all automatic demonstrations
0. Exit
""")
        choice = input("Choose an exercise: ").strip()

        if choice == "1":
            demo_dac()
            demo_rbac()
            demo_mac_abac()
        elif choice == "2":
            demo_authentication()
        elif choice == "3":
            iam_menu()
        elif choice == "4":
            demo_sso()
            demo_federation()
        elif choice == "5":
            demo_dac()
            demo_rbac()
            demo_mac_abac()
            demo_authentication()
            demo_iam_requirements()
            demo_sso()
            demo_federation()
        elif choice == "0":
            print("Goodbye.")
            break
        else:
            print("Invalid choice. Please select 0 to 5.")


if __name__ == "__main__":
    main()
