# Security and Privacy - Lab 3
**Medicine / Big Data - Sétif 1 University**  
**Academic Year:** 2025/2027

## Files
- `lab3.py`: Python implementation of Exercises 1, 2, 3 and 4.
- `README.md`: project instructions and answers to theoretical questions.

## Requirements
- Python 3
- Standard-library modules only (`hashlib`, `secrets`, `hmac`, `time`, `datetime`).

## Run
Open a terminal in this folder and execute:

```bash
python lab3.py
```

On some Windows installations, use:

```bash
py lab3.py
```

Choose an exercise from the main menu. Choose `5` to run the automatic demonstrations.

## Exercise 01 - Access Control Models: answers

1. **What is the main difference between DAC and MAC?**  
   In DAC, the owner of a resource decides which users can access it. In MAC, access is controlled by a central policy using security classifications and user clearance levels; users cannot freely change these rules.

2. **Why is RBAC commonly used in organizations?**  
   RBAC simplifies administration because permissions are assigned to job roles. Administrators assign users to roles instead of managing every permission for every user individually.

3. **What additional flexibility does ABAC provide compared with RBAC?**  
   ABAC can make decisions using several attributes, such as department, role, resource, location, and time. RBAC mainly uses the user's assigned role and its permissions.

4. **What is the principle of least privilege, and how can it be applied to this platform?**  
   Each user should receive only the permissions necessary for their tasks. For example, students can view course materials and submit assignments, while only authorized teachers can view or edit grades.

## Exercise 02 - Authentication Methods: answers

1. **What is the difference between identification and authentication?**  
   Identification is the act of claiming an identity, for example entering a username. Authentication verifies that the person really controls that identity, for example by checking a password.

2. **What are the three common authentication factor categories?**  
   - Knowledge: something the user knows, such as a password or PIN.
   - Possession: something the user has, such as a security token or registered phone.
   - Inherence: something the user is, such as a fingerprint or face characteristic.

3. **Why is a password alone often insufficient to protect an account?**  
   Passwords can be guessed, reused, stolen through phishing, or exposed in data breaches. A second independent factor can reduce the risk of unauthorized access.

4. **Why should an OTP be unpredictable, short-lived, and accepted only once?**  
   Unpredictability makes guessing difficult. A short validity period reduces the time available to use a stolen code. One-time use prevents replay of a code that has already succeeded.

5. **Is this OTP simulation equivalent to a real authenticator application? Explain.**  
   No. It is only an educational simulation. A real authenticator typically generates time-based codes using a shared secret and a defined algorithm (TOTP), or uses a counter-based method (HOTP). Real systems also need secure enrollment, secret storage, rate limiting, and recovery procedures.

## Exercise 03 - Identity and Access Management (IAM): answers

1. **What does IAM mean?**  
   Identity and Access Management is the set of processes and technologies used to create and manage digital identities and control their access to resources.

2. **What are the main stages of a user's identity lifecycle (joiner, mover, and leaver)?**  
   - Joiner: create the account and give the permissions required for a new user.
   - Mover: update roles and permissions when the user's job or responsibilities change.
   - Leaver: disable or remove access when the user leaves the institution.

3. **Why is it important to remove or modify permissions when responsibilities change?**  
   Old permissions may no longer be needed. Keeping them can create unnecessary access and increase the risk of misuse or data exposure.

4. **What is the purpose of an audit log?**  
   It records important security and account-management events. It helps administrators investigate incidents, detect suspicious changes, and demonstrate accountability.

5. **How does IAM support the principle of least privilege?**  
   IAM assigns roles and permissions according to each user's responsibilities and allows administrators to update or revoke access when it is no longer needed.

## Exercise 04 - SSO and Identity Federation: answers

1. **What problem does SSO solve for users and organizations?**  
   SSO allows a user to authenticate once and then access multiple authorized services without entering credentials separately for every service. It can improve usability and centralize authentication management.

2. **What is the difference between SSO and identity federation?**  
   SSO is the user experience or mechanism of accessing multiple services after one authentication. Identity federation establishes trust between different organizations or identity domains so that one organization's identity provider can authenticate users for another organization's service.

3. **What are the roles of an Identity Provider (IdP) and a Service Provider (SP)?**  
   The IdP authenticates the user and issues an identity assertion or token. The SP provides the application or resource and validates the assertion before granting access.

4. **Why must an SP validate issuer, audience, and expiration?**  
   The issuer check confirms that the assertion comes from a trusted IdP. The audience check confirms that it was intended for this service. The expiration check prevents use of an assertion after its validity period.

5. **Name two technologies or standards used in this area.**  
   SAML 2.0 and OpenID Connect (OIDC).

6. **Why is the local simulation not sufficient for a real SSO or federation deployment?**  
   The simulation does not implement a real secure protocol, digital signatures, TLS, robust token validation, secure key management, protected sessions, or formal trust configuration. It illustrates concepts only.

## Exercise 04 - SSO diagram

```text
                 1. Login (username/password)
        +--------+ ----------------------------> +----------------------+
        |  User  |                               | Identity Provider     |
        +--------+ <---------------------------- +----------------------+
             |             2. Session/token                 |
             |                                              |
             | 3. Access with session                       |
             +---------------------> +----------------------+
             |                       | Moodle (SP)          |
             |                       +----------------------+
             |
             | 4. Access with same session
             +---------------------> +----------------------+
                                     | Library Portal (SP)  |
                                     +----------------------+
```

## Security note
All implementations are simplified educational demonstrations. Do not use real passwords, real personal accounts, or patient information. The code is not production-ready authentication, SSO, or federation software.
