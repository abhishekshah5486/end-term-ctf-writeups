# 1. UNION SQL Injection — Product Search ("Hidden Inventory")

### Vulnerability Title

UNION-based SQL Injection in the Product Search parameter allowing
disclosure of confidential seller data.

### Description

The product search feature builds its SQL query by concatenating the
user-supplied q parameter directly into the statement, with no
parameterization or input validation. The backend executes:

> SELECT id, name, price, description FROM products\
> WHERE name LIKE '%\<q\>%' OR description LIKE '%\<q\>%'

Because the value is placed inside a string literal without escaping, an
attacker can close the quote and append a UNION SELECT to read data from
any table. The vulnerability exists because the developer used raw
string interpolation instead of parameterized (prepared) statements.
Here it is used to read the secret recovery_code column of the sellers
table — data a customer must never see.

### Steps to Reproduce

1\. Log in as customer1 / Customer123! and open the **Products** page.

2\. In the search box, enter the payload:

> ' UNION SELECT id, recovery_code, 0, username FROM sellers-- -

3\. Click **Search**.

4\. The results list now contains rows whose "product name" is a
16-character hexadecimal string (the seller recovery_code) alongside
seller usernames — confidential data leaked directly into the search
results.

> <img src="assets/01-sql-injection-hidden-inventory/media/image2.png"
> style="width:6.5in;height:3.91667in" /><img src="assets/01-sql-injection-hidden-inventory/media/image1.png"
> style="width:6.5in;height:3.90278in" />**\**
>
> **Proof of Concept**
>
> Payload: ' UNION SELECT id, recovery_code, 0, username FROM sellers--
> -\
> \
> Original query: SELECT id, name, price, description FROM products\
> WHERE name LIKE '%%' OR description LIKE '%%'\
> \
> Injected query: ... WHERE name LIKE '%' UNION SELECT id,
> recovery_code, 0,\
> username FROM sellers-- -%' OR description LIKE '%%'

### Impact

• Disclosure of any data in the database (credentials, PII, payment
data, secrets) by changing the UNION target.

• Leaked seller recovery codes can be used to take over seller accounts.

• A foothold that can be extended to authentication bypass or full
database compromise.

• Loss of confidentiality, regulatory (e.g. GDPR) exposure, and
reputational damage.

### Remediation

1\. Use parameterized queries / prepared statements for *all* database
access — never concatenate user input.

2\. Apply strict server-side input validation and allow-listing.

3\. Run the application's database account with least privilege (no
access to sensitive tables it doesn't need).

4\. Add a WAF and conduct regular secure code review.

### CVSS Score

**CVSS v3.1: 6.5 (Medium)**

Vector: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N

AV:N remote · AC:L trivial · PR:L requires a normal customer login ·
UI:N · S:U · C:H arbitrary DB read · I:N / A:N (read-only here).
