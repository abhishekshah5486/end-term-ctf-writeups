# 6. Broken Object Level Authorization (IDOR / BOLA) — View Any Order ("Order Mix-up")

### Vulnerability Title

Broken Object Level Authorization in the order-details API, allowing any
user to read other users' orders.

### Description

The order API endpoint GET /api/orders/\<id\> requires the user to be
logged in but does *not* check that the requested order belongs to that
user before returning it:

> order = SELECT ... FROM orders WHERE id = \<id\>\
> return jsonify(order) \# no "order.user_id == session user" check

Any authenticated user can therefore change the numeric id and read
other customers' orders — including shipping address and the card's last
four digits. The vulnerability exists because the endpoint performs
*authentication* but not object-level *authorization* (a classic IDOR /
BOLA).

### Steps to Reproduce

1\. Log in as customer1 / Customer123! (this account owns Order \#1).

2\. In the address bar, request another user's order by ID:

> http://localhost:3000/api/orders/2

3\. The API returns the full JSON for Order \#2 — which belongs to a
different customer (customer2) — including shipping address (221B Baker
Street) and card-ending digits (1881), even though it is not the
attacker's order.

> <img src="assets/06-bola-idor-order-mix-up/media/image1.png"
> style="width:6.5in;height:3.93056in" />

### Impact

• Mass disclosure of other customers' personal and order data by simply
enumerating order IDs (1, 2, 3 …).

• Exposure of PII (addresses), partial payment data, and purchase
history.

• Serious privacy breach and regulatory exposure (GDPR / PCI-DSS).

### Remediation

1\. Enforce object-level authorization on every request: verify the
object's owner matches the authenticated user (order.user_id ==
session.user_id) and return 403/404 otherwise.

2\. Apply "deny by default" access checks centrally rather than
per-endpoint.

3\. Use unguessable identifiers (UUIDs) as defense-in-depth — but never
as the only control.

4\. Add automated authorization tests to the CI pipeline.

### CVSS Score

**CVSS v3.1: 6.5 (Medium)**

Vector: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N

AV:N · AC:L · PR:L (any logged-in user) · UI:N · S:U · C:H (enumerable
disclosure of all customers' order PII) · I:N / A:N.
