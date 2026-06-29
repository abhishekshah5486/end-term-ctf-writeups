# 4. Server-Side Request Forgery (SSRF) — Import Image by URL ("Image Fetch")

### Vulnerability Title

Server-Side Request Forgery in the product-image import feature,
exposing internal-only resources.

### Description

The "Import Image by URL" feature makes the server fetch a URL supplied
by the user:

> resp = requests.get(image_url, timeout=5)

There is no validation of the scheme, host, or IP address, so the
request can be aimed at resources that are only reachable from the
server itself — loopback, internal services, or cloud metadata
endpoints. The application even exposes an internal endpoint
/internal/seller-api-key that is restricted to 127.0.0.1; using SSRF,
the server requests it on the attacker's behalf and returns the internal
secret. The root cause is performing outbound requests to unvalidated,
user-controlled URLs.

### Steps to Reproduce

1\. Log in as seller1 / Seller123! and open the **Seller Dashboard**.

2\. In *Import Image by URL* on any product, enter the internal URL:

> http://127.0.0.1:5000/internal/seller-api-key

3\. Click **Import**.

4\. The feature reports *"Fetched N bytes (status 200)"* — the server
successfully reached an endpoint that is blocked to external users and
is only meant to be callable from localhost, returning the internal
API-key secret.

> <img src="assets/04-ssrf-image-fetch/media/image2.png"
> style="width:6.5in;height:3.91667in" /><img src="assets/04-ssrf-image-fetch/media/image1.png"
> style="width:6.5in;height:3.94444in" />

### 

### 

### Impact

• Access to internal services and admin interfaces not exposed to the
internet.

• Theft of cloud metadata credentials (e.g. AWS 169.254.169.254) leading
to cloud account takeover.

• Internal port scanning and pivoting into the private network.

• Bypass of network-based trust (the internal endpoint trusts requests
from 127.0.0.1).

### Remediation

1\. Allow-list permitted URL schemes (only http/https) and destination
hosts/domains.

2\. Resolve the hostname and block private, loopback, and link-local
ranges (127.0.0.0/8, 10/8, 172.16/12, 192.168/16, 169.254/16) — re-check
after DNS resolution to prevent rebinding.

3\. Disable HTTP redirects on server-side fetches.

4\. Do not grant trust based on source IP (127.0.0.1); require proper
authentication on internal endpoints. Apply egress firewall rules.

### CVSS Score

**CVSS v3.1: 7.7 (High)**

Vector: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N

AV:N · AC:L · PR:L (seller login) · UI:N · S:C (the vulnerable component
is used to attack other systems/internal network) · C:H (internal
secrets disclosed) · I:N / A:N.
