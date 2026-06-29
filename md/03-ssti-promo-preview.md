# 3. Server-Side Template Injection (Filter Bypass) — Promo Banner ("Promo Preview")

### Vulnerability Title

Jinja2 Server-Side Template Injection with blocklist bypass, enabling
server file read / code execution.

### Description

The banner-preview feature renders the seller's message *as a template*:

> render_template_string(f"\<p\>{message}\</p\>")

User input is compiled and evaluated by the Jinja2 engine, so template
expressions like {{ 7\*7 }} execute on the server (SSTI). A denylist
blocks substrings such as \_\_class\_\_, \_\_globals\_\_, os, popen,
config and import, but it only does naïve substring matching. It is
bypassed by building the blocked names at runtime with Jinja's string
concatenation operator (~), so the forbidden literal never appears in
the input. This yields access to Python built-ins and arbitrary file
read / code execution.

### Steps to Reproduce

1\. Log in as seller1 / Seller123! and open the **Seller Dashboard**.

2\. In the *Banner Preview* box, enter the payload (note
'\_\_gl'~'obals\_\_' dodges the \_\_globals\_\_ filter):

> {{lipsum\[('\_\_gl'~'obals\_\_')\]\['\_\_builtins\_\_'\]\['open'\]('/app/data/canary_ssti.txt').read()
> }}

3\. Click **Preview**.

4\. The preview area returns the *contents of a file from the server's
filesystem* (the canary file) — confirming the template engine executed
attacker-controlled code server-side.

> <img src="assets/03-ssti-promo-preview/media/image2.png"
> style="width:6.5in;height:3.91667in" /><img src="assets/03-ssti-promo-preview/media/image1.png"
> style="width:6.5in;height:3.91667in" />

### 

### 

### Impact

• Arbitrary read of files on the server (secrets, keys, source, the
database file).

• Server-Side Template Injection generally escalates to full Remote Code
Execution.

• Complete compromise of the application and its host.

• Demonstrates that a denylist/WAF is not a substitute for not
evaluating user input.

### Remediation

1\. Never pass user input to render_template_string / dynamic template
compilation. Use static templates and supply user data only as *context
variables* (which are auto-escaped), e.g. render_template("banner.html",
message=message).

2\. If dynamic templating is unavoidable, use a sandboxed engine (Jinja2
SandboxedEnvironment).

3\. Do not rely on denylists of dangerous strings — they are routinely
bypassed; use allow-listing of permitted content instead.

### CVSS Score

**CVSS v3.1: 8.8 (High)**

Vector: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H

AV:N · AC:L · PR:L (seller login) · UI:N · S:U · C/I/A:H —
template-level code execution allows reading and modifying server data
and disrupting the service.
