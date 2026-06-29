# 2. Blind OS Command Injection — Shipping Label ("Label Printer")

### Vulnerability Title

OS Command Injection in shipping-label generation leading to remote code
execution.

### Description

When generating a shipping label, the server passes the user-supplied
recipient name into a shell command built by string concatenation and
executed with shell=True:

> subprocess.run(f"label-printer '{recipient_name}' --order {order_id}",
> shell=True, ...)

Because the name is placed inside a single-quoted shell argument without
sanitisation, an attacker can close the quote (') and inject arbitrary
shell commands, which run with the privileges of the web process (root
inside the container). It is "blind" — the command runs during label
generation and the output is retrieved afterwards via the status-check
endpoint. The root cause is invoking a shell with untrusted input.

### Steps to Reproduce

1\. Log in as customer1 / Customer123! and open **Orders** (Order \#1).

2\. Under *Generate Shipping Label*, set **Recipient name** to:

> test'; id; echo '

3\. Click **Print**, then click **Check Status**.

4\. The output box returns the result of the injected id command (e.g.
uid=0(root) gid=0(root) groups=0(root)) instead of a normal label line —
proving arbitrary command execution.

5\. Arbitrary files can be read by changing the command, e.g. test'; cat
/etc/passwd; echo '.

> <img src="assets/02-os-command-injection-label-printer/media/image1.png"
> style="width:6.5in;height:3.90278in" /><img src="assets/02-os-command-injection-label-printer/media/image2.png"
> style="width:6.5in;height:3.88889in" />

### 

### 

### Impact

• Full Remote Code Execution on the application server.

• Read/modify/delete any file (config, source, secrets, the database).

• Install backdoors, pivot to internal systems, exfiltrate data —
complete server compromise.

• Loss of confidentiality, integrity, and availability.

### Remediation

1\. Never use shell=True with user input. Pass arguments as a list, e.g.
subprocess.run(\["label-printer", recipient_name, "--order",
str(order_id)\]), so input is never interpreted by a shell.

2\. Validate / allow-list the recipient name (expected characters only).

3\. Run the service as a non-root, least-privilege user.

4\. Apply container hardening and egress restrictions to limit blast
radius.

### CVSS Score

**CVSS v3.1: 8.8 (High)**

Vector: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H

AV:N · AC:L · PR:L (any logged-in customer with an order) · UI:N · S:U ·
C/I/A:H — arbitrary command execution gives full control of the host
process.
