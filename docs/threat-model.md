# Threat Model

This document outlines the security risks faced by the system and the specific defenses we have implemented.

## 1. Primary Assets
What are we protecting?
-   **User Trust**: Users must feel safe scanning our QR codes. One bad experience can destroy confidence in the tool.
-   **Infrastructure integrity**: Our backend servers (AWS Lambda) must not be hijacked to attack other systems.

## 2. Identified Threats & Mitigations

### Threat 1: "Quishing" (QR Phishing)
**The Concept**:
Quishing is a cyberattack where a scammer hides a malicious link inside a QR code. Because humans cannot read QR codes with their eyes, they cannot verify the URL before scanning it.

**How we stop it**:
-   **Defense**: We use a **Hybrid Machine Learning Model**. It combines two different mathematical approaches to judge the URL.
-   **Analogy**: Think of it like a bank loan approval. One system checks your credit history (Logistic Regression), and another checks your current income and assets (Random Forest). We only approve the QR if both systems agree the risk is low.
-   **Outcome**: If a URL looks dangerous, we create a QR code that leads to a huge red "WARNING" screen instead of the phishing site.

### Threat 2: SSRF (The "Inside Job" Attack)
**The Concept**:
Server-Side Request Forgery (SSRF) is when an attacker tricks our server into talking to a private system it shouldn't access. For example, asking our server to download a file from `localhost` (the server itself) or a private database IP.

**How we stop it**:
-   **Defense**: **Private IP Blocking**.
-   **Mechanism**: Before our server processes any URL, it looks up the "phone number" (IP address) of that website.
-   **Rule**: If the IP address belongs to a private network (like `192.168.x.x` or `10.x.x.x`), we immediately block the request. We treat our server like a strict bouncer: "Public guests only. No staff-only areas."

### Threat 3: Denial of Service (DoS)
**The Concept**:
An attacker might try to overwhelm our system by sending millions of requests or asking for impossibly large QR codes, causing the system to crash or run up a huge bill.

**How we stop it**:
-   **Defense 1: Input Limits**. We strictly limit the length of URLs (2000 characters) and the size of the image (2000 pixels).
-   **Defense 2: Serverless Scaling**. Because we use AWS Lambda, Amazon automatically adds more computing power if traffic spikes. We don't have a single server that can crash; we have a swarm of potential workers.

### Threat 4: Model Evasion
**The Concept**:
Hackers are smart. They will try to tweak their URLs (e.g., adding "safe" words) to trick our AI into thinking a bad link is good.

**How we stop it**:
-   **Defense**: **Multiple Feature Layers**.
-   **Mechanism**: We don't just look at keywords. We look at 40 different attributes, including mathematical randomness (entropy) and structural depth. Even if an attacker fixes one part of their URL to look safe, the other 39 features will likely still trigger an alarm.
