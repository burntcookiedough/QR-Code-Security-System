<p align="center">
  <img src="https://img.shields.io/badge/AWS-Lambda-FF9900?style=for-the-badge&logo=awslambda&logoColor=white" alt="AWS Lambda"/>
  <img src="https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"/>
  <img src="https://img.shields.io/badge/CloudFront-CDN-232F3E?style=for-the-badge&logo=amazonaws&logoColor=white" alt="CloudFront"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="MIT License"/>
</p>

<h1 align="center">Edge QR Security System</h1>

<p align="center">
  <b>Real-time QR Code Phishing Detection at the Edge</b><br/>
  A serverless, ML-powered security layer that protects users from malicious QR codes (Quishing).
</p>

---

## Overview

The **Edge QR Security System** is a high-performance API that generates QR codes while simultaneously analyzing the underlying URLs for phishing indicators. It uses a hybrid Machine Learning model (Logistic Regression + Random Forest) to score URLs in real-time, ensuring that malicious links are never directly encoded into a QR code.

### Key Features

| Feature | Description |
| :--- | :--- |
| **Real-Time ML Scoring** | Every URL is analyzed using 40 engineered features before a QR code is generated. |
| **Edge Deployment** | Hosted on AWS Lambda + CloudFront for sub-50ms global latency. |
| **Zero Authentication** | Public API with no keys required for quick integration. |
| **Graceful Degradation** | Risky URLs generate QR codes pointing to a warning page, not the malicious site. |
| **SSRF Protection** | Built-in defense against Server-Side Request Forgery attacks. |

---

## Architecture

```
User Request --> CloudFront CDN --> API Gateway --> AWS Lambda
                                                       |
                                     +--------+--------+--------+
                                     |        |                 |
                                  SSRF     Feature           ML Models
                                  Check    Extractor         (S3)
                                     |        |                 |
                                     +--------v--------+--------+
                                              |
                                     +--------v--------+
                                     |  Risk Decision  |
                                     |  (Safe/Warning) |
                                     +--------+--------+
                                              |
                                              v
                                        QR Code PNG
```

For a detailed breakdown, see [docs/architecture.md](docs/architecture.md).

---

## Project Structure

```
QR Code Security System/
|-- frontend/               # Static HTML/JS for the web interface
|   |-- index.html          # Main generator UI
|   |-- warning.html        # Warning page for suspicious URLs
|   |-- blocked.html        # Block page for high-risk URLs
|   +-- app.html            # Alternative compact UI
|
|-- lambda/                 # AWS Lambda backend
|   +-- lambda_function.py  # Core handler with ML inference
|
|-- models/                 # Pre-trained ML model weights (JSON)
|   |-- lr_model.json       # Logistic Regression parameters
|   +-- rf_model.json       # Random Forest tree structure
|
|-- docs/                   # Technical documentation
|   |-- architecture.md     # System design and data flow
|   |-- feature-engineering.md # Details on the 40 URL features
|   +-- threat-model.md     # Security threats and mitigations
|
|-- requirements.txt        # Python dependencies
|-- LICENSE                 # MIT License
+-- README.md               # This file
```

---

## Quick Start

### 1. API Usage (No Setup Required)

The API is publicly accessible. Generate a QR code by making a GET request:

```bash
curl "https://d1n1dt9yk1jnyv.cloudfront.net/qr?url=https://example.com" -o qr.png
```

**Parameters:**

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `url` | (required) | The target URL to encode. |
| `size` | `300` | Image dimensions in pixels (max 2000). |
| `ec` | `M` | Error correction level (L, M, Q, H). |
| `border` | `4` | White border width (0-10). |

### 2. Local Development

```bash
# Clone the repository
git clone https://github.com/your-username/qr-code-security-system.git
cd qr-code-security-system

# Create a virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 3. Deploying to AWS Lambda

1.  Package the Lambda function:
    ```bash
    cd lambda
    zip -r ../deployment.zip .
    ```
2.  Upload `deployment.zip` to AWS Lambda.
3.  Configure environment variables:
    -   `MODEL_BUCKET`: S3 bucket containing model files.
    -   `MODEL_PREFIX`: Path prefix within the bucket (e.g., `models`).
    -   `WEBSITE_ORIGIN`: Your CloudFront distribution URL.
4.  Upload `models/lr_model.json` and `models/rf_model.json` to S3.

---

## How It Works

1.  **Input**: User submits a URL via the API or web interface.
2.  **Validation**: The system checks URL format and blocks private IPs (SSRF protection).
3.  **Feature Extraction**: 40 features are computed (length, entropy, keywords, TLD, etc.).
4.  **ML Inference**: Two models score the URL:
    -   **Logistic Regression**: Linear pattern detection.
    -   **Random Forest**: Complex pattern detection.
5.  **Risk Score**: A hybrid score (0.0 - 1.0) determines the action:
    -   `< 0.45`: Safe. Standard QR code generated.
    -   `0.45 - 0.74`: Suspicious. QR redirects to warning page.
    -   `>= 0.75`: High Risk. QR redirects to block page.
6.  **Output**: A PNG image is returned.

---

## Documentation

| Document | Description |
| :--- | :--- |
| [Architecture](docs/architecture.md) | System design, component breakdown, and data flow diagrams. |
| [Feature Engineering](docs/feature-engineering.md) | Detailed explanation of the 40 URL features. |
| [Threat Model](docs/threat-model.md) | Security risks (Quishing, SSRF, DoS) and mitigations. |

---

## Technology Stack

-   **Backend**: Python 3.9+, AWS Lambda
-   **Frontend**: HTML5, CSS3, Vanilla JavaScript
-   **Infrastructure**: AWS CloudFront, API Gateway, S3
-   **ML**: Custom lightweight inference (no Scikit-Learn/TensorFlow runtime dependency)

---

## Contributing

Contributions are welcome. Please open an issue first to discuss proposed changes.

1.  Fork the repository.
2.  Create a feature branch (`git checkout -b feature/your-feature`).
3.  Commit your changes (`git commit -m 'Add some feature'`).
4.  Push to the branch (`git push origin feature/your-feature`).
5.  Open a Pull Request.

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

<p align="center">
  <sub>Built with security in mind.</sub>
</p>
