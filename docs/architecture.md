# System Architecture

## Executive Summary
The QR Code Security System ("Edge QR") is a high-performance, serverless security solution designed to mitigate "Quishing" (QR Code Phishing). It generates QR codes dynamically while analyzing the underlying URLs for malicious intent in real-time. The system leverages edge computing principles to ensure minimal latency, providing a seamless user experience while maintaining a robust security posture.

## High-Level Architecture Diagram

```mermaid
graph TD
    User([User / Client])
    CDN[CloudFront CDN]
    Gateway[API Gateway]
    Lambda[AWS Lambda Function]
    SSRF{SSRF Check}
    Feat[Feature Extractor]
    Models[ML Models S3]
    
    subgraph "Decision Logic"
        LR[Logistic Regression]
        RF[Random Forest]
        Hybrid[Hybrid Scorer]
        Gate{Risk Assessment}
    end

    Result[QR Generator]

    %% Flow
    User -->|1. GET /qr?url=...| CDN
    CDN -->|2. Forward Request| Gateway
    Gateway -->|3. Invoke| Lambda
    
    Lambda -->|4. Resolve Hostname| SSRF
    SSRF -- "Private IP (Risk)" --> Blocked[Blocked / Warning QR]
    SSRF -- "Public IP (Safe)" --> Feat
    
    Feat -->|5. Extract 40 Features| LR & RF
    Models -.->|Load Weights| LR & RF
    
    LR -->|Score A| Hybrid
    RF -->|Score B| Hybrid
    Hybrid -->|Final Risk Score| Gate
    
    Gate -- "Score >= 0.75" --> Blocked
    Gate -- "Score >= 0.45" --> Warning[Warning QR]
    Gate -- "Score < 0.45" --> Safe[Standard QR]
    
    Safe --> Result
    Warning --> Result
    Blocked --> Result
    
    Result -->|Return PNG| User
```

## Detailed Component Analysis

### 1. Frontend: The Edge Interface
The frontend is the user's entry point. It is not just a visual layer but a "Single Page Application" (SPA) designed for speed and responsiveness.
-   **Why it works this way**: Instead of hosting the website on a single server (which would be slow for users far away), we host it on a Content Delivery Network (CDN). This replicates the site's files to hundreds of servers worldwide, ensuring it loads instantly regardless of the user's location.
-   **Core Technologies**: HTML5 and Vanilla JavaScript. We avoid heavy frameworks to keep the initial load time under 100 milliseconds.

### 2. Backend: Serverless Compute Layer
The backend is the brain of the operation. It is built on a "Serverless" architecture using AWS Lambda.
-   **Why Serverless?**: Traditional servers run 24/7, costing money even when idle. AWS Lambda only runs when a request is made. This "Function-as-a-Service" model scales automatically—from zero requests to thousands per second—without manual intervention.
-   **Functionality**:
    -   **Input Validation**: Before processing, the system checks if the URL is valid and conforms to standard internet protocols.
    -   **Security Checks**: It actively prevents "Server-Side Request Forgery" (SSRF) by verifying that the URL does not point to internal infrastructure.

### 3. Machine Learning Engine
This is the security core that classifies URLs as safe or malicious.
-   **Inference**: This is the process of using pre-learned rules to judge new data. We do not "train" the model on every request; we use a frozen, pre-trained state to make split-second decisions.
-   **Hybrid Approach**: We combine two different mathematical models to reduce errors:
    -   **Logistic Regression**: Excellent at detecting broad, linear patterns (e.g., "URLs with 'login' and 'bank' are often bad").
    -   **Random Forest**: A collection of "decision trees" that can find complex, non-linear relationships (e.g., "If the URL is short BUT has high randomness AND uses a specific suspicious domain extension, it is malicious").

## Data Flow Description

1.  **Request Initiation**: A user inputs a URL. The browser sends a request to our API endpoint.
2.  **Infrastructure Routing**: The request travels through the nearest CloudFront node to the API Gateway, which triggers our Lambda function.
3.  **Security Filtering**: The Lambda function first checks the destination IP address. If the URL points to a private network (like a home router or corporate intranet), it is rejected immediately.
4.  **Feature Extraction**: The system breaks the URL down into 40 distinct details (see Feature Engineering docs).
5.  **Risk Calculation**: The ML models calculate a risk probability between 0.0 (Safe) and 1.0 (Definite Phishing).
6.  **Response Generation**:
    -   If the risk is low, we generate a standard QR code.
    -   If the risk is high, we generate a QR code that redirects the user to a safety warning page instead of the original link.
7.  **Delivery**: The final QR code image (PNG) is streamed back to the user's browser.
