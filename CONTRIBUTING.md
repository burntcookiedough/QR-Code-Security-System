# Contributing to Edge QR Security System

Thank you for your interest in contributing to this project. This document provides guidelines and instructions for contributing.

## How to Contribute

### Reporting Bugs

If you find a bug, please open an issue on GitHub with the following information:

1. A clear, descriptive title.
2. Steps to reproduce the issue.
3. Expected behavior vs. actual behavior.
4. Environment details (OS, Python version, browser if applicable).

### Suggesting Features

Feature requests are welcome. Please open an issue and include:

1. A clear description of the feature.
2. The problem it solves or the use case.
3. Any relevant examples or mockups.

### Submitting Code

1. **Fork** the repository.
2. **Create a branch** for your feature or fix:
   ```bash
   git checkout -b feature/your-feature-name
   ```
3. **Make your changes**. Follow the existing code style.
4. **Test** your changes locally.
5. **Commit** with a clear message:
   ```bash
   git commit -m "Add: description of your change"
   ```
6. **Push** to your fork:
   ```bash
   git push origin feature/your-feature-name
   ```
7. **Open a Pull Request** against the `main` branch.

## Code Style

- **Python**: Follow PEP 8. Use `black` for formatting and `flake8` for linting.
- **HTML/CSS/JS**: Use consistent indentation (2 spaces for HTML/CSS, 2 spaces for JS).
- **Commits**: Use clear, imperative-mood commit messages (e.g., "Add SSRF check" not "Added SSRF check").

## Development Setup

```bash
# Clone your fork
git clone https://github.com/YOUR-USERNAME/qr-code-security-system.git
cd qr-code-security-system

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

## Pull Request Checklist

Before submitting a PR, ensure:

- [ ] Code follows the project style guidelines.
- [ ] All existing tests pass (if applicable).
- [ ] New features include appropriate documentation updates.
- [ ] The PR description clearly explains the change.

## Questions?

If you have questions, feel free to open an issue with the "question" label.

Thank you for contributing.
