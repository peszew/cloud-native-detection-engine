# Contributing

Contributions are welcome! Here's how to get started:

## Development Setup

```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/cloud-native-detection-engine.git
cd cloud-native-detection-engine

# Create a virtual environment
python -m venv .venv
.venv\Scripts\activate  # Windows
# source .venv/bin/activate  # Linux/Mac

# Install all dependencies
pip install -r detection_engine/requirements.txt
pip install -r ml_training/requirements.txt
pip install -r dashboard/requirements.txt
pip install -r tests/requirements.txt
```

## Running Tests

```bash
pytest tests/ -v --tb=short
```

## Code Style

- Python 3.11+ with type hints
- Follow PEP 8
- Docstrings for all public functions

## Pull Request Guidelines

1. Fork the repo and create a feature branch
2. Write tests for new functionality
3. Ensure all tests pass before submitting
4. Describe your changes in the PR description
