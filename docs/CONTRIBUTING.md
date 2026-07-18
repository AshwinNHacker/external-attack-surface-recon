# Contributing to EASR

Thank you for your interest in contributing to EASR!

## Development Setup

```bash
git clone https://github.com/YOUR_USERNAME/external-attack-surface-recon.git
cd external-attack-surface-recon
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
```

## Adding a New Module

1. Create a new file in `src/modules/`
2. Inherit from `BaseModule`
3. Implement `run()`, `validate_target()`, and `get_metadata()`
4. Register in `easr.py`

Example:

```python
from src.modules.base_module import BaseModule

class MyModule(BaseModule):
    def __init__(self):
        super().__init__("my_module", "Description", "1.0.0")

    async def run(self, target, config):
        # Your reconnaissance logic
        return [self.create_finding(...)]

    def validate_target(self, target):
        return True
```

## Code Style

- Follow PEP 8
- Use `black` for formatting
- Add type hints where possible
- Write tests for new functionality

## Pull Request Process

1. Fork the repository
2. Create a feature branch
3. Add tests and documentation
4. Submit PR with clear description
