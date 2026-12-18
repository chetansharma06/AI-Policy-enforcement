# Test suite

Run all local tests except external OPA and slow tests:

```powershell
pytest -m "not opa and not slow"
```

Groups:

```powershell
pytest -m unit
pytest -m integration
pytest -m policy
pytest -m security
pytest -m opa
pytest -m slow
```

Run policy fixtures through the Python evaluator before publishing:

```powershell
python -m backend.app.policies.test policies/*.yaml --cases tests/policy/cases.yaml
```

Run coverage with the configured measured baseline threshold:

```powershell
pytest --cov=backend/app/pdp --cov=backend/app/pep --cov=backend/app/policies --cov=backend/app/decisions --cov=backend/app/shadow --cov=backend/app/exceptions --cov=backend/app/detectors --cov-report=term-missing
```

Lint and type-check:

```powershell
ruff check backend tests sdk
mypy backend/app
```
