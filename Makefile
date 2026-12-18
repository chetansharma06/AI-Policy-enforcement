.PHONY: run test lint coverage policy-test demo e2e

run:
	uvicorn backend.app.main:app --reload

test:
	pytest

lint:
	ruff check backend tests sdk

coverage:
	pytest --cov=backend/app/pdp --cov=backend/app/pep --cov=backend/app/policies --cov=backend/app/decisions --cov=backend/app/shadow --cov=backend/app/exceptions --cov=backend/app/detectors --cov-report=term-missing

policy-test:
	python -m backend.app.policies.test policies/*.yaml --cases tests/policy/cases.yaml

demo:
	python -m backend.app.seed
	python docker/demo_traffic.py

e2e:
	npm --prefix tests/e2e install
	npm --prefix tests/e2e run test
