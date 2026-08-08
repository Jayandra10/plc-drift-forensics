.PHONY: check format test

check:
	python -m ruff check .
	python -m black --check .
	python -m mypy --strict src/drift
	python -m pytest

format:
	python -m ruff check --fix .
	python -m black .

test:
	python -m pytest

