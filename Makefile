.PHONY: install test lint clean

install:
	pip install -e ".[dev]"

test:
	pytest -v

lint:
	flake8 src/honeypot_logger/ tests/
	mypy src/honeypot_logger/

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	rm -rf .pytest_cache .mypy_cache dist build *.egg-info

docker:
	docker build -t rumaiiis/honeypot-logger .
