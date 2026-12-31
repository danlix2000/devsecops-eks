.PHONY: test test-offline locks
test:
	python3 -m unittest discover -s tests -v
# Keep the real loopback suite mandatory in 'make test' and in scripts/source-checks.sh.
test-offline:
	PYTHONPATH=tests python3 -m unittest -v $(patsubst tests/%.py,%,$(filter-out tests/test_app.py,$(wildcard tests/test_*.py)))
locks:
	bash scripts/lock-dependencies.sh
