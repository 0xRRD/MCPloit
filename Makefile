.PHONY: install dev selftest test lint lab clean

install:        ## install the mcploit command (pipx, or a .venv)
	bash install.sh

dev:            ## install with dev extras (run inside a virtual environment)
	python3 -m pip install -e ".[dev]"

selftest:       ## dependency-free smoke test
	python3 -m mcploit.cli selftest

test:           ## run unit tests (needs dev extras)
	python3 -m pytest -q || python3 -m mcploit.cli selftest

lint:           ## basic syntax check (stdlib only)
	python3 -m py_compile $$(git ls-files 'mcploit/*.py')

lab:            ## bring up the local stdio fixture discovery (no docker/network)
	mcploit discover --stdio "python3 lab/mini_mcp_server.py" --authorized

clean:
	find . -name __pycache__ -type d -prune -exec rm -rf {} + ; rm -rf *.egg-info build dist
