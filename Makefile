.PHONY: install user-install service test clean

# system-wide install (asks for sudo)
install:
	sudo ./install.sh

# per-user install (~/.local), no root needed
user-install:
	./install.sh --user

# system-wide install + systemd service
service:
	sudo ./install.sh --service

# unit tests
test:
	python3 -m unittest discover -s tests -v

clean:
	find . -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
	rm -f smoke.out smoke-events.jsonl
