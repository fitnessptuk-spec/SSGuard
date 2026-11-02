.PHONY: install user-install service test clean

# instalacja systemowa (pyta o sudo)
install:
	sudo ./install.sh

# instalacja użytkownika (~/.local), bez uprawnień roota
user-install:
	./install.sh --user

# instalacja systemowa + usługa systemd
service:
	sudo ./install.sh --service

# testy jednostkowe
test:
	python3 -m unittest discover -s tests -v

clean:
	find . -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
	rm -f smoke.out smoke-events.jsonl
