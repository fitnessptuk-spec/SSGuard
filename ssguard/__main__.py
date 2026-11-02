"""Pozwala uruchomić SSGuard przez: python3 -m ssguard"""
import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
