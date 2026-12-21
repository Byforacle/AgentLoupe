"""Console entry point for the `agentloupe` command."""

import sys

from consumer.main import cli

__all__ = ["cli"]

if __name__ == "__main__":
    sys.exit(cli())
