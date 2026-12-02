import subprocess


def run_cmd(command: str) -> str:
    """Run a shell command."""
    return subprocess.check_output(command, shell=True, text=True)
