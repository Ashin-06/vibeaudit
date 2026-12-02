# vibeaudit (npx)

Run the [vibeaudit](https://github.com/Ashin-06/vibeaudit) security scanner without installing Python packages yourself:

```bash
npx @ashin06/vibeaudit scan .
npx @ashin06/vibeaudit scan . --report html --report pdf
```

This package runs the vibeaudit release with the same version from PyPI. It uses `uvx` if you have
[uv](https://docs.astral.sh/uv/), then `pipx`, and otherwise creates a private virtual environment once in your
cache folder. It needs Python 3.11 or newer (or uv, which can fetch Python for you). vibeaudit itself has no
runtime dependencies.

See the [main README](https://github.com/Ashin-06/vibeaudit#readme) for what it checks and every option.
