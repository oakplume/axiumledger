# Building the documentation

The documentation under `docs/` is authored in MyST Markdown and built with **Sphinx**, **PyData Sphinx Theme**, **myst-parser**, and **sphinx-design**.

## Local HTML build

Create an isolated Python virtual environment outside the Cargo workspace (or in a temporary directory), install `docs/requirements.txt`, and run `sphinx-build`:

```console
python -m venv .venv-docs
.venv-docs/bin/pip install -r docs/requirements.txt
.venv-docs/bin/sphinx-build -b html docs docs/_build/html
```

On Windows PowerShell:

```powershell
python -m venv .venv-docs
.\.venv-docs\Scripts\pip.exe install -r docs\requirements.txt
.\.venv-docs\Scripts\sphinx-build.exe -b html docs docs\_build\html
```

Open `docs/_build/html/index.html` in a browser to inspect the rendered light/dark theme, 2x2 landing grid, section navigation, and `On this page` sidebar.

:::{note}
`docs/_build/` and `.venv-docs/` are ignored by `.gitignore`. Do not commit built HTML artifacts or Python virtual environments to the Rust repository.
:::
