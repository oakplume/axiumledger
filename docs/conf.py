# Configuration file for the Sphinx documentation builder.
# Styled after the PyData Sphinx Theme + MyST + sphinx-design layout.

project = "AxiomLedger"
copyright = "2026, AxiomLedger contributors. All rights reserved."
author = "AxiomLedger contributors"
release = "0.1.0"
version = "0.1.0"

extensions = [
    "myst_parser",
    "sphinx_design",
]

myst_enable_extensions = [
    "colon_fence",
    "deflist",
    "fieldlist",
]

source_suffix = {
    ".rst": "restructuredtext",
    ".md": "markdown",
}

root_doc = "index"
exclude_patterns = ["_build", "Thumbs.db", ".DS_Store"]

html_theme = "pydata_sphinx_theme"
html_title = "AxiomLedger documentation"
html_static_path = ["_static"]
html_css_files = ["axiomledger.css"]

html_theme_options = {
    "logo": {
        "image_light": "_static/logo-light.svg",
        "image_dark": "_static/logo-dark.svg",
        "alt_text": "AxiomLedger documentation",
    },
    "navbar_start": ["navbar-logo"],
    "navbar_center": ["navbar-nav"],
    "navbar_end": ["search-button", "theme-switcher", "navbar-icon-links"],
    "navbar_persistent": [],
    "header_links_before_dropdown": 4,
    "show_nav_level": 1,
    "navigation_depth": 2,
    "secondary_sidebar_items": ["page-toc", "sourcelink"],
    "icon_links": [
        {
            "name": "GitHub",
            "url": "https://github.com/oakplume/verus-harness",
            "icon": "fa-brands fa-github",
            "type": "fontawesome",
        },
    ],
    "footer_start": ["copyright"],
    "footer_end": ["sphinx-version", "theme-version"],
}

html_sidebars = {
    "index": [],
}
