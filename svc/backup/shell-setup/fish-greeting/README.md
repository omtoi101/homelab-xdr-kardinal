# fish greeting that fits the window

`./install.sh` installs a `fish_greeting` (needs `fish` and `fastfetch`) with its own ASCII art and fastfetch config.
An existing fastfetch `config.jsonc` is replaced and saved as `config.jsonc.bak`.

| Window | Shown |
|---|---|
| 130+ columns | art and system info |
| 52-129 columns, 20+ rows | full art only |
| 42+ columns, 17+ rows | smaller art |
| 22+ columns | half-size art |
| narrower | nothing |

It redraws on resize until the first command is run, so command output is never cleared.
