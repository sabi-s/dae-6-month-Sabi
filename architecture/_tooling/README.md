# Architecture diagram generators (diagrams as code)

These scripts generate the six diagrams in the parent [`architecture/`](../) folder. Each diagram is built as
an **SVG** by a small Python script (standard library only — no packages to install), then rendered to **PNG**
with headless Microsoft Edge. The diagrams are therefore reproducible and version-controlled rather than drawn by
hand.

> These are coordinate-based SVG builders (boxes placed by hand-tuned x/y values), not a general-purpose drawing
> library. They are kept here so the diagrams can be regenerated or adjusted, not as reusable tooling.

## Files
| File | Builds |
|---|---|
| `svglib.py` | Shared SVG helper class and colour palette (imported by `make_diagrams2.py`) |
| `make_diagrams.py` | Diagram 1 (hybrid architecture) and 4 (JML workflow) |
| `make_diagrams2.py` | Diagrams 2 (on-prem), 3 (cloud), 5 (sign-in), 6 (monitoring / IR) |
| `render.ps1` | Renders every diagram's SVG to PNG (all six sizes built in) |

All four files must sit in the same folder, because `make_diagrams2.py` does `import svglib`.

## Requirements
- Python 3 (standard library only)
- Microsoft Edge (used headless to rasterise the SVGs)

## Regenerate
Run from this `_tooling/` folder. Pass `..` as the output directory so the files land in `architecture/`:

```powershell
# 1. build the SVGs
python make_diagrams.py  ..
python make_diagrams2.py ..

# 2. render SVG -> PNG
.\render.ps1 -Dir ..
```

`make_diagrams.py` writes `01_*.svg` and `04_*.svg`; `make_diagrams2.py` writes `02_*`, `03_*`, `05_*`, `06_*`.
`render.ps1` produces the matching `*.png` at 1.5x scale (a 2000-wide canvas renders at 3000 px).

## Notes
- The `--window-size` in `render.ps1` must match the `SVG(width, height)` value in the Python for each diagram,
  or the PNG will be cropped or padded. The sizes are already in sync with the committed diagrams.
- Diagram text is placed by coordinates; after editing any label, re-render and check for overlaps.
