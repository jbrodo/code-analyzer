# Python

## Toolchain
| Purpose | Tools (prefer what the project configures) |
|---|---|
| Lint + format | `ruff check .`, `ruff format --check .` (replaces flake8/isort/black in most projects), `pylint` for deeper design checks |
| Types | `mypy --strict` on typed packages, `pyright` |
| Tests | `pytest -q`, `pytest --lf` for last failures, `coverage run -m pytest && coverage report` |
| Security | `bandit -r src -q`, `pip-audit`, `semgrep --config p/python` |
| Debugging | `python -X dev`, `python -W error`, `faulthandler`, `pdb`/`breakpoint()`, `tracemalloc` |

## High-signal bug patterns
- **Mutable default arguments** `def f(x=[])` — state shared across calls.
- **Late-binding closures** in loops: `lambdas = [lambda: i for i in range(3)]` all return 2.
- **Bare / broad except**: `except:` or `except Exception: pass` hides real errors (also catches `KeyboardInterrupt` with bare except).
- **`is` vs `==`** for strings/ints (`if x is "a"`); comparing to `None` with `==`.
- **Modifying a collection while iterating** it (`for k in d: del d[k]`).
- **Integer/float division & rounding**: `round()` uses banker's rounding; use `decimal.Decimal` for money.
- **Naive vs aware datetimes** mixed; `datetime.utcnow()` returns naive (deprecated in 3.12) — use `datetime.now(timezone.utc)`.
- **Resource leaks**: `open()`, sockets, DB cursors without `with`.
- **Async pitfalls**: missing `await` (coroutine never runs, `RuntimeWarning: coroutine was never awaited`), blocking calls (`requests`, `time.sleep`) inside `async def`, fire-and-forget `asyncio.create_task` without keeping a reference.
- **Shadowing** builtins/modules (`list = …`, a local file named `json.py`).
- **Generators consumed twice**; `zip` silently truncating (use `zip(..., strict=True)`).
- **Circular imports** surfacing as `ImportError`/`AttributeError: partially initialized module`.
- **Thread safety**: GIL does not make `x += 1` or check-then-act atomic.

## Security pitfalls
- `subprocess` with `shell=True` and interpolated input; `os.system`.
- `eval`, `exec`, `pickle.loads`, `yaml.load` (use `yaml.safe_load`), `marshal` on untrusted data.
- SQL built with f-strings / `%` — use parameters (`cursor.execute(sql, params)`) or the ORM.
- `requests` with `verify=False`; missing `timeout=` (hangs forever).
- Path traversal: `open(os.path.join(base, user_path))` without `resolve()` + prefix check.
- `tempfile.mktemp`; predictable temp names; `random` for tokens (use `secrets`).
- Django/Flask: `DEBUG=True`, `mark_safe`/`|safe` on user data, missing CSRF, `SECRET_KEY` in source.

## Best practices checklist
- Type hints on public functions; `from __future__ import annotations` or 3.10+ syntax (`X | None`).
- `dataclasses`/`attrs`/`pydantic` for records instead of dicts with fixed keys.
- `pathlib.Path` over string paths; `with` for every resource.
- Specific exceptions; `raise ... from err` to keep the cause; never silence without logging.
- `logging` (with `logger = logging.getLogger(__name__)`) instead of `print` in libraries.
- No logic at import time; `if __name__ == "__main__":` for scripts.
- Dependencies pinned via lock file (uv/poetry/pip-tools); `pyproject.toml` as single config source.
- Functions ≤ ~50 lines, cyclomatic complexity ≤ 10 (`ruff` rule `C901`).
- PEP 8 naming: `snake_case` functions, `PascalCase` classes, `UPPER_CASE` constants.

## Idiomatic fixes
```python
# before                                  # after
def add(item, items=[]):                  def add(item, items: list | None = None):
    items.append(item)                        items = [] if items is None else items
    return items                              items.append(item); return items

try: do()                                 try: do()
except: pass                              except TimeoutError as err:
                                              log.warning("retrying after timeout: %s", err)

cur.execute(f"SELECT * FROM u WHERE id={uid}")   cur.execute("SELECT * FROM u WHERE id = %s", (uid,))
```

## Testing
- `pytest` fixtures over setUp/tearDown; `tmp_path`, `monkeypatch`, `caplog`.
- `hypothesis` for property-based tests of parsers/serializers.
- Reproduce a bug as a failing test first; name it after the behaviour (`test_refund_rejects_negative_amount`).
