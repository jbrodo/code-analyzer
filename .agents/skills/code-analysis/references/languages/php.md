# PHP

## Toolchain
| Purpose | Tools |
|---|---|
| Static analysis | PHPStan (`level: max` or as high as feasible), Psalm (with taint analysis `--taint-analysis`) |
| Style | PHP-CS-Fixer, PHP_CodeSniffer (PSR-12 / PER-CS) |
| Refactoring | Rector |
| Tests | PHPUnit, Pest, Infection (mutation testing) |
| Security | `composer audit`, Psalm taint, `semgrep --config p/php` |
| Debugging | Xdebug, `error_reporting(E_ALL)` in dev |

## High-signal bug patterns
- **Loose comparison** `==` (`"abc" == 0` is false in PHP 8 but `"1e3" == "1000"` true); `in_array`/`array_search` without strict flag; `switch` uses loose comparison (use `match`).
- **Null handling**: undefined index/array key warnings, `null` passed to non-nullable internal params (deprecated 8.1).
- **References** in `foreach ($a as &$v)` left dangling after the loop.
- **`empty()`/`isset()`** treating `"0"` as empty.
- **Timezone/date**: `date()` with default timezone; use `DateTimeImmutable` with explicit zone.
- **Floating-point money**; `intdiv` vs `/`.
- **Exceptions** swallowed with `@` error suppression.
- **ORM**: N+1 in Eloquent/Doctrine (`with()`/eager loading), mass assignment (`$guarded = []`).

## Security pitfalls
- SQL concatenation with `mysqli_query`/PDO `query` — use prepared statements with bound params.
- XSS: echoing unescaped data (`htmlspecialchars($s, ENT_QUOTES, 'UTF-8')` or template auto-escaping; Blade `{!! !!}` is raw).
- `unserialize()` on user input (object injection) — use JSON.
- File inclusion: `include $_GET['page']`; file uploads without type/size/name checks stored under webroot.
- `exec`/`shell_exec`/`system` with input (use `escapeshellarg` or avoid).
- Weak hashing (`md5`, `sha1`) for passwords — use `password_hash`/`password_verify`.
- Session fixation (regenerate id on login), missing CSRF tokens, `extract($_POST)`.

## Best practices checklist
- `declare(strict_types=1);` at the top of every file; full parameter/return/property types.
- PSR-4 autoloading, PSR-12/PER coding style; Composer lock committed.
- Readonly properties and constructor promotion for value objects (8.1+); enums instead of constants (8.1+).
- Dependency injection via container; no global state, no `static` service locators.
- Exceptions over error codes; typed custom exceptions.
- Framework conventions (Laravel/Symfony) for validation, auth, CSRF instead of hand-rolled.

## Idiomatic fixes
```php
// before
$r = $db->query("SELECT * FROM users WHERE email = '$email'");
// after
$stmt = $pdo->prepare('SELECT * FROM users WHERE email = :email');
$stmt->execute(['email' => $email]);

// before: if (in_array($id, $allowed))      // after: if (in_array($id, $allowed, true))
```

## Testing
- PHPUnit data providers for edge cases; database transactions rolled back per test.
- Infection to check that tests actually catch regressions.
