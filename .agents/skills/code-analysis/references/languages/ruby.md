# Ruby (and Rails)

## Toolchain
| Purpose | Tools |
|---|---|
| Lint / style | RuboCop (+ `rubocop-rails`, `rubocop-rspec`, `rubocop-performance`), Standard |
| Types | Sorbet (`srb tc`) or RBS + Steep |
| Tests | RSpec, Minitest, FactoryBot, SimpleCov |
| Security | Brakeman (Rails), `bundle audit`, `semgrep --config p/ruby` |
| Performance | `bullet` (N+1), `rack-mini-profiler`, `stackprof`, `memory_profiler` |

## High-signal bug patterns
- **`nil` errors** (`NoMethodError: undefined method for nil`); overuse of `&.` hiding real absence; `try`.
- **Mutable constants/strings** shared across requests (use `# frozen_string_literal: true`, `.freeze`).
- **Truthiness**: only `nil`/`false` are falsy — `0` and `""` are truthy.
- **`rescue => e`** catching `StandardError` broadly; `rescue Exception` catching signals/exit.
- **Rails**: N+1 (use `includes`/`preload`), callbacks with side effects (emails in `after_save` inside transactions — use `after_commit`), `update_attribute` skipping validations, `default_scope` surprises, missing DB indexes/unique constraints behind `validates :uniqueness` (race).
- **Thread safety** in Puma: class-level instance variables / memoization (`@x ||=` at class level).
- **Monkey patching** core classes causing conflicts.
- **Time zones**: `Time.now` vs `Time.zone.now`, `Date.today` vs `Date.current`.

## Security pitfalls
- SQL: string interpolation in `where("name = '#{params[:n]}'")` — use `where(name: ...)` or placeholders.
- Mass assignment without strong parameters (`params.require(...).permit(...)`).
- XSS via `html_safe`, `raw`, `<%==`; `render inline:` with user input.
- Command injection: backticks, `system("cmd #{x}")`, `Kernel#open` with user input (`|cmd`); use `system("cmd", arg)`.
- `YAML.load`/`Marshal.load` on untrusted data (use `YAML.safe_load`).
- `send`/`constantize` with user input; open redirects (`redirect_to params[:url]`).

## Best practices checklist
- Small methods, single responsibility; service objects / form objects to keep models and controllers thin.
- `frozen_string_literal` magic comment; prefer `each_with_object`, `map`, `select` over manual accumulation.
- Guard clauses over nested conditionals; keyword arguments for >2 params.
- Explicit DB constraints (null, unique, foreign keys) backing validations.
- Background jobs idempotent, with arguments as IDs (not objects).
- Logging with tagged/structured logs; no secrets in logs (`filter_parameters`).

## Idiomatic fixes
```ruby
# before                                         # after
User.where("email = '#{params[:email]}'")        User.where(email: params[:email])
system("convert #{path} out.png")                system("convert", path, "out.png", exception: true)
after_save :send_welcome_email                   after_create_commit :send_welcome_email
```

## Testing
- RSpec request specs for controllers; `let` lazily, avoid `let!` overuse; `travel_to` for time.
- Factories minimal; `bullet` raising in test env to catch N+1.
