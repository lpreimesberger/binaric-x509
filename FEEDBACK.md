# FEEDBACK.md — binaric-x509 authoring friction

Notes on compiler / skill friction hit while writing this library. All library
code is Binaric `.sexpr` RVSDG (no Python/JS/Rust), verified with the `binaric`
CLI on PATH (`binaric 0.1+DEV`, git `46c929c`).

## 1. Named return-type annotations are not accepted

The task prompt wrote signatures as `(bool ok, bytes tbs_der)`. The parser
rejects identifiers inside a return type: `unknown type 'ok,'`. Only bare types
are valid: `-> (bool bytes)`. The skill's Quickstart uses bare types, but the
named form is what a task author naturally reaches for; worth an explicit
"return types are bare types, never `type name`" note.

## 2. `theta` result order must match the init-state order

`(theta ((%a ...) (%b ...) (%c ...)) ... (results %cont %a' %b' %c'))` returns
the final state in the order of the *init list*, and the destructuring binding
`((%x %y %z) (theta ...))` maps positionally. I swapped `%ni`/`%acc` order in
three loops (`dec_digits`, `read_bigendian`, `skip_tlvs`) and got silently wrong
values (e.g. `dec_digits "26"` -> 3) that only showed up as wrong epoch math.
No compiler warning for a swapped multi-output binding.

## 3. Multi-output prims must be destructured with the exact arity

`div_s`/`rem_s` return `(bool, i64)`; `bytes_at`/`bytes_slice`/`str_from_bytes`
return `(bool, ...)`; `buf_*` thread the buffer first. Binding a multi-output
prim to a single `(%v ...)` is rejected (`statement binds 1 output(s), but
expression produces 2`). `rem_s %len 4` for a divisibility check is a trap —
use `(prim bitand %len 3)` for non-negative lengths instead.

## 4. `theta` always executes the body at least once

Even when the continuation would be `false`, the body runs once. Guard the
per-iteration work with a `%do` flag and `(select %do %new %old)` for every
state variable (and `(select %do %should_continue false)` for the continuation),
otherwise the trailing out-of-range iteration corrupts the final state.

## 5. All prims are total (no traps)

`bytes_at`/`bytes_slice`/`str_from_bytes`/`div_*`/`rem_*` return `false`/empty
on out-of-range instead of trapping. This made the "compute everything, then
`select` on the ok flag" pattern viable for the DER walkers, but that property
is only discoverable from the inventory table, not the guide prose.

## 6. No base64 primop

`x509_pem_first_cert` needed base64 decode, which is absent from the primops.
Had to vendor a full decoder (alphabet table + 4-char groups + `=` padding).
Bit-layout bugs were easy: the standard byte0 is `(v0<<2)|(v1>>4)`, not a
24-bit accumulator shifted right (which drops the `v1>>4` low bits).

## 7. `.sexpr` runs print results to stderr; `.bnr` runs print to stdout

`binaric run lib/foo.sexpr` writes only `results=[...]` to **stderr** (stdout is
reserved for program stdout). `binaric run bundle.bnr --root foo` additionally
prints non-cap results to **stdout** in a clean CLI form (`#x"..."`, `true`,
raw `str`, decimal `i64`). Easy to read the wrong stream; the oracle was
initially written against stdout for `.sexpr` runs and returned empty.

## 8. `--fuel unlimited` is required for the PEM/cert walkers

The default 10,000-step budget is exceeded by the byte-scan + nested marker
match + base64 decode for a ~380-byte cert PEM (~700-byte PEM). The `.bnr` runs
needed `--fuel unlimited`. Not a correctness issue, but a hidden cost of
`O(n*m)` substring search in a pure byte language.

## 9. A `(cap key:ecdsa_p384)` entry cap cannot be granted from the CLI

`binaric run` refuses `--allow-crypto --key-slot ...` for a root whose entry
takes `(cap key:ecdsa_p384)` directly (`no grant flag supported in this
runtime`). The library root signature is correct for consumers; to test it end
to end I had to write `test/csr_wrapper.sexpr`, which mints the key with
`keygen_ecdsa_p384` from `(cap key_rng)` (grantable via `--allow-crypto`), calls
`x509_csr_create_p384`, and destroys the key. This matches the skill's
"test derived caps via a wrapper that mints them" guidance.

## 10. Version/extension walk subtlety: `[3] EXPLICIT` wraps the Extensions SEQUENCE

The `[3]` content is itself the `SEQUENCE OF Extension` DER (EXPLICIT tagging),
so the SAN walker must parse that inner `SEQUENCE` before iterating Extension
elements. Iterating the `[3]` content directly treated the outer SEQUENCE as the
first Extension and silently failed.
