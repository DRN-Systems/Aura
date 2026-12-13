# Interprocedural ownership and asynchronous lifetime contracts

AURA's native P-code engine carries bounded pointer-object identities, allocator-family summaries, pointer-return summaries, and formal-parameter lifetime effects across resolved direct calls and explicitly evidenced indirect calls. It distinguishes a concrete heap object passed into a wrapper from the wrapper's formal parameter identity, so `free_wrapper(p); *p` and `allocate_wrapper(); free(p); free(p)` can be tested across function boundaries.

## Custom allocator contracts

Add API-specific contracts to `rules/semantic_contracts.json` (or a separate JSON file passed using `--rules`):

```json
{
  "allocators": {
    "vendor_alloc": { "family": "vendor-buffer" }
  },
  "releases": {
    "vendor_release": { "family": "vendor-buffer", "pointer_arg": 1 }
  }
}
```

Argument indexes are zero-based. The family string is an analyst-defined matching key; it is not inferred from function names. Incomplete or wrong contracts can cause missed or spurious findings.

## Asynchronous borrow contracts

For APIs which retain a pointer until a documented completion/wait operation:

```json
{
  "async_retains": {
    "vendor_submit": { "pointer_args": [1], "completion_api": "vendor_wait" }
  },
  "async_completions": {
    "vendor_wait": { "pointer_arg": 1 }
  }
}
```

A release is reported as an asynchronous lifetime candidate if AURA cannot establish that the matching completion call dominates the release. The summaries also cross wrapper boundaries. The model is contract-driven and bounded; it does not prove the semantics of undocumented APIs, model every scheduler/interleaving, or replace a runtime race detector.

## Analysis limits

- Ownership tracking is an abstract static model, not concrete heap execution.
- Pointer identities are bounded and unresolved pointers are not guessed.
- `realloc` is represented as a two-outcome lifetime (`maybe_released`) because the old object is invalidated on success but remains valid on failure.
- Async completion is accepted only when the configured completion contract is associated with the same abstract object and the completion site is proven to dominate the release.
- Unknown allocator/release APIs require explicit contracts for family precision.
