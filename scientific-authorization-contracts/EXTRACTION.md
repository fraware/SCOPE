# Extracting `scientific-authorization-contracts` to an independent repository

## Status

**In-tree publishable source:** this directory remains the authoritative source for
`scientific-authorization-contracts==2.2.0` until an independent GitHub repository
is created and CI publishes wheels from it.

**Release identity (local build):** see
`docs/release_identity/scientific-authorization-contracts-2.2.0.json` and the
companion `--require-hashes` fragment
`docs/release_identity/scientific-authorization-contracts-2.2.0.hashes.txt`.

**Blocker:** creating `github.com/<org>/scientific-authorization-contracts` requires
org credentials / permissions not available in the SCOPE agent environment. Leave
this package in the monorepo as the wheel build root; SCOPE and AKTA pin
`scientific-authorization-contracts==2.2.0` by version and SHA-256.

## Target layout (independent repo)

```
scientific-authorization-contracts/
  pyproject.toml
  README.md
  LICENSE
  src/scientific_authorization_contracts/
    __init__.py
    envelope.py
    operations.py
    targets.py
    environments.py
    cardinality.py
    constraints.py
    expiration.py
    runtime_request.py
    hashing.py
    grant.py
    status.py
    manifest.py
    loaders.py
    errors.py
    required_context.py
    schemas/
    vocabularies/
    conformance/
  tests/
  .github/workflows/publish.yml
  release_identity/
    scientific-authorization-contracts-2.2.0.json
```

## Extraction steps (human / org credentials required)

1. Create an empty GitHub repository `scientific-authorization-contracts` under the
   owning org (requires `repo` create permission; agent environments typically lack this).
2. From SCOPE:
   ```bash
   git subtree split -P scientific-authorization-contracts -b contracts-split
   git push git@github.com:<org>/scientific-authorization-contracts.git contracts-split:main
   ```
   (or copy the subtree into a new empty repo preserving history).
3. Point `project.urls` at the new repository; add `LICENSE` if not already present.
4. Add `.github/workflows/publish.yml` to build wheel + sdist on tags, write SHA-256
   digests into `release_identity/scientific-authorization-contracts-2.2.0.json`,
   and attach artifacts to the GitHub Release.
5. Publish `2.2.0` to the chosen index (or GitHub Releases assets). Confirm digests
   match the SCOPE identity file (rebuild if sources changed).
6. Update SCOPE `pyproject.toml` / CI to install with
   `pip install --require-hashes -r docs/release_identity/scientific-authorization-contracts-2.2.0.hashes.txt`
   (or an equivalent lockfile). Mirror the same pin in AKTA
   `policy/shared_contracts_pin.json`.
7. Remove the subtree from SCOPE once consumers install from the registry; keep thin
   facades under `scope/authorization_envelope.py` and `scope/contract_loader.py`.

## Local verification (no remote required)

```bash
python -m build --outdir dist/contracts scientific-authorization-contracts
python -c "import hashlib, pathlib; p=pathlib.Path('dist/contracts');
print({f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in p.iterdir()})"
```

Compare digests to `docs/release_identity/scientific-authorization-contracts-2.2.0.json`.

## SemVer rule

Any change to containment, algebra, schemas, vocabularies, or hash canonicalization
bumps **this** package (not only SCOPE).
