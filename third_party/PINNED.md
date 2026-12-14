# Pinned upstream

- Project: https://github.com/cilium/tetragon (Apache-2.0)
- Tag: `v1.8.0`
- Commit: `a5a667837d4b1ecd9018797994bb4e39b98702e1`

Vendored from that commit (unchanged, Apache-2.0):

- `schemas/cilium.io_tracingpolicies.yaml` from `pkg/k8s/apis/cilium.io/client/crds/v1alpha1/`
- `schemas/cilium.io_tracingpoliciesnamespaced.yaml` from the same folder
- `upstream_examples/*` from `examples/quickstart/` and `examples/tracingpolicy/` (file name = path with `/` replaced by `_`)

The hook catalog in `src/tetrascribe/catalog.py` is derived only from these examples. Re-create the full clone with:

```
git clone --depth 1 --branch v1.8.0 https://github.com/cilium/tetragon third_party/tetragon
```
