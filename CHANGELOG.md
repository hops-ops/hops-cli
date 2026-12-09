### What's changed in v0.57.3

* chore(deps): update rust crate serde_json to v1.0.157 (#188) (by @renovate[bot])

  Co-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>

* chore(deps): update rust crate serde to v1.0.230 (#190) (by @renovate[bot])

  Co-authored-by: renovate[bot] <29139614+renovate[bot]@users.noreply.github.com>

* fix(local): install istio-cni where OrbStack k3s reads CNI plugins (#191) (by @patrickleet)

  fix(local): install istio-cni where OrbStack k3s reads CNI plugins

  The cni chart was pointed at data/current/bin. k3s --docker hands
  cri-dockerd data/cni, so the conflist named a plugin the runtime could
  not find and it kept the chain it had loaded before Istio. Ambient pods
  started outside the mesh and were enrolled 0.2-0.7s later; under STRICT
  mTLS every Knative cold start failed its first request with a 502.

  Implements [[tasks/knative-ambient-gateway-api]]


See full diff: [v0.57.2...v0.57.3](https://github.com/hops-ops/hops-cli/compare/v0.57.2...v0.57.3)
