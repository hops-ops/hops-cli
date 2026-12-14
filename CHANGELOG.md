### What's changed in v0.57.5

* fix: default local Istio stack to v1.4.3 (#193) (by @patrickleet)

  fix: default local Istio stack to v1.4.3

  istio-stack v1.4.1 pulls charts from the Google-hosted Istio repo, which
  now returns 403, so a fresh `hops local up` cannot install Istio.
  v1.4.3 pulls from https://blob.istio.io/istio-release/charts.

  Implements [[tasks/knative-ambient-gateway-api]]


See full diff: [v0.57.4...v0.57.5](https://github.com/hops-ops/hops-cli/compare/v0.57.4...v0.57.5)
