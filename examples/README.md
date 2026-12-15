# `refract` Recipes & Examples

## 1. Zero-Setup Local Showcase

```bash
refract demo
refract inspect .refract-demo/baseline.tape --diff .refract-demo/candidate.tape
```

## 2. Record Staging Traffic Safely with Config

```bash
refract record \
  --upstream https://staging.api.internal \
  --out ./tapes/checkout.tape \
  --config ./examples/refract.json
```

## 3. Offline CI Mock with Reproducible Chaos

Reproduce a flaky 502/timeout failure identically on every developer machine:

```bash
refract replay ./tapes/checkout.tape \
  --listen :8090 \
  --chaos-profile flaky-edge \
  --chaos-seed 1337
```

## 4. Dark-Launch Shadowing Before Cutover

```bash
refract shadow \
  --primary http://v1.service.local:8080 \
  --candidate http://v2.service.local:8081 \
  --listen :8085 \
  --workers 8

# Poll live metrics & divergences:
curl -s http://localhost:8085/_refract/metrics
curl -s http://localhost:8085/_refract/divergences
```

## 5. Generate OpenAPI 3.1 & Gate Pull Requests

```bash
refract infer ./tapes/checkout.tape --format yaml --out openapi.yaml
refract verify ./tapes/checkout.tape --target http://localhost:8081 --format junit > junit.xml
```

See [ci-contract-gate.yml](ci-contract-gate.yml) for a ready-to-use GitHub Actions job.
