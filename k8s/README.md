# Kubernetes Orchestration (`api-guard-qa-suite` — `$0` Local via `kind` / `k3d`)

```bash
kubectl create namespace qa-governance --dry-run=client -o yaml | kubectl apply -f -
kubectl -n qa-governance create secret generic api-guard-sut-secrets \
  --from-literal=sut-jwt-secret="$(openssl rand -hex 32)" \
  --from-literal=mcp-api-key="$(openssl rand -hex 24)" \
  --from-literal=mcp-hitl-secret="$(openssl rand -hex 32)"

docker build -t ghcr.io/geedie/api-guard-qa-suite:latest --target runtime .
docker build -t api-guard-qa-runner:local --target qa-runner .

kind load docker-image \
  ghcr.io/geedie/api-guard-qa-suite:latest \
  api-guard-qa-runner:local

kubectl apply -k ./k8s
kubectl -n qa-governance rollout status deployment/api-guard-sut
kubectl -n qa-governance wait --for=condition=complete job/api-guard-qa-gate --timeout=300s
```
