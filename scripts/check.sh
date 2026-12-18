#!/usr/bin/env bash
# Runs the same checks as .github/workflows/checks.yml. Usage: scripts/check.sh
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0

echo "== terraform fmt"
terraform fmt -check -recursive -diff || fail=1

echo "== terraform validate (every directory that holds .tf files)"
while IFS= read -r dir; do
  echo "-- $dir"
  (cd "$dir" && terraform init -backend=false -input=false -no-color >/dev/null && terraform validate -no-color) || fail=1
done < <(find . -name '*.tf' -not -path '*/.terraform/*' -exec dirname {} \; | sort -u)

echo "== YAML well-formed (manifests, workflows)"
if find . -name '*.y*ml' -not -path './.git/*' | grep -q .; then
  find . \( -name '*.yaml' -o -name '*.yml' \) -not -path './.git/*' -print0 \
    | xargs -0 python3 -c 'import sys,yaml; [list(yaml.safe_load_all(open(f))) for f in sys.argv[1:]]; print("yaml ok")' || fail=1
fi

echo "== secret scan (gitleaks, full history)"
if command -v gitleaks >/dev/null; then
  gitleaks git --redact --no-banner . || gitleaks detect --redact --no-banner --source . || fail=1
else
  echo "gitleaks not installed locally; CI runs it" ; fi

exit $fail
